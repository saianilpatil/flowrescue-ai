import "dotenv/config";

import express from "express";
import cors from "cors";
import multer from "multer";
import yauzl from "yauzl";

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { investigateFinding } from "./investigator.js";
import { runSecurityAgent } from "./agent.js";
import { downloadPublicRepository, GitHubImportError } from "./github.js";
import { generateFixProposal, ProposalValidationError } from "./fix.js";
import { createPatchReviewStore, PatchReviewError } from "./patch.js";
import { findingFingerprint, findingIdentity } from "./patch.js";

// -------------------------------------------
// 1. SERVER CONFIGURATION
// -------------------------------------------

const app = express();
const PORT = Number(process.env.PORT || 3001);
const MB = 1024 * 1024;

// Increased limits for larger source-code projects.
// These limits are intentionally bounded to reduce ZIP-bomb risk.
const MAX_ZIP = 25 * MB;
const MAX_TOTAL = 80 * MB;
const MAX_ENTRY = 3 * MB;
const MAX_ENTRIES = 500;

const execFileAsync = promisify(execFile);

const rulesPath = fileURLToPath(
  new URL("./rules/security.yml", import.meta.url)
);

app.disable("x-powered-by");
app.use(
  cors({
    origin: process.env.WEB_ORIGIN || "http://localhost:5173",
  })
);
app.use("/api/github", express.json({ limit: "1kb" }));
app.use("/api/patch", express.json({ limit: "2kb" }));
const patchReviews = createPatchReviewStore();
// Local test seams use the same routes and validators with scripted model and
// transport responses. No imported project code is ever loaded or executed.
app.locals.services = {
  downloadPublicRepository,
  runSecurityAgent,
  generateFixProposal,
  scanWithSemgrep,
  hasModel: Boolean(process.env.GEMINI_API_KEY),
};

// -------------------------------------------
// 2. FILE UPLOAD CONFIGURATION
// -------------------------------------------

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_ZIP,
    files: 1,
    fields: 0,
  },
}).single("project");

const allowedExtensions = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
]);

// -------------------------------------------
// 3. OPEN ZIP FILE
// -------------------------------------------

function openZip(buffer) {
  return new Promise((resolve, reject) => {
    yauzl.fromBuffer(
      buffer,
      {
        lazyEntries: true,
        validateEntrySizes: true,
      },
      (error, zip) => {
        if (error) {
          reject(error);
        } else {
          resolve(zip);
        }
      }
    );
  });
}

// -------------------------------------------
// 4. READ A FILE INSIDE ZIP
// -------------------------------------------

function readEntry(zip, entry) {
  return new Promise((resolve, reject) => {
    zip.openReadStream(entry, (error, stream) => {
      if (error) {
        reject(error);
        return;
      }

      (async () => {
        const chunks = [];
        let size = 0;

        for await (const chunk of stream) {
          size += chunk.length;

          if (size > MAX_ENTRY) {
            throw new Error(
              "An archive entry is too large."
            );
          }

          chunks.push(chunk);
        }

        return Buffer.concat(chunks).toString("utf8");
      })().then(resolve, reject);
    });
  });
}

// -------------------------------------------
// 5. INSPECT UPLOADED PROJECT
// -------------------------------------------

async function inspectProject(buffer) {
  // Only accept conventional non-empty ZIP archives.
  if (
    buffer.length < 4 ||
    buffer.subarray(0, 4).toString("hex") !== "504b0304"
  ) {
    throw new Error("Invalid or unsupported ZIP archive.");
  }

  const zip = await openZip(buffer);

  return new Promise((resolve, reject) => {
    let entries = 0;
    let totalSize = 0;
    let finished = false;

    const sources = [];
    const sourceNames = new Set();

    function fail(error) {
      if (finished) return;
      finished = true;
      zip.close();
      reject(error);
    }

    zip.on("error", fail);

    zip.on("end", () => {
      if (finished) return;
      finished = true;
      resolve({ sources });
    });

    zip.on("entry", async (entry) => {
      try {
        const path = entry.fileName;
        entries++;

        if (entries > MAX_ENTRIES) {
          throw new Error("Too many files in ZIP archive.");
        }

        // Reject traversal paths and other unsafe names.
        if (
          path.startsWith("/") ||
          path.includes("\\") ||
          path.includes("\0") ||
          path.split("/").includes("..")
        ) {
          throw new Error("Unsafe ZIP entry path.");
        }

        // Reject symbolic links.
        const fileType =
          (entry.externalFileAttributes >>> 16) & 0o170000;

        if (fileType === 0o120000) {
          throw new Error("ZIP symlinks are not supported.");
        }

        if (path.endsWith("/")) {
          zip.readEntry();
          return;
        }

        // Count ALL non-directory entries toward the archive limit,
        // including skipped dependencies and non-source files.
        totalSize += entry.uncompressedSize;

        if (
          totalSize > MAX_TOTAL ||
          entry.uncompressedSize > MAX_ENTRY
        ) {
          throw new Error("Archive exceeds inspection limits.");
        }

        const ignoredDirectories = [
          "node_modules",
          ".git",
          "dist",
          "build",
          ".next",
          "coverage",
        ];

        if (
          path.split("/").some((part) =>
            ignoredDirectories.includes(part)
          )
        ) {
          zip.readEntry();
          return;
        }

        const extension = extname(path).toLowerCase();

        if (!allowedExtensions.has(extension)) {
          zip.readEntry();
          return;
        }

        const content = await readEntry(zip, entry);

        if (sourceNames.has(path)) {
          throw new Error("Duplicate source path in ZIP archive.");
        }
        sourceNames.add(path);

        sources.push({
          name: path,
          content,
        });

        zip.readEntry();
      } catch (error) {
        fail(error);
      }
    });

    zip.readEntry();
  });
}

// -------------------------------------------
// 6. SEMGREP SECURITY SCANNER
// -------------------------------------------

async function scanWithSemgrep(sources) {
  const tempDir = await mkdtemp(
    join(tmpdir(), "flowrescue-")
  );

  try {
    const fileMap = new Map();

    for (const source of sources) {
      const ext = extname(source.name).toLowerCase();
      if (!allowedExtensions.has(ext)) continue;

      // Generated filenames prevent ZIP paths from being used
      // as local file paths during scanning.
      const safeName = `source-${fileMap.size}${ext}`;

      await writeFile(
        join(tempDir, safeName),
        source.content,
        { mode: 0o600 }
      );

      fileMap.set(safeName, source);
    }

    if (fileMap.size === 0) {
      return {
        filesScanned: 0,
        findings: [],
      };
    }

    const { stdout } = await execFileAsync(
      "semgrep",
      [
        "scan",
        "--config",
        rulesPath,
        "--json",
        "--quiet",
        "--metrics=off",
        tempDir,
      ],
      {
        timeout: 60000,
        maxBuffer: 8 * MB,
      }
    );

    const output = JSON.parse(stdout);

    if (output.errors?.length) {
      throw new Error("Semgrep reported scan errors.");
    }

    const findings = (output.results || []).map((item) => {
      const source = fileMap.get(basename(item.path));
      const finding = {
      rule: item.check_id,
      severity:
        item.extra?.severity === "ERROR"
          ? "high"
          : item.extra?.severity === "WARNING"
            ? "medium"
            : "low",
      file: source?.name ?? "unknown",
      line: item.start.line,
      column: item.start.col,
      endLine: item.end?.line ?? item.start.line,
      endColumn: item.end?.col,
      fingerprint: findingFingerprint(source?.content, item.start.line,
        item.end?.line ?? item.start.line, item.start.col, item.end?.col),
      description:
        item.extra?.message ?? "Potential security issue.",
      status: "potential_issue",
      };
      return { ...finding, id: findingIdentity(finding) };
    });

    return {
      filesScanned: fileMap.size,
      findings,
    };
  } finally {
    // Always remove untrusted temporary source files.
    await rm(tempDir, {
      recursive: true,
      force: true,
    });
  }
}

// -------------------------------------------
// 7. SHARED PROJECT + SCAN HELPER
// -------------------------------------------

// Both sources use the same bounded ZIP inspection and Semgrep scanner.
function withProject(handler, github = false) {
  return async (req, res) => {
    let buffer;
    let project;
    try {
      if (github) {
        if (req.is("application/json") !== "application/json") {
          return res.status(415).json({ error: "Send a JSON body with a repositoryUrl." });
        }
        ({ buffer, project } = await req.app.locals.services.downloadPublicRepository(req.body?.repositoryUrl));
      } else {
        await new Promise((resolve, reject) => upload(req, res, (error) => error ? reject(error) : resolve()));
        if (!req.file) {
          return res.status(400).json({ error: "Upload a ZIP using the 'project' field." });
        }
        buffer = req.file.buffer;
        project = req.file.originalname;
      }
    } catch (error) {
      if (error instanceof GitHubImportError) {
        return res.status(error.status).json({ error: error.message });
      }
      return res.status(400).json({ error: error?.message || "Invalid project upload." });
    }

    let inspection;
    try {
      inspection = await inspectProject(buffer);
    } catch (error) {
      return res.status(400).json({
        error: error instanceof Error ? error.message : "Invalid ZIP archive.",
      });
    }

    try {
      const scan = await req.app.locals.services.scanWithSemgrep(inspection.sources);
      const rawIndex = req.query.findingIndex;
      if (rawIndex !== undefined &&
          (typeof rawIndex !== "string" || !/^(0|[1-9]\d*)$/.test(rawIndex) ||
           Number(rawIndex) >= scan.findings.length)) {
        return res.status(400).json({ error: "Select a finding from this scan." });
      }
      const finding = scan.findings[Number(rawIndex ?? 0)] ?? null;
      await handler(req, res, inspection, scan, project, finding);
    } catch (error) {
        if (error instanceof PatchReviewError) {
          return res.status(error.status).json({ error: error.message });
        }
        if (error instanceof ProposalValidationError) {
          return res.status(422).json({ error: error.message, code: error.code });
        }
        console.error("FlowRescue request failed:", error?.name || "Error", error?.status || "");

        if (res.headersSent) return;

        if (error?.status === 503) {
          return res.status(503).json({
            error:
              "Gemini is temporarily overloaded. " +
              "Please retry the investigation.",
          });
        }

        if (error?.status === 429) {
          return res.status(429).json({
            error:
              "Gemini's rate limit or quota was reached. " +
              "Check your API quota before retrying.",
          });
        }

        return res.status(500).json({
          error: "Request failed. Check backend logs.",
        });
    }
  };
}

// -------------------------------------------
// 8. HEALTH CHECK ENDPOINT
// -------------------------------------------

app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "FlowRescue API",
  });
});

// -------------------------------------------
// 9. EXISTING SEMGREP SCAN ENDPOINT
// -------------------------------------------

app.post(
  ["/api/scan", "/api/github/scan"],
  (req, res, next) => withProject(async (_req, res, _inspection, scan, project) => {
    return res.json({
      project,
      filesScanned: scan.filesScanned,
      findings: scan.findings,
      engine: "semgrep-local",
      disclaimer:
        "Static analysis findings require verification. " +
        "This is not a complete security audit.",
    });
  }, req.path.startsWith("/api/github/"))(req, res, next)
);

// -------------------------------------------
// 10. EXISTING GEMINI INVESTIGATION ENDPOINT
// -------------------------------------------

app.post(
  ["/api/investigate", "/api/github/investigate"],
  (req, res, next) => withProject(async (_req, res, inspection, scan, project, finding) => {
    if (!req.app.locals.services.hasModel) {
      return res.status(503).json({
        error: "Gemini API is not configured.",
      });
    }

    if (scan.findings.length === 0) {
      return res.json({
        project,
        finding: null,
        analysis: null,
        message: "No findings to investigate.",
        model: process.env.GEMINI_MODEL,
      });
    }

    const analysis = await investigateFinding(
      finding,
      inspection.sources
    );

    return res.json({
      project,
      finding,
      analysis,
      model: process.env.GEMINI_MODEL,
      disclaimer:
        "AI-generated security analysis may be inaccurate. " +
        "Verify findings before making code changes.",
    });
  }, req.path.startsWith("/api/github/"))(req, res, next)
);

// -------------------------------------------
// 11. NEW AUTONOMOUS AGENT ENDPOINT
// -------------------------------------------

app.post(
  ["/api/agent/investigate", "/api/github/agent/investigate"],
  (req, res, next) => withProject(async (_req, res, inspection, scan, project, finding) => {
    if (scan.findings.length === 0) {
      return res.json({
        project,
        filesScanned: scan.filesScanned,
        finding: null,
        analysis: null,
        steps: [],
        message:
          "No findings matched the configured rules.",
      });
    }

    if (!req.app.locals.services.hasModel) {
      return res.status(503).json({
        error: "Gemini API is not configured.",
      });
    }

    const agentResult = await req.app.locals.services.runSecurityAgent(
      finding,
      inspection.sources
    );

    return res.json({
      project,
      filesScanned: scan.filesScanned,
      finding,
      ...agentResult,
      engine: "semgrep-gemini-read-only-agent",
      disclaimer:
        "AI-generated assessments require human verification. " +
        "The agent cannot modify or execute imported code.",
    });
  }, req.path.startsWith("/api/github/"))(req, res, next)
);

// A proposal is returned as data. No source file or repository is modified.
app.post(
  ["/api/fix/propose", "/api/github/fix/propose"],
  (req, res, next) => withProject(async (_req, res, inspection, scan, project, finding) => {
    if (!finding) {
      return res.status(400).json({ error: "No finding is available for a fix proposal." });
    }
    if (!req.app.locals.services.hasModel) {
      return res.status(503).json({ error: "Gemini API is not configured." });
    }
    const investigation = await req.app.locals.services.runSecurityAgent(finding, inspection.sources);
    if (investigation.status !== "complete") {
      return res.status(503).json({ error: "Investigation was incomplete. Retry before proposing a fix." });
    }
    const allowedPaths = investigation.steps
      .filter((step) => step.success && step.tool === "read_project_file" && typeof step.path === "string")
      .map((step) => step.path);
    const bundle = await req.app.locals.services.generateFixProposal(finding, inspection.sources, investigation.analysis, { allowedPaths });
    const review = patchReviews.create({
      sources: inspection.sources,
      findings: scan.findings,
      finding,
      proposals: bundle.proposals,
    });
    return res.json({
      project,
      finding,
      proposal: review.proposals.find((item) => item.path === finding.file),
      proposals: review.proposals,
      snapshotId: review.snapshotId,
      snapshotExpiresAt: review.expiresAt,
      investigation: {
        status: investigation.status,
        analysis: investigation.analysis,
        steps: investigation.steps,
        model: investigation.model,
      },
      disclaimer: "AI-generated fix proposal. Only explicitly approved changes can be tested in an isolated snapshot.",
    });
  }, req.path.startsWith("/api/github/"))(req, res, next)
);

function patchRoute(operation) {
  return async (req, res) => {
    try {
      if (req.is("application/json") !== "application/json" ||
          !req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
        throw new PatchReviewError("Send a JSON patch review request.");
      }
      const result = await operation(req.body);
      res.json(result);
    } catch (error) {
      if (error instanceof PatchReviewError) {
        return res.status(error.status).json({ error: error.message });
      }
      if (error instanceof ProposalValidationError) {
        return res.status(422).json({ error: error.message, code: error.code });
      }
      console.error("Patch verification failed:", error?.name || "Error");
      res.status(503).json({ error: "Patch verification failed. The original source is unchanged." });
    }
  };
}

app.post("/api/patch/decision", patchRoute((body) => patchReviews.decide(body)));
app.post("/api/patch/verify", patchRoute((body) =>
  patchReviews.verify({ snapshotId: body.snapshotId, scan: app.locals.services.scanWithSemgrep })));
app.post("/api/patch/discard", patchRoute((body) => patchReviews.discard(body)));

// Keep malformed request bodies out of logs and API responses.
app.use((error, _req, res, _next) => {
  if (error?.type === "entity.parse.failed" || error?.type === "entity.too.large") {
    return res.status(error.status || 400).json({ error: "Invalid or oversized JSON request." });
  }
  console.error("Request handling failed:", error?.name || "Error");
  res.status(500).json({ error: "Request failed." });
});

// -------------------------------------------
// 12. START SERVER
// -------------------------------------------

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  app.listen(PORT, "127.0.0.1", () => {
    console.log(`FlowRescue API running on port ${PORT}`);
  });
}

export { app, inspectProject, scanWithSemgrep };
