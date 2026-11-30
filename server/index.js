import "dotenv/config";

import express from "express";
import cors from "cors";
import multer from "multer";
import yauzl from "yauzl";

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, extname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { investigateFinding } from "./investigator.js";
import { runSecurityAgent } from "./agent.js";

// -------------------------------------------
// 1. SERVER CONFIGURATION
// -------------------------------------------

const app = express();
const PORT = 3001;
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
    origin: "http://localhost:5173",
  })
);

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

      fileMap.set(safeName, source.name);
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

    const findings = (output.results || []).map((item) => ({
      rule: item.check_id,
      severity:
        item.extra?.severity === "ERROR"
          ? "high"
          : item.extra?.severity === "WARNING"
            ? "medium"
            : "low",
      file:
        fileMap.get(basename(item.path)) ?? "unknown",
      line: item.start.line,
      description:
        item.extra?.message ?? "Potential security issue.",
      status: "potential_issue",
    }));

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
// 7. SHARED UPLOAD + SCAN HELPER
// -------------------------------------------

// Keeps the same validation rules across all three endpoints.
function withUploadedProject(handler) {
  return (req, res) => {
    upload(req, res, async (uploadError) => {
      if (uploadError) {
        return res.status(400).json({
          error: uploadError.message,
        });
      }

      if (!req.file) {
        return res.status(400).json({
          error: "Upload a ZIP using the 'project' field.",
        });
      }

      let inspection;
      try {
        inspection = await inspectProject(req.file.buffer);
      } catch (error) {
        return res.status(400).json({
          error:
            error instanceof Error
              ? error.message
              : "Invalid ZIP archive.",
        });
      }

      try {
        const scan = await scanWithSemgrep(inspection.sources);
        await handler(req, res, inspection, scan);
      } catch (error) {
        console.error("FlowRescue request failed:", error);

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
    });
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
  "/api/scan",
  withUploadedProject(async (req, res, _inspection, scan) => {
    return res.json({
      project: req.file.originalname,
      filesScanned: scan.filesScanned,
      findings: scan.findings,
      engine: "semgrep-local",
      disclaimer:
        "Static analysis findings require verification. " +
        "This is not a complete security audit.",
    });
  })
);

// -------------------------------------------
// 10. EXISTING GEMINI INVESTIGATION ENDPOINT
// -------------------------------------------

app.post(
  "/api/investigate",
  withUploadedProject(async (req, res, inspection, scan) => {
    if (!process.env.GEMINI_API_KEY) {
      return res.status(503).json({
        error: "Gemini API is not configured.",
      });
    }

    if (scan.findings.length === 0) {
      return res.json({
        project: req.file.originalname,
        finding: null,
        analysis: null,
        message: "No findings to investigate.",
        model: process.env.GEMINI_MODEL,
      });
    }

    const finding = scan.findings[0];
    const analysis = await investigateFinding(
      finding,
      inspection.sources
    );

    return res.json({
      project: req.file.originalname,
      finding,
      analysis,
      model: process.env.GEMINI_MODEL,
      disclaimer:
        "AI-generated security analysis may be inaccurate. " +
        "Verify findings before making code changes.",
    });
  })
);

// -------------------------------------------
// 11. NEW AUTONOMOUS AGENT ENDPOINT
// -------------------------------------------

app.post(
  "/api/agent/investigate",
  withUploadedProject(async (req, res, inspection, scan) => {
    if (scan.findings.length === 0) {
      return res.json({
        project: req.file.originalname,
        filesScanned: scan.filesScanned,
        finding: null,
        analysis: null,
        steps: [],
        message:
          "No findings matched the configured rules.",
      });
    }

    if (!process.env.GEMINI_API_KEY) {
      return res.status(503).json({
        error: "Gemini API is not configured.",
      });
    }

    const finding = scan.findings[0];
    const agentResult = await runSecurityAgent(
      finding,
      inspection.sources
    );

    return res.json({
      project: req.file.originalname,
      filesScanned: scan.filesScanned,
      finding,
      ...agentResult,
      engine: "semgrep-gemini-read-only-agent",
      disclaimer:
        "AI-generated assessments require human verification. " +
        "The agent cannot modify or execute uploaded code.",
    });
  })
);

// -------------------------------------------
// 12. START SERVER
// -------------------------------------------

app.listen(PORT, "127.0.0.1", () => {
  console.log(`FlowRescue API running on port ${PORT}`);
});
