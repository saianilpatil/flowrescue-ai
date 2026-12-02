import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, symlink, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { app, inspectProject } from "./index.js";
import { runSecurityAgent } from "./agent.js";
import { generateFixProposal } from "./fix.js";
import { downloadPublicRepository } from "./github.js";

const description = {
  vulnerability: "Untrusted input reaches dynamic JavaScript execution.",
  explanation: "Convert the synthetic numeric input as data rather than code.",
  intendedBehavior: "Return numeric data without evaluating executable source.",
  assumptions: "This synthetic caller supplies decimal numeric text.",
  sideEffects: "Non numeric JavaScript expressions are no longer evaluated.",
  verification: "Review expected numeric inputs and reject code expressions.",
  limitations: "This synthetic repair needs human review for real callers.",
};

function toolResponse(name, args = {}) {
  return {
    functionCalls: [{ name, args }],
    candidates: [{ content: { role: "model", parts: [{ functionCall: { name, args } }] } }],
  };
}

function scriptedAgent(finding, sources) {
  let calls = 0;
  return runSecurityAgent(finding, sources, {
    wait: async () => {},
    generateContent: async () => {
      calls++;
      if (calls === 1) return toolResponse("list_project_files");
      if (calls === 2) return toolResponse("read_project_file", { path: finding.file, startLine: 1, endLine: 8 });
      return { text: `Inspected ${finding.file} and found a synthetic dynamic execution call.` };
    },
  });
}

test("agent deadline ends a stalled model call without retries", async () => {
  const finding = { file: "demo.js", line: 1, rule: "synthetic" };
  const sources = [{ name: "demo.js", content: "eval(input);\n" }];
  let calls = 0;
  const keepAlive = setTimeout(() => {}, 50);
  try {
    await assert.rejects(runSecurityAgent(finding, sources, {
    timeoutMs: 5,
    wait: async () => {},
    generateContent: ({ config }) => {
      calls++;
      return new Promise((_, reject) => config.abortSignal.addEventListener("abort", () =>
        reject(Object.assign(new Error("aborted"), { status: 503 })), { once: true }));
    },
    }), { status: 504 });
  } finally {
    clearTimeout(keepAlive);
  }
  assert.equal(calls, 1);
});

test("permanent Gemini 400 ends the agent request without retrying", async () => {
  let calls = 0;
  const rejected = Object.assign(new Error("synthetic bad request"), { status: 400, name: "ApiError" });
  await assert.rejects(runSecurityAgent(
    { file: "demo.js", line: 1, rule: "synthetic" },
    [{ name: "demo.js", content: "eval(input);\n" }],
    { wait: async () => {}, generateContent: async () => { calls++; throw rejected; } },
  ), rejected);
  assert.equal(calls, 1);
});

function scriptedFix(finding, sources, investigation, options) {
  return generateFixProposal(finding, sources, investigation, {
    ...options,
    generateContent: async () => {
      const source = sources.find((item) => item.name === finding.file);
      const original = source.content.split("\n")[finding.line - 1];
      return { text: JSON.stringify({ proposals: [{
        ...description, path: finding.file, startLine: finding.line,
        endLine: finding.line, original,
        replacement: original.includes('eval("(" + input + ")")')
          ? "  return JSON.parse(input);" : original.replace("eval(", "Number("),
      }] }) };
    },
  });
}

async function postJson(base, path, body) {
  const response = await fetch(`${base}${path}`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function postZip(base, path, buffer, name = "synthetic.zip") {
  const form = new FormData();
  form.append("project", new Blob([buffer], { type: "application/zip" }), name);
  const response = await fetch(`${base}${path}`, { method: "POST", body: form });
  return { status: response.status, body: await response.json() };
}

test("deterministic HTTP pipeline: ZIP and mocked public GitHub import through approval and Semgrep verification", async (t) => {
  const archive = await readFile(new URL("../samples/json-profile-demo.zip", import.meta.url));
  const originalServices = app.locals.services;
  const mockGitHubFetch = async (url) => {
    const address = String(url);
    if (address === "https://api.github.com/repos/acme/demo") {
      return Response.json({ private: false, default_branch: "main" });
    }
    if (address.includes("/zipball/")) {
      return new Response(null, { status: 302,
        headers: { location: "https://codeload.github.com/acme/demo/legacy.zip/main" } });
    }
    return new Response(archive);
  };
  app.locals.services = {
    ...originalServices,
    hasModel: true,
    runSecurityAgent: scriptedAgent,
    generateFixProposal: scriptedFix,
    downloadPublicRepository: (url) => downloadPublicRepository(url, { fetchImpl: mockGitHubFetch }),
  };
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    for (const mode of ["zip", "github"]) {
      await t.test(`${mode}: import, investigate, propose, approve, re-scan, discard`, async () => {
        const github = mode === "github";
        const call = (path) => github
          ? postJson(base, `/api/github/${path}`, { repositoryUrl: "https://github.com/acme/demo" })
          : postZip(base, `/api/${path}`, archive);
        const scan = await call("scan");
        assert.equal(scan.status, 200);
        assert.equal(scan.body.findings.length, 1);
        assert.ok(scan.body.findings[0].fingerprint);
        const agent = await call("agent/investigate");
        assert.equal(agent.status, 200);
        assert.equal(agent.body.status, "complete");
        assert.deepEqual(agent.body.steps.map((step) => step.tool),
          ["list_project_files", "read_project_file"]);
        const fix = await call("fix/propose");
        assert.equal(fix.status, 200);
        assert.equal(fix.body.proposals.length, 1);
        const { snapshotId, proposals } = fix.body;
        const approved = await postJson(base, "/api/patch/decision", {
          snapshotId, proposalId: proposals[0].id, decision: "approved",
        });
        assert.equal(approved.status, 200);
        const verified = await postJson(base, "/api/patch/verify", { snapshotId });
        assert.equal(verified.status, 200);
        assert.equal(verified.body.beforeCount, 1);
        assert.equal(verified.body.afterCount, 0);
        assert.equal(verified.body.resolved.length, 1);
        assert.equal(verified.body.application.length, 1);
        assert.match(verified.body.warning, /not proof/);
        assert.equal((await postJson(base, "/api/patch/discard", { snapshotId })).status, 200);
      });
    }

    await t.test("rejected change, invalid approval, and stale review never apply", async () => {
      const first = await postZip(base, "/api/fix/propose", archive);
      const second = await postZip(base, "/api/fix/propose", archive);
      assert.equal(first.status, 200);
      assert.equal(second.status, 200);
      const cross = await postJson(base, "/api/patch/decision", {
        snapshotId: second.body.snapshotId,
        proposalId: first.body.proposals[0].id, decision: "approved",
      });
      assert.equal(cross.status, 400);
      const rejected = await postJson(base, "/api/patch/decision", {
        snapshotId: first.body.snapshotId,
        proposalId: first.body.proposals[0].id, decision: "rejected",
      });
      assert.equal(rejected.status, 200);
      assert.equal((await postJson(base, "/api/patch/verify", { snapshotId: first.body.snapshotId })).status, 400);
      assert.equal((await postJson(base, "/api/patch/verify", { snapshotId: second.body.snapshotId })).status, 400);
      await postJson(base, "/api/patch/discard", { snapshotId: first.body.snapshotId });
      await postJson(base, "/api/patch/discard", { snapshotId: second.body.snapshotId });
      assert.equal((await postJson(base, "/api/patch/decision", {
        snapshotId: first.body.snapshotId, proposalId: first.body.proposals[0].id,
        decision: "approved",
      })).status, 410);
      assert.equal((await postZip(base, "/api/scan", archive)).body.findings.length, 1);
    });

    await t.test("Gemini 503, malformed JSON, and invalid proposal return errors without review", async () => {
      app.locals.services = { ...app.locals.services,
        runSecurityAgent: (finding, sources) => runSecurityAgent(finding, sources, {
          wait: async () => {}, generateContent: async () => { throw { status: 503 }; },
        }),
      };
      assert.equal((await postZip(base, "/api/fix/propose", archive)).status, 503);
      app.locals.services = { ...app.locals.services, runSecurityAgent: scriptedAgent,
        generateFixProposal: (finding, sources, analysis, options) => generateFixProposal(
          finding, sources, analysis, { ...options, generateContent: async () => ({ text: "invalid JSON" }) }),
      };
      const malformed = await postZip(base, "/api/fix/propose", archive);
      assert.equal(malformed.status, 422);
      assert.equal(malformed.body.code, "malformed_json");
      app.locals.services = { ...app.locals.services,
        generateFixProposal: (finding, sources, analysis, options) => generateFixProposal(
          finding, sources, analysis, { ...options, generateContent: async () => ({ text: JSON.stringify({
            proposals: [{ ...description, path: "../outside.js", startLine: 2, endLine: 2,
              original: "eval(userInput);", replacement: "Number(userInput);" }],
          }) }) }),
      };
      const invalid = await postZip(base, "/api/fix/propose", archive);
      assert.equal(invalid.status, 422);
      assert.equal(invalid.body.code, "path");
    });
  } finally {
    app.locals.services = originalServices;
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test("synthetic ZIP with two findings keeps separate identities after one approved repair", async () => {
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-e2e-"));
  const originalServices = app.locals.services;
  try {
    const code = "const first = '1';\neval(first);\nconst second = '2';\neval(second);\n";
    await writeFile(join(dir, "two.js"), code);
    execFileSync("zip", ["-q", "two.zip", "two.js"], { cwd: dir });
    const archive = await readFile(join(dir, "two.zip"));
    app.locals.services = { ...originalServices, hasModel: true,
      runSecurityAgent: scriptedAgent, generateFixProposal: scriptedFix };
    const server = app.listen(0, "127.0.0.1");
    try {
      await new Promise((resolve) => server.once("listening", resolve));
      const base = `http://127.0.0.1:${server.address().port}`;
      const scan = await postZip(base, "/api/scan", archive);
      assert.equal(scan.status, 200);
      assert.equal(scan.body.findings.length, 2);
      assert.notEqual(scan.body.findings[0].id, scan.body.findings[1].id);
      const fix = await postZip(base, "/api/fix/propose?findingIndex=0", archive);
      assert.equal(fix.status, 200);
      const { snapshotId, proposals } = fix.body;
      await postJson(base, "/api/patch/decision", {
        snapshotId, proposalId: proposals[0].id, decision: "approved",
      });
      const verified = await postJson(base, "/api/patch/verify", { snapshotId });
      assert.equal(verified.status, 200);
      assert.equal(verified.body.beforeCount, 2);
      assert.equal(verified.body.afterCount, 1);
      assert.equal(verified.body.resolved.length, 1);
      assert.equal(verified.body.remaining.length, 1);
      assert.equal(verified.body.ambiguous.length, 0);
      await postJson(base, "/api/patch/discard", { snapshotId });
      assert.equal((await readFile(join(dir, "two.js"), "utf8")), code);
    } finally {
      await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  } finally {
    app.locals.services = originalServices;
    await rm(dir, { recursive: true, force: true });
  }
});

test("invalid, traversal, and symlink ZIP entries are rejected before scanning", async () => {
  await assert.rejects(inspectProject(Buffer.from("not a ZIP")), /Invalid or unsupported ZIP/);
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-unsafe-zip-"));
  try {
    await mkdir(join(dir, "sub"));
    await writeFile(join(dir, "evil.js"), "eval(input);\n");
    execFileSync("zip", ["-q", "traversal.zip", "../evil.js"], { cwd: join(dir, "sub") });
    await assert.rejects(inspectProject(await readFile(join(dir, "sub/traversal.zip"))), /Unsafe ZIP entry path|invalid relative path/);
    await symlink("evil.js", join(dir, "link.js"));
    execFileSync("zip", ["-qy", "symlink.zip", "link.js"], { cwd: dir });
    await assert.rejects(inspectProject(await readFile(join(dir, "symlink.zip"))), /symlinks are not supported/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("JSON-only synthetic demo completes ZIP proposal, approval, verification, and discard", async () => {
  const archive = await readFile(new URL("../samples/json-profile-demo.zip", import.meta.url));
  const originalServices = app.locals.services;
  app.locals.services = { ...originalServices, hasModel: true,
    runSecurityAgent: scriptedAgent,
    generateFixProposal: (finding, sources, analysis, options) => generateFixProposal(
      finding, sources, analysis, { ...options, generateContent: async () => {
        const source = sources.find((item) => item.name === finding.file);
        const original = source.content.split("\n")[finding.line - 1];
        return { text: JSON.stringify({ proposals: [{ ...description,
          intendedBehavior: "Parse JSON text into the corresponding object.",
          assumptions: "The documented caller accepts JSON text only.",
          sideEffects: "JavaScript expressions outside JSON are rejected.",
          path: finding.file, startLine: finding.line, endLine: finding.line,
          original, replacement: "  return JSON.parse(input);",
        }], noSafeRepairReason: "" }) };
      } }),
  };
  const server = app.listen(0, "127.0.0.1");
  try {
    await new Promise((resolve) => server.once("listening", resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const scan = await postZip(base, "/api/scan", archive);
    assert.equal(scan.status, 200);
    assert.equal(scan.body.findings.length, 1);
    const fix = await postZip(base, "/api/fix/propose", archive);
    assert.equal(fix.status, 200);
    assert.equal(fix.body.proposals.length, 1);
    assert.match(fix.body.proposals[0].diff, /JSON\.parse\(input\)/);
    const { snapshotId } = fix.body;
    assert.equal((await postJson(base, "/api/patch/decision", { snapshotId,
      proposalId: fix.body.proposals[0].id, decision: "approved" })).status, 200);
    const verification = await postJson(base, "/api/patch/verify", { snapshotId });
    assert.equal(verification.status, 200);
    assert.equal(verification.body.beforeCount, 1);
    assert.equal(verification.body.afterCount, 0);
    assert.equal((await postJson(base, "/api/patch/discard", { snapshotId })).status, 200);
    assert.match((await inspectProject(archive)).sources.find((item) =>
      item.name === "parse-profile.js").content, /eval\(/);
  } finally {
    await new Promise((resolve) => server.close((error) => resolve(error)));
    app.locals.services = originalServices;
  }
});

test("no-safe model response creates no review snapshot", async () => {
  const archive = await readFile(new URL("../samples/json-profile-demo.zip", import.meta.url));
  const originalServices = app.locals.services;
  app.locals.services = { ...originalServices, hasModel: true,
    runSecurityAgent: scriptedAgent,
    generateFixProposal: async () => ({ proposals: [],
      noSafeRepairReason: "The intended input grammar cannot be established safely." }),
  };
  const server = app.listen(0, "127.0.0.1");
  try {
    await new Promise((resolve) => server.once("listening", resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const result = await postZip(base, "/api/fix/propose", archive);
    assert.equal(result.status, 200);
    assert.deepEqual(result.body.proposals, []);
    assert.equal(result.body.snapshotId, undefined);
    assert.match(result.body.noSafeRepairReason, /grammar/);
  } finally {
    await new Promise((resolve) => server.close((error) => resolve(error)));
    app.locals.services = originalServices;
  }
});

test("ZIP inspection retains package manifests as bounded read-only dependency metadata", async () => {
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-manifest-zip-"));
  try {
    await writeFile(join(dir, "demo.js"), "eval(input);\n");
    await writeFile(join(dir, "package.json"), '{"dependencies":{"mathjs":"1.0.0"}}');
    execFileSync("zip", ["-q", "project.zip", "demo.js", "package.json"], { cwd: dir });
    const inspection = await inspectProject(await readFile(join(dir, "project.zip")));
    assert.deepEqual(inspection.sources.map((source) => source.name), ["demo.js", "package.json"]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
