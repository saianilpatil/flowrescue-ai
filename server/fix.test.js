import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { createUnifiedDiff, generateFixProposal, validateFixProposal } from "./fix.js";

const finding = { file: "src/demo.js", line: 2, rule: "unsafe-eval", description: "eval call" };
const sources = [{ name: finding.file, content: "export function run(input) {\n  return eval(input);\n}\n" }];
const valid = {
  path: finding.file,
  startLine: 2,
  endLine: 2,
  replacement: "  return Number(input);",
  vulnerability: "Untrusted input reaches eval().",
  explanation: "Convert a numeric input without evaluating arbitrary JavaScript.",
  sideEffects: "Non-numeric expressions will no longer be accepted.",
  verification: "Test numeric inputs and reject arbitrary JavaScript expressions.",
  limitations: "This assumes only numeric inputs are intended; review callers.",
};

test("builds a unified patch that applies to the original synthetic file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-patch-test-"));
  try {
    await mkdir(join(dir, "src"));
    await writeFile(join(dir, finding.file), sources[0].content);
    const proposal = validateFixProposal(valid, finding, sources);
    const patchFile = join(dir, "proposal.patch");
    await writeFile(patchFile, proposal.diff);
    execFileSync("git", ["apply", "--check", patchFile], { cwd: dir });
    execFileSync("git", ["apply", patchFile], { cwd: dir });
    assert.equal(await readFile(join(dir, finding.file), "utf8"),
      "export function run(input) {\n  return Number(input);\n}\n");
    assert.equal(proposal.original, "  return eval(input);");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("creates a valid patch for a file without a final newline", async () => {
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-patch-test-"));
  try {
    await mkdir(join(dir, "src"));
    await writeFile(join(dir, finding.file), "a\neval(input)");
    const patch = createUnifiedDiff(finding.file, "a\neval(input)", 2, 2, "Number(input)");
    const patchFile = join(dir, "proposal.patch");
    await writeFile(patchFile, patch);
    execFileSync("git", ["apply", "--check", patchFile], { cwd: dir });
    execFileSync("git", ["apply", patchFile], { cwd: dir });
    assert.equal(await readFile(join(dir, finding.file), "utf8"), "a\nNumber(input)");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("rejects invented paths, traversal, unrelated ranges, and no-op changes", () => {
  for (const change of [
    { path: "../demo.js" },
    { path: "src/other.js" },
    { startLine: 1, endLine: 1 },
    { replacement: "  return eval(input);" },
    { replacement: "throw new Error('disabled');" },
    { replacement: "return TODO;" },
    { replacement: "return Function(input)();" },
    { replacement: "x".repeat(8001) },
  ]) {
    assert.throws(() => validateFixProposal({ ...valid, ...change }, finding, sources));
  }
});

test("rejects malformed model JSON and missing required fields", async () => {
  await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => ({ text: "not JSON" }),
  }), { name: "ProposalValidationError" });
  await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => ({ text: JSON.stringify({ path: finding.file }) }),
  }), { name: "ProposalValidationError" });
  await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => undefined,
  }), { name: "ProposalValidationError" });
});

test("retries a rejected proposal and accepts a safe revision", async () => {
  let calls = 0;
  const proposal = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => ({ text: JSON.stringify({
      ...valid,
      replacement: ++calls === 1 ? "return Function(input)();" : valid.replacement,
    }) }),
  });
  assert.equal(calls, 2);
  assert.equal(proposal.replacement, valid.replacement);
});

test("returns a validated proposal from structured model output", async () => {
  const proposal = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async (request) => {
      assert.equal(request.config.responseMimeType, "application/json");
      return { text: JSON.stringify(valid) };
    },
  });
  assert.equal(proposal.path, finding.file);
  assert.match(proposal.diff, /^--- a\/src\/demo\.js\n\+\+\+ b\/src\/demo\.js/m);
});

test("surfaces model failures without creating a proposal", async () => {
  const unavailable = Object.assign(new Error("Service unavailable"), { status: 503 });
  let attempts = 0;
  await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => { attempts++; throw unavailable; },
    sleep: async () => {},
  }), (error) => error === unavailable);
  assert.equal(attempts, 3);
});
