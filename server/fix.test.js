import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import { createUnifiedDiff, generateFixProposal, validateFixBundle, validateFixProposal } from "./fix.js";

const finding = { file: "src/demo.js", line: 2, rule: "unsafe-eval", description: "eval call" };
const sources = [{ name: finding.file, content: "export function run(input) {\n  return eval(input);\n}\n" }];
const valid = {
  path: finding.file,
  startLine: 2,
  endLine: 2,
  original: "  return eval(input);",
  replacement: "  return Number(input);",
  vulnerability: "Untrusted input reaches eval().",
  explanation: "Convert a numeric input without evaluating arbitrary JavaScript.",
  intendedBehavior: "Accept numeric input as a number without executing source code.",
  assumptions: "Callers intend numeric text rather than arbitrary expressions.",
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
    { original: "  return somethingElse(input);" },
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
    generateContent: async () => ({ text: JSON.stringify({ proposals: [{ path: finding.file }] }) }),
  }), { name: "ProposalValidationError" });
  await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => undefined,
  }), { name: "ProposalValidationError" });
});

test("retries malformed JSON once with static feedback", async () => {
  let calls = 0;
  const result = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async (request) => {
      calls++;
      if (calls === 1) return { text: "not JSON" };
      const feedback = JSON.parse(request.contents).validationFeedback;
      assert.equal(feedback.code, "malformed_json");
      assert.ok(!JSON.stringify(feedback).includes("not JSON"));
      return { text: JSON.stringify({ proposals: [valid] }) };
    },
  });
  assert.equal(calls, 2);
  assert.equal(result.proposals.length, 1);
});

test("retries a rejected proposal and accepts a safe revision", async () => {
  let calls = 0;
  const proposal = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async (request) => {
      if (calls === 1) {
        const feedback = JSON.parse(request.contents).validationFeedback;
        assert.equal(feedback.code, "dynamic_execution");
        assert.match(feedback.instruction, /tokenize/);
      }
      return { text: JSON.stringify({
      proposals: [{ ...valid,
        replacement: ++calls === 1 ? "return Function(input)();" : valid.replacement }],
      }) };
    },
  });
  assert.equal(calls, 2);
  assert.equal(proposal.proposals[0].replacement, valid.replacement);
});

test("rejects a known arithmetic expression replaced by numeric coercion", () => {
  const arithmeticFinding = { ...finding, file: "demo.js", line: 2 };
  const arithmeticSources = [{ name: "demo.js", content:
    'const userInput = "2+2";\neval(userInput);\n' }];
  const proposal = { ...valid, path: "demo.js", startLine: 1, endLine: 2,
    original: 'const userInput = "2+2";\neval(userInput);',
    replacement: 'const userInput = "2+2";\nNumber(userInput);' };
  assert.throws(() => validateFixProposal(proposal, arithmeticFinding, arithmeticSources),
    { code: "arithmetic_behavior" });
  assert.throws(() => validateFixProposal({ ...proposal,
    replacement: 'Number("2+2");' }, arithmeticFinding, arithmeticSources),
  { code: "arithmetic_behavior" });
});

test("accepts a validated no-safe-repair response without creating proposals", async () => {
  const result = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async () => ({ text: JSON.stringify({ proposals: [],
      noSafeRepairReason: "The intended expression grammar is not specified by the project." }) }),
  });
  assert.deepEqual(result.proposals, []);
  assert.match(result.noSafeRepairReason, /grammar/);
  for (const response of [
    { proposals: [], noSafeRepairReason: "short" },
    { proposals: [], noSafeRepairReason: "A valid explanation.\rUnsafe header" },
    { proposals: [valid], noSafeRepairReason: "Contradictory response." },
    { proposals: [valid], noSafeRepairReason: 42 },
  ]) {
    await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
      generateContent: async () => ({ text: JSON.stringify(response) }),
    }), { code: "shape" });
  }
});

test("arithmetic behavior feedback permits one no-safe response", async () => {
  const arithmeticFinding = { ...finding, file: "demo.js", line: 2 };
  const arithmeticSources = [{ name: "demo.js", content:
    'const userInput = "2+2";\neval(userInput);\n' }];
  let calls = 0;
  const result = await generateFixProposal(arithmeticFinding, arithmeticSources,
    "The intended arithmetic grammar is unknown.", { generateContent: async (request) => {
      calls++;
      if (calls === 2) {
        const feedback = JSON.parse(request.contents).validationFeedback;
        assert.equal(feedback.code, "arithmetic_behavior");
        assert.ok(!JSON.stringify(feedback).includes("userInput"));
      }
      return { text: JSON.stringify(calls === 1 ? { proposals: [{ ...valid,
        path: "demo.js", startLine: 1, endLine: 2,
        original: 'const userInput = "2+2";\neval(userInput);',
        replacement: 'const userInput = "2+2";\nNumber(userInput);',
      }], noSafeRepairReason: "" } : { proposals: [],
        noSafeRepairReason: "The project does not define a bounded arithmetic grammar." }) };
    } });
  assert.equal(calls, 2);
  assert.deepEqual(result.proposals, []);
});

test("accepts only resolvable new local, declared package, and Node imports", () => {
  const localFinding = { ...finding, file: "project/src/demo.js", line: 1 };
  const base = { name: localFinding.file, content: "eval(input);\n" };
  const manifest = { name: "project/package.json", content: JSON.stringify({
    dependencies: { mathjs: "^14.0.0", "@scope/parse": "1.0.0" },
    devDependencies: { "test-only": "1.0.0" },
  }) };
  const helper = { name: "project/src/helper.js", content: "export const safe = Number;\n" };
  const proposal = (replacement) => ({ ...valid, path: base.name, startLine: 1,
    endLine: 1, original: "eval(input);", replacement });
  for (const replacement of [
    'import { evaluate } from "mathjs";\nevaluate(input);',
    'const parser = require("@scope/parse");\nparser(input);',
    'const fs = await import("node:fs/promises");\nfs.readFile(input);',
    'import { safe } from "./helper.js";\nsafe(input);',
  ]) {
    assert.equal(validateFixProposal(proposal(replacement), localFinding,
      [base, manifest, helper]).path, base.name);
  }
  for (const replacement of [
    'import { evaluate } from "unavailable";\nevaluate(input);',
    'const parser = require("test-only");\nparser(input);',
    'const parser = require("@scope/parse/unknown");\nparser(input);',
    'const parser = await import(input);\nparser(input);',
    'const parser = require("mathjs" + input);\nparser(input);',
    'const parser = createRequire(import.meta.url);\nparser("unavailable");',
    'const parser = module["require"]("unavailable");\nparser(input);',
    'import { safe } from "./missing.js";\nsafe(input);',
    'import { safe } from "../../outside.js";\nsafe(input);',
  ]) {
    assert.throws(() => validateFixProposal(proposal(replacement), localFinding,
      [base, manifest, helper]), { code: "dependency" });
  }
  assert.throws(() => validateFixProposal(proposal('require("mathjs");'),
    localFinding, [base, { ...manifest, content: "not json" }]), { code: "dependency" });
  assert.throws(() => validateFixProposal(proposal('require("mathjs");'),
    localFinding, [base, { ...manifest, content: '{"dependencies":{"mathjs":"file:../lib"}}' }]),
  { code: "dependency" });
});

test("retains existing imports and retries a missing dependency once with bounded feedback", async () => {
  const existing = [{ name: finding.file, content: 'import x from "legacy";\n' + sources[0].content }];
  const shifted = { ...finding, line: 3 };
  assert.equal(validateFixProposal({ ...valid, startLine: 3, endLine: 3 }, shifted,
    existing).replacement, valid.replacement);
  let calls = 0;
  const result = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async (request) => {
      calls++;
      if (calls === 2) {
        const feedback = JSON.parse(request.contents).validationFeedback;
        assert.equal(feedback.code, "dependency");
        assert.ok(!JSON.stringify(feedback).includes("mathjs"));
      }
      return { text: JSON.stringify({ proposals: [{ ...valid, replacement: calls === 1
        ? 'import { evaluate } from "mathjs";\n  return evaluate(input);'
        : valid.replacement }] }) };
    },
  });
  assert.equal(calls, 2);
  assert.equal(result.proposals[0].replacement, valid.replacement);
});

test("returns a validated proposal from structured model output", async () => {
  const proposal = await generateFixProposal(finding, sources, "Investigation", {
    generateContent: async (request) => {
      assert.equal(request.config.responseMimeType, "application/json");
      assert.ok(request.config.responseJsonSchema);
      return { text: JSON.stringify({ proposals: [valid] }) };
    },
  });
  assert.equal(proposal.proposals[0].path, finding.file);
  assert.match(proposal.proposals[0].diff, /^--- a\/src\/demo\.js\n\+\+\+ b\/src\/demo\.js/m);
});

test("validates distinct primary and inspected companion file patches", async () => {
  const companion = { name: "src/caller.js", content: "import { run } from './demo.js';\nexport const compute = (value) => run(value);\n" };
  const related = {
    ...valid,
    path: companion.name,
    startLine: 2,
    endLine: 2,
    original: "export const compute = (value) => run(value);",
    replacement: "export const compute = (value) => run(String(value));",
  };
  const bundle = validateFixBundle({ proposals: [valid, related] }, finding,
    [...sources, companion], [finding.file, companion.name],
    new Map([[finding.file, { start: 1, end: 3 }], [companion.name, { start: 1, end: 2 }]]));
  assert.equal(bundle.proposals.length, 2);
  const dir = await mkdtemp(join(tmpdir(), "flowrescue-multifile-patch-"));
  try {
    await mkdir(join(dir, "src"));
    await writeFile(join(dir, finding.file), sources[0].content);
    await writeFile(join(dir, companion.name), companion.content);
    const patchFile = join(dir, "proposal.patch");
    await writeFile(patchFile, bundle.proposals.map((proposal) => proposal.diff).join(""));
    execFileSync("git", ["apply", "--check", patchFile], { cwd: dir });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  for (const candidate of [
    { proposals: [related] },
    { proposals: [valid, related, related] },
    { proposals: [valid, { ...related, path: "src/unknown.js" }] },
    { proposals: [valid, { ...related, original: "wrong" }] },
    { proposals: [valid, { ...related, startLine: 1, endLine: 1 }] },
  ]) {
    assert.throws(() => validateFixBundle(candidate, finding, [...sources, companion],
      [finding.file, companion.name],
      new Map([[finding.file, { start: 1, end: 3 }], [companion.name, { start: 2, end: 2 }]])));
  }
});

test("requests bounded cross-file context and validates both model edits", async () => {
  const companion = { name: "src/caller.js", content: "import { run } from './demo.js';\nexport const compute = (value) => run(value);\n" };
  const related = {
    ...valid,
    path: companion.name,
    startLine: 2,
    endLine: 2,
    original: "export const compute = (value) => run(value);",
    replacement: "export const compute = (value) => run(String(value));",
  };
  const bundle = await generateFixProposal(finding, [...sources, companion], "Investigation", {
    allowedPaths: [companion.name, "src/uninspected.js"],
    generateContent: async (request) => {
      const input = JSON.parse(request.contents);
      assert.deepEqual(input.permittedFiles.map((file) => file.path), [finding.file, companion.name]);
      return { text: JSON.stringify({ proposals: [valid, related] }) };
    },
  });
  assert.equal(bundle.proposals.length, 2);
});

test("omits an oversized companion while retaining the finding file", async () => {
  const huge = { name: "src/huge.js", content: "x".repeat(6500) + "\n" };
  const result = await generateFixProposal(finding, [...sources, huge], "Investigation", {
    allowedPaths: [huge.name],
    generateContent: async (request) => {
      assert.deepEqual(JSON.parse(request.contents).permittedFiles.map((file) => file.path), [finding.file]);
      return { text: JSON.stringify({ proposals: [valid] }) };
    },
  });
  assert.equal(result.proposals.length, 1);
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

test("bounds a stalled model proposal without retrying", async () => {
  let attempts = 0;
  const keepAlive = setTimeout(() => {}, 50);
  try {
    await assert.rejects(generateFixProposal(finding, sources, "Investigation", {
    timeoutMs: 5,
    generateContent: ({ config }) => {
      attempts++;
      return new Promise((_, reject) => config.abortSignal.addEventListener("abort", () =>
        reject(Object.assign(new Error("aborted"), { status: 503 })), { once: true }));
    },
    }), { status: 504 });
  } finally {
    clearTimeout(keepAlive);
  }
  assert.equal(attempts, 1);
});
