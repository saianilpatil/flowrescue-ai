import test from "node:test";
import assert from "node:assert/strict";
import { validateFixBundle } from "./fix.js";
import { applyApprovedChanges, compareFindings, createPatchReviewStore, findingFingerprint, findingIdentity } from "./patch.js";
import { app, scanWithSemgrep } from "./index.js";

const finding = { rule: "unsafe-eval", file: "src/demo.js", line: 2, severity: "high" };
const sources = [
  { name: "src/demo.js", content: "export function run(input) {\n  return eval(input);\n}\n" },
  { name: "src/caller.js", content: "import { run } from './demo.js';\nexport const compute = (value) => run(value);\n" },
];
const base = {
  vulnerability: "Untrusted input reaches dynamic execution.",
  explanation: "Parse numeric data without executing JavaScript.",
  intendedBehavior: "Convert numeric text into a number without code execution.",
  assumptions: "The caller supplies numeric text rather than expressions.",
  sideEffects: "Non numeric expressions will be rejected.",
  verification: "Check accepted numbers and rejected JavaScript expressions.",
  limitations: "Review callers and numeric input expectations.",
};
const raw = [
  { ...base, path: "src/demo.js", startLine: 2, endLine: 2,
    original: "  return eval(input);", replacement: "  return Number(input);" },
  { ...base, path: "src/caller.js", startLine: 2, endLine: 2,
    original: "export const compute = (value) => run(value);",
    replacement: "export const compute = (value) => run(String(value));" },
];
const proposals = validateFixBundle({ proposals: raw }, finding, sources,
  sources.map((source) => source.name)).proposals;
const make = (changes = proposals, options) => {
  const store = createPatchReviewStore(options);
  const review = store.create({ sources, findings: [finding], finding, proposals: changes });
  return { store, review };
};

test("only explicit approvals apply; rejected and pending proposals stay untouched", async () => {
  const { store, review } = make();
  await assert.rejects(store.verify({ snapshotId: review.snapshotId, scan: async () => ({ findings: [] }) }),
    /Select at least one approved/);
  store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id, decision: "approved" });
  store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[1].id, decision: "rejected" });
  let scanned;
  const result = await store.verify({ snapshotId: review.snapshotId, scan: async (files) => {
    scanned = files;
    return { findings: [] };
  } });
  assert.equal(result.application.length, 1);
  assert.match(scanned[0].content, /Number\(input\)/);
  assert.equal(scanned[1].content, sources[1].content);
  assert.equal(sources[0].content, "export function run(input) {\n  return eval(input);\n}\n");
  assert.equal(result.resolved.length, 1);
  assert.equal(result.afterCount, 0);
});

test("two approved file changes apply together without changing original source", async () => {
  const { store, review } = make();
  for (const proposal of review.proposals) {
    store.decide({ snapshotId: review.snapshotId, proposalId: proposal.id, decision: "approved" });
  }
  const result = await store.verify({ snapshotId: review.snapshotId, scan: async (files) => {
    assert.match(files[0].content, /Number\(input\)/);
    assert.match(files[1].content, /String\(value\)/);
    return { findings: [{ ...finding, line: 2 }, { ...finding, rule: "new-rule", file: "src/caller.js" }] };
  } });
  assert.equal(result.application.length, 2);
  assert.equal(result.remaining.length, 1);
  assert.equal(result.resolved.length, 0);
  assert.equal(result.newlyIntroduced.length, 1);
  assert.deepEqual(sources, [
    { name: "src/demo.js", content: "export function run(input) {\n  return eval(input);\n}\n" },
    { name: "src/caller.js", content: "import { run } from './demo.js';\nexport const compute = (value) => run(value);\n" },
  ]);
});

test("rejects invalid paths, changed source, and overlapping edits atomically", () => {
  assert.throws(() => applyApprovedChanges(sources, [{ ...proposals[0], path: "../demo.js" }]), /validated project file/);
  assert.throws(() => applyApprovedChanges(sources, [{ ...proposals[0], original: "different" }]), /original source changed/);
  assert.throws(() => applyApprovedChanges(sources, [proposals[0], proposals[0]]), /overlap or conflict/);
  assert.throws(() => applyApprovedChanges([sources[0], sources[0]], [proposals[0]]), /Duplicate project/);
  assert.equal(sources[0].content.includes("eval(input)"), true);
});

test("malformed decisions and expired or discarded snapshots are rejected", async () => {
  let clock = 100;
  const { store, review } = make(proposals, { now: () => clock, ttlMs: 10 });
  assert.throws(() => store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id, decision: "yes" }), /Approve or Reject/);
  assert.throws(() => store.decide({ snapshotId: review.snapshotId, proposalId: "bad", decision: "approved" }), /Approve or Reject/);
  assert.throws(() => store.decide({ snapshotId: "bad", proposalId: review.proposals[0].id, decision: "approved" }), /Invalid snapshot/);
  clock = 110;
  await assert.rejects(store.verify({ snapshotId: review.snapshotId, scan: async () => ({ findings: [] }) }),
    { status: 410 });
  const second = store.create({ sources, findings: [finding], finding, proposals });
  assert.deepEqual(store.discard({ snapshotId: second.snapshotId }), { discarded: true });
  assert.throws(() => store.discard({ snapshotId: second.snapshotId }), { status: 410 });
});

test("scanner failure leaves original and decisions intact for retry", async () => {
  const { store, review } = make();
  store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id, decision: "approved" });
  await assert.rejects(store.verify({ snapshotId: review.snapshotId, scan: async () => { throw new Error("scanner unavailable"); } }), /scanner unavailable/);
  assert.match(sources[0].content, /eval\(input\)/);
  const retried = await store.verify({ snapshotId: review.snapshotId, scan: async () => ({ findings: [] }) });
  assert.equal(retried.decisions[0].status, "approved");
});

test("finding comparison treats shifted fingerprints as remaining and counts new rules", () => {
  const old = { ...finding, fingerprint: findingFingerprint(sources[0].content, 2) };
  const compared = compareFindings([old], [{ ...old, line: 8 }, { ...finding, rule: "other" }], [
    { path: old.file, startLine: 1, endLine: 1, replacement: "1\n2\n3\n4\n5\n6\n7" },
  ]);
  assert.equal(compared.remaining.length, 1);
  assert.equal(compared.newlyIntroduced.length, 1);
  assert.equal(compared.resolved.length, 0);
  assert.equal(compared.ambiguous.length, 0);
  assert.equal(findingIdentity(old), findingIdentity({ ...old }));
});

test("multiple same-rule findings preserve identity and expose uncertain replacement", () => {
  const first = { ...finding, line: 2, fingerprint: findingFingerprint("eval(a)", 1) };
  const second = { ...finding, line: 9, fingerprint: findingFingerprint("eval(b)", 1) };
  const moved = { ...second, line: 12 };
  const replacement = { ...finding, line: 4, fingerprint: findingFingerprint("eval(c)", 1) };
  const shift = [{ path: first.file, startLine: 1, endLine: 1, replacement: "1\n2\n3\n4" }];
  const compared = compareFindings([first, second], [moved, replacement], shift);
  assert.equal(compared.remaining.length, 1);
  assert.equal(compared.remaining[0].before.fingerprint, second.fingerprint);
  assert.equal(compared.ambiguous.length, 1);
  assert.equal(compared.resolved.length, 0);
  assert.equal(compared.newlyIntroduced.length, 0);
  const disappeared = compareFindings([first, second], [moved], shift);
  assert.deepEqual(disappeared.resolved, [first]);
  const unexplainedMove = compareFindings([first, second], [{ ...second, line: 30 }]);
  assert.deepEqual(unexplainedMove.resolved, [first]);
  assert.equal(unexplainedMove.ambiguous[0].before.fingerprint, second.fingerprint);
});

test("changed source still detected in the edited location is remaining", () => {
  const old = { ...finding, fingerprint: findingFingerprint("eval(a)", 1) };
  const after = { ...finding, fingerprint: findingFingerprint("eval(b)", 1) };
  const compared = compareFindings([old], [after], [{
    path: finding.file, startLine: 2, endLine: 2, replacement: "  return eval(b);",
  }]);
  assert.equal(compared.remaining.length, 1);
  assert.equal(compared.remaining[0].evidence, "mapped location");
});

test("same-line findings get distinct source fingerprints and locations", async () => {
  const original = { name: "src/two.js", content: "const a = '1', b = '2'; eval(a); eval(b);\n" };
  const before = await scanWithSemgrep([original]);
  assert.equal(before.findings.length, 2);
  assert.notEqual(before.findings[0].column, before.findings[1].column);
  assert.notEqual(before.findings[0].fingerprint, before.findings[1].fingerprint);
  const change = { path: original.name, startLine: 1, endLine: 1,
    original: original.content.trimEnd(),
    replacement: "const a = '1', b = '2'; Number(a); eval(b);" };
  const patched = applyApprovedChanges([original], [change]).patched;
  const after = await scanWithSemgrep(patched);
  assert.equal(after.findings.length, 1);
  const compared = compareFindings(before.findings, after.findings, [change]);
  assert.equal(compared.remaining.length, 1);
  assert.equal(compared.resolved.length, 1);
  assert.equal(compared.ambiguous.length, 0);
  assert.equal(compared.newlyIntroduced.length, 0);
});

test("concurrent decision changes or expiry invalidate in-flight verification", async () => {
  const { store, review } = make();
  store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id, decision: "approved" });
  await assert.rejects(store.verify({ snapshotId: review.snapshotId, scan: async () => {
    store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id, decision: "rejected" });
    return { findings: [] };
  } }), { status: 409 });
  let clock = 0;
  const expiring = make(proposals, { now: () => clock, ttlMs: 10 });
  expiring.store.decide({ snapshotId: expiring.review.snapshotId,
    proposalId: expiring.review.proposals[0].id, decision: "approved" });
  await assert.rejects(expiring.store.verify({ snapshotId: expiring.review.snapshotId, scan: async () => {
    clock = 10;
    return { findings: [] };
  } }), { status: 410 });
});

test("snapshot copies isolate altered inputs and approval IDs cannot cross reviews", async () => {
  const local = sources.map((source) => ({ ...source }));
  const store = createPatchReviewStore();
  const first = store.create({ sources: local, findings: [finding], finding, proposals });
  const second = store.create({ sources: local, findings: [finding], finding, proposals });
  assert.throws(() => store.decide({ snapshotId: second.snapshotId,
    proposalId: first.proposals[0].id, decision: "approved" }), /snapshot/);
  store.decide({ snapshotId: first.snapshotId, proposalId: first.proposals[0].id, decision: "approved" });
  local[0].content = "altered outside snapshot";
  const result = await store.verify({ snapshotId: first.snapshotId, scan: async (patched) => {
    assert.match(patched[0].content, /Number\(input\)/);
    return { findings: [] };
  } });
  assert.equal(result.application.length, 1);
  await assert.rejects(store.verify({ snapshotId: second.snapshotId,
    scan: async () => ({ findings: [] }) }), /Select at least one approved/);
});

test("review ownership blocks another demo session from decisions, verification, and discard", async () => {
  const store = createPatchReviewStore();
  const review = store.create({ sources, findings: [finding], finding, proposals,
    ownerId: "session-one" });
  assert.throws(() => store.decide({ snapshotId: review.snapshotId,
    proposalId: review.proposals[0].id, decision: "approved", ownerId: "session-two" }),
  { status: 404 });
  await assert.rejects(store.verify({ snapshotId: review.snapshotId,
    ownerId: "session-two", scan: async () => ({ findings: [] }) }), { status: 404 });
  assert.throws(() => store.discard({ snapshotId: review.snapshotId,
    ownerId: "session-two" }), { status: 404 });
  store.decide({ snapshotId: review.snapshotId, proposalId: review.proposals[0].id,
    decision: "approved", ownerId: "session-one" });
  assert.equal((await store.verify({ snapshotId: review.snapshotId, ownerId: "session-one",
    scan: async () => ({ findings: [] }) })).application.length, 1);
});

test("real Semgrep re-scan detects the synthetic rule before and after an isolated edit", async () => {
  const before = await scanWithSemgrep([sources[0]]);
  assert.equal(before.findings.some((item) => item.rule.endsWith("unsafe-eval")), true);
  const patched = applyApprovedChanges([sources[0]], [proposals[0]]).patched;
  const after = await scanWithSemgrep(patched);
  assert.equal(after.findings.some((item) => item.rule.endsWith("unsafe-eval")), false);
  assert.match(sources[0].content, /eval\(input\)/);
});

test("patch API rejects malformed JSON and unknown snapshots", async () => {
  const server = app.listen(0, "127.0.0.1");
  try {
    await new Promise((resolve) => server.once("listening", resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const malformed = await fetch(`${base}/api/patch/verify`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{" });
    assert.equal(malformed.status, 400);
    const unknown = await fetch(`${base}/api/patch/verify`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ snapshotId: "00000000-0000-0000-0000-000000000000" }),
    });
    assert.equal(unknown.status, 410);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
