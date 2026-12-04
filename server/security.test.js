import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { app } from "./index.js";
import { createDemoSecurity, createGate } from "./security.js";
import { validateFixBundle } from "./fix.js";

const CODE = "synthetic-demo-code-1234567890";

test("production access code requirements, expiry, login limits, and per-session quotas", () => {
  assert.throws(() => createDemoSecurity({ production: true, accessCode: "short" }), /DEMO_ACCESS_CODE/);
  let now = 0;
  const security = createDemoSecurity({ accessCode: CODE, now: () => now });
  assert.throws(() => security.authenticate(undefined), { status: 401 });
  assert.throws(() => security.login("wrong", "client-a"), { status: 401 });
  const first = security.login(CODE, "client-a");
  const second = security.login(CODE, "client-b");
  assert.notEqual(first.token, second.token);
  const session = security.authenticate(`Bearer ${first.token}`);
  for (let i = 0; i < 4; i++) security.limit(session, "/api/fix/propose");
  assert.throws(() => security.limit(session, "/api/agent/investigate"),
    { status: 429 });
  now = 30 * 60_000;
  assert.throws(() => security.authenticate(`Bearer ${first.token}`), { status: 401 });
});

test("login guesses and global AI quota are bounded", () => {
  const security = createDemoSecurity({ accessCode: CODE });
  for (let i = 0; i < 20; i++) {
    assert.throws(() => security.login("bad", "one-peer"), { status: 401 });
  }
  assert.throws(() => security.login(CODE, "one-peer"), { status: 429 });
  for (let client = 0; client < 4; client++) {
    const login = security.login(CODE, `peer-${client}`);
    const session = security.authenticate(`Bearer ${login.token}`);
    for (let i = 0; i < 4; i++) security.limit(session, "/api/fix/propose");
  }
  const extra = security.login(CODE, "peer-extra");
  assert.throws(() => security.limit(security.authenticate(`Bearer ${extra.token}`),
    "/api/fix/propose"), { status: 429 });
});

test("public visitors receive separate expiring sessions and cannot bypass peer quotas", () => {
  let now = 0;
  const security = createDemoSecurity({ production: true, publicAccess: true,
    accessCode: undefined, now: () => now });
  assert.equal(security.passwordRequired, false);
  assert.throws(() => security.authenticate(undefined), { status: 401 });
  const first = security.login(undefined, "visitor-ip");
  const second = security.login(undefined, "visitor-ip");
  assert.equal(first.authRequired, false);
  assert.notEqual(first.token, second.token);
  const a = security.authenticate(`Bearer ${first.token}`);
  const b = security.authenticate(`Bearer ${second.token}`);
  assert.notEqual(a.id, b.id);
  for (let i = 0; i < 4; i++) security.limit(i % 2 ? a : b, "/api/fix/propose");
  assert.throws(() => security.limit(a, "/api/agent/investigate"), { status: 429 });
  security.login(undefined, "visitor-ip");
  security.login(undefined, "visitor-ip");
  assert.throws(() => security.login(undefined, "visitor-ip"), { status: 429 });
  now = 30 * 60_000;
  assert.throws(() => security.authenticate(`Bearer ${first.token}`), { status: 401 });
});

test("concurrency gate rejects excess work and releases after success or failure", async () => {
  const gate = createGate(1);
  const release = gate.acquire();
  assert.throws(() => gate.acquire(), { status: 503 });
  release();
  release();
  assert.equal(gate.active, 0);
  await assert.rejects(gate.run(async () => { throw new Error("work failed"); }), /work failed/);
  assert.equal(gate.active, 0);
  assert.equal(await gate.run(async () => "ready"), "ready");
});

test("HTTP access gate, CORS, body limits, rejected uploads, and review ownership", async () => {
  const originalSecurity = app.locals.security;
  const originalServices = app.locals.services;
  const originalGates = app.locals.gates;
  const archive = await readFile(new URL("../samples/json-profile-demo.zip", import.meta.url));
  const finding = { rule: "rules.unsafe-eval", file: "parse-profile.js", line: 3,
    severity: "high", description: "synthetic eval", status: "potential_issue" };
  app.locals.security = createDemoSecurity({ accessCode: CODE });
  app.locals.services = {
    ...originalServices,
    hasModel: true,
    scanWithSemgrep: async () => ({ filesScanned: 1, findings: [finding] }),
    runSecurityAgent: async () => ({ status: "complete", analysis: "Synthetic investigation.",
      steps: [{ tool: "read_project_file", path: "parse-profile.js", success: true }], model: "scripted" }),
    generateFixProposal: async (selected, sources) => validateFixBundle({ proposals: [{
      path: "parse-profile.js", startLine: 3, endLine: 3,
      original: '  return eval("(" + input + ")");',
      replacement: "  return JSON.parse(input);", vulnerability: "Dynamic execution of input.",
      explanation: "Parse JSON data without executing JavaScript code.",
      intendedBehavior: "Convert JSON text into the corresponding object.",
      assumptions: "The synthetic caller supplies JSON text only.",
      sideEffects: "JavaScript expressions outside JSON are rejected.",
      verification: "Review expected inputs and static scan output.",
      limitations: "Synthetic proposal requires human review.",
    }] }, selected, sources),
  };
  const server = app.listen(0, "127.0.0.1");
  try {
    await new Promise((resolve) => server.once("listening", resolve));
    const base = `http://127.0.0.1:${server.address().port}`;
    const json = async (path, body, token) => {
      const response = await fetch(`${base}${path}`, { method: "POST",
        headers: { "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify(body) });
      return { status: response.status, body: await response.json(), headers: response.headers };
    };
    const zip = async (path, token, buffer = archive) => {
      const form = new FormData();
      form.append("project", new Blob([buffer]), "demo.zip");
      const response = await fetch(`${base}${path}`, { method: "POST",
        headers: token ? { Authorization: `Bearer ${token}` } : {}, body: form });
      return { status: response.status, body: await response.json() };
    };
    assert.equal((await zip("/api/scan")).status, 401);
    assert.equal((await fetch(`${base}/api/access`).then((res) => res.json())).authRequired, true);
    const bad = await json("/api/session", { code: "wrong" });
    assert.equal(bad.status, 401);
    const loginA = await json("/api/session", { code: CODE });
    const loginB = await json("/api/session", { code: CODE });
    assert.equal(loginA.status, 200);
    const a = loginA.body.token;
    const b = loginB.body.token;
    const workingAgent = app.locals.services.runSecurityAgent;
    app.locals.services.runSecurityAgent = async () => {
      throw Object.assign(new Error(JSON.stringify({ error: { status: "FAILED_PRECONDITION",
        message: "User location is not supported for the API use." } })),
      { name: "ApiError", status: 400 });
    };
    try {
      const unavailable = await zip("/api/agent/investigate", a);
      assert.equal(unavailable.status, 502);
      assert.match(unavailable.body.error, /network location/);
      assert.doesNotMatch(unavailable.body.error, /FAILED_PRECONDITION/);
    } finally {
      app.locals.services.runSecurityAgent = workingAgent;
    }
    assert.equal((await zip("/api/scan", a)).status, 200);
    assert.equal((await zip("/api/scan", a, Buffer.from("not zip"))).status, 400);
    assert.equal((await zip("/api/scan", a, Buffer.alloc(26 * 1024 * 1024))).status, 400);
    assert.equal((await json("/api/github/scan", { repositoryUrl: "x".repeat(2000) }, a)).status, 413);
    const blocked = await fetch(`${base}/api/access`, { headers: { Origin: "https://untrusted.example" } });
    assert.equal(blocked.headers.get("access-control-allow-origin"), null);
    const allowed = await fetch(`${base}/api/access`, { headers: { Origin: "http://localhost:5173" } });
    assert.equal(allowed.headers.get("access-control-allow-origin"), "http://localhost:5173");
    const proposal = await zip("/api/fix/propose", a);
    assert.equal(proposal.status, 200);
    const { snapshotId, proposals } = proposal.body;
    assert.equal((await json("/api/patch/decision", { snapshotId,
      proposalId: proposals[0].id, decision: "approved" }, b)).status, 404);
    assert.equal((await json("/api/patch/verify", { snapshotId }, b)).status, 404);
    assert.equal((await json("/api/patch/discard", { snapshotId }, b)).status, 404);
    assert.equal((await json("/api/patch/decision", { snapshotId,
      proposalId: proposals[0].id, decision: "approved" }, a)).status, 200);
    assert.equal((await json("/api/patch/verify", { snapshotId }, a)).status, 200);
    assert.equal((await json("/api/patch/discard", { snapshotId }, a)).status, 200);
    const release = app.locals.gates.scanner.acquire();
    try {
      const busy = await zip("/api/scan", a);
      assert.equal(busy.status, 503);
    } finally { release(); }
    app.locals.security = createDemoSecurity({ production: true, publicAccess: true,
      accessCode: undefined });
    const publicAccess = await fetch(`${base}/api/access`).then((res) => res.json());
    assert.deepEqual(publicAccess, { authRequired: false, sessionRequired: true });
    assert.equal((await zip("/api/scan")).status, 401);
    const visitorA = await json("/api/session", {});
    const visitorB = await json("/api/session", {});
    assert.equal(visitorA.status, 200);
    assert.equal(visitorB.status, 200);
    assert.notEqual(visitorA.body.token, visitorB.body.token);
    assert.equal((await zip("/api/scan", visitorA.body.token)).status, 200);
    const publicProposal = await zip("/api/fix/propose", visitorA.body.token);
    assert.equal(publicProposal.status, 200);
    assert.equal((await json("/api/patch/decision", { snapshotId: publicProposal.body.snapshotId,
      proposalId: publicProposal.body.proposals[0].id, decision: "approved" },
    visitorB.body.token)).status, 404);
    assert.equal((await json("/api/patch/discard", { snapshotId: publicProposal.body.snapshotId },
      visitorA.body.token)).status, 200);
  } finally {
    app.locals.security = originalSecurity;
    app.locals.services = originalServices;
    app.locals.gates = originalGates;
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});
