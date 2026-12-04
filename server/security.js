import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";

const HOUR = 60 * 60_000;
const SESSION_MS = 30 * 60_000;
const LOGIN_WINDOW_MS = 10 * 60_000;
const MAX_SESSIONS = 16;
const MAX_BUCKETS = 256;

export class AccessError extends Error {
  constructor(message, status = 401, retryAfter = 0) {
    super(message);
    this.name = "AccessError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export class BusyError extends Error {
  constructor() {
    super("The demo is busy. Retry in a few seconds.");
    this.name = "BusyError";
    this.status = 503;
    this.retryAfter = 5;
  }
}

const digest = (value) => createHash("sha256").update(value).digest();
const tokenKey = (token) => digest(token).toString("hex");

export function createGate(limit = 1) {
  let active = 0;
  return {
    get active() { return active; },
    acquire() {
      if (active >= limit) throw new BusyError();
      active++;
      let released = false;
      return () => {
        if (!released) { released = true; active--; }
      };
    },
    async run(operation) {
      const release = this.acquire();
      try { return await operation(); } finally { release(); }
    },
  };
}

export function createDemoSecurity({
  accessCode = process.env.DEMO_ACCESS_CODE,
  publicAccess = process.env.PUBLIC_DEMO_ACCESS === "true",
  production = process.env.NODE_ENV === "production",
  now = () => Date.now(),
} = {}) {
  if (production && !publicAccess && (typeof accessCode !== "string" ||
      accessCode.length < 20 || accessCode.length > 128)) {
    throw new Error("Production requires a DEMO_ACCESS_CODE of 20–128 characters.");
  }
  const passwordRequired = !publicAccess && typeof accessCode === "string" && accessCode.length > 0;
  const enabled = publicAccess || passwordRequired;
  const expected = passwordRequired ? digest(accessCode) : null;
  const sessions = new Map();
  const buckets = new Map();

  function prune() {
    for (const [key, session] of sessions) {
      if (session.expiresAt <= now()) sessions.delete(key);
    }
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= now()) buckets.delete(key);
    }
  }

  function charge(entries, windowMs) {
    prune();
    let retryAfter = 0;
    for (const { key, limit } of entries) {
      const bucket = buckets.get(key);
      if (bucket && bucket.count >= limit) {
        retryAfter = Math.max(retryAfter, Math.ceil((bucket.resetAt - now()) / 1000));
      }
    }
    if (retryAfter) throw new AccessError("Demo request limit reached. Retry later.", 429, retryAfter);
    const newKeys = entries.filter(({ key }) => !buckets.has(key));
    if (buckets.size + newKeys.length > MAX_BUCKETS) {
      throw new AccessError("Demo request limit reached. Retry later.", 429, 60);
    }
    for (const { key } of entries) {
      const bucket = buckets.get(key);
      if (bucket) bucket.count++;
      else {
        buckets.set(key, { count: 1, resetAt: now() + windowMs });
      }
    }
  }

  return {
    enabled,
    passwordRequired,
    login(code, peer = "unknown") {
      if (!enabled) return { authRequired: false };
      const client = String(peer).slice(0, 100);
      charge([{ key: `login:${client}`, limit: publicAccess ? 4 : 20 },
        { key: "login:global", limit: publicAccess ? 24 : 60 }], LOGIN_WINDOW_MS);
      if (passwordRequired && (typeof code !== "string" || code.length > 128 ||
          !timingSafeEqual(digest(code), expected))) {
        throw new AccessError("Invalid demo access code.");
      }
      prune();
      if (sessions.size >= MAX_SESSIONS) {
        throw new AccessError("Demo session capacity reached. Retry later.", 429, 60);
      }
      const token = randomBytes(32).toString("base64url");
      const expiresAt = now() + SESSION_MS;
      sessions.set(tokenKey(token), { id: randomUUID(), peer: client, expiresAt });
      return { authRequired: passwordRequired, token, expiresAt };
    },
    authenticate(header) {
      if (!enabled) return { id: "local-demo" };
      const match = typeof header === "string" && /^Bearer ([A-Za-z0-9_-]{43})$/.exec(header);
      if (!match) throw new AccessError("A visitor session is required.");
      prune();
      const session = sessions.get(tokenKey(match[1]));
      if (!session) throw new AccessError("Visitor session expired. Refresh to start a new session.");
      return session;
    },
    limit(session, path) {
      if (!enabled) return;
      const known = new Set([
        "/api/scan", "/api/github/scan", "/api/investigate", "/api/github/investigate",
        "/api/agent/investigate", "/api/github/agent/investigate",
        "/api/fix/propose", "/api/github/fix/propose",
        "/api/patch/decision", "/api/patch/verify", "/api/patch/discard",
      ]);
      const endpoint = known.has(path) ? path : "unknown";
      const group = endpoint.includes("investigate") || endpoint.includes("fix/propose")
        ? "ai" : endpoint.startsWith("/api/patch/") ? "patch" : "scan";
      const perClient = { ai: 4, scan: 12, patch: 60 }[group];
      const global = { ai: 16, scan: 60, patch: 240 }[group];
      charge([
        { key: `client:${session.id}:${endpoint}`, limit: perClient },
        { key: `client:${session.id}:${group}`, limit: perClient },
        { key: `peer:${session.peer}:${group}`, limit: perClient },
        { key: `global:${group}`, limit: global },
      ], HOUR);
    },
  };
}
