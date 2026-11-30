import { randomUUID } from "node:crypto";
import { createHash } from "node:crypto";
import { validateFixBundle, ProposalValidationError, safePath } from "./fix.js";

const TTL_MS = 15 * 60_000;
const MAX_SNAPSHOTS = 4;
const MAX_SOURCE_BYTES = 12 * 1024 * 1024;

export class PatchReviewError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "PatchReviewError";
    this.status = status;
  }
}

const validId = (value) => typeof value === "string" && /^[a-f0-9-]{36}$/.test(value);

function linesOf(content) {
  const lines = content.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

function findingKey(finding) {
  return `${finding.rule}\0${finding.file}`;
}

function hash(value) {
  return createHash("sha256").update(value).digest("hex").slice(0, 24);
}

export function findingFingerprint(content, startLine, endLine = startLine,
  startColumn, endColumn) {
  if (typeof content !== "string" || !Number.isInteger(startLine) ||
      !Number.isInteger(endLine) || startLine < 1 || endLine < startLine) return null;
  const lines = linesOf(content).slice(startLine - 1, endLine);
  if (Number.isInteger(startColumn) && startColumn > 0 &&
      Number.isInteger(endColumn) && endColumn > 0 && lines.length) {
    if (lines.length === 1) {
      lines[0] = lines[0].slice(startColumn - 1, endColumn - 1);
    } else {
      lines[0] = lines[0].slice(startColumn - 1);
      lines[lines.length - 1] = lines[lines.length - 1].slice(0, endColumn - 1);
    }
  }
  const span = lines.join("\n").replace(/\s+/g, " ").trim();
  return span ? hash(span) : null;
}

export function findingIdentity(finding) {
  return hash([finding.file, finding.rule, finding.line,
    finding.column ?? "", finding.endLine ?? finding.line,
    finding.endColumn ?? "", finding.fingerprint ?? ""].join("\0"));
}

function expectedLocation(finding, patches) {
  let offset = 0;
  const changes = patches.filter((patch) => patch.path === finding.file)
    .sort((a, b) => a.startLine - b.startLine);
  for (const patch of changes) {
    const replacementLines = linesOf(patch.replacement).length;
    if (finding.line < patch.startLine) break;
    if (finding.line <= patch.endLine) {
      return { start: patch.startLine + offset,
        end: patch.startLine + offset + replacementLines - 1, edited: true };
    }
    offset += replacementLines - (patch.endLine - patch.startLine + 1);
  }
  return { start: finding.line + offset, end: finding.line + offset, edited: false };
}

export function compareFindings(before, after, patches = []) {
  const usedBefore = new Set();
  const usedAfter = new Set();
  const remaining = [];
  const ambiguous = [];
  const match = (i, j, evidence) => {
    usedBefore.add(i);
    usedAfter.add(j);
    remaining.push({ before: before[i], after: after[j], evidence });
  };
  // Stable matched-source fingerprints survive line shifts. Prefer the closest
  // expected location when identical code occurs more than once.
  for (let i = 0; i < before.length; i++) {
    const old = before[i];
    if (!old.fingerprint) continue;
    const location = expectedLocation(old, patches);
    const candidates = after.map((item, index) => ({ item, index }))
      .filter(({ item, index }) => !usedAfter.has(index) &&
        findingKey(item) === findingKey(old) && item.fingerprint === old.fingerprint &&
        item.line >= location.start && item.line <= location.end)
      .sort((a, b) => (Math.abs(a.item.line - location.start) * 1000 +
        Math.abs((a.item.column ?? 0) - (old.column ?? 0))) -
        (Math.abs(b.item.line - location.start) * 1000 +
        Math.abs((b.item.column ?? 0) - (old.column ?? 0))));
    if (candidates.length) match(i, candidates[0].index, "source fingerprint");
  }
  // The same source text can be relocated beyond a mapped edit. Keep its
  // identity linked, but mark the unexplained move as uncertain.
  for (let i = 0; i < before.length; i++) {
    if (usedBefore.has(i) || !before[i].fingerprint) continue;
    const j = after.findIndex((item, index) => !usedAfter.has(index) &&
      findingKey(item) === findingKey(before[i]) &&
      item.fingerprint === before[i].fingerprint);
    if (j !== -1) {
      usedBefore.add(i);
      usedAfter.add(j);
      ambiguous.push({ before: before[i], after: after[j] });
    }
  }
  // An edit can change the matched text while the same rule remains in that
  // exact edited range. Pair only unambiguous one-to-one locations.
  for (let i = 0; i < before.length; i++) {
    if (usedBefore.has(i)) continue;
    const old = before[i];
    const location = expectedLocation(old, patches);
    const candidates = after.map((item, index) => ({ item, index }))
      .filter(({ item, index }) => !usedAfter.has(index) &&
        findingKey(item) === findingKey(old) &&
        item.line >= location.start && item.line <= location.end &&
        (location.edited || !old.fingerprint || !item.fingerprint ||
          old.fingerprint === item.fingerprint));
    if (candidates.length === 1) match(i, candidates[0].index, "mapped location");
  }
  // Same rule/file but no dependable identity: do not assert either removal or
  // introduction. Expose the uncertainty instead of guessing.
  for (let i = 0; i < before.length; i++) {
    if (usedBefore.has(i)) continue;
    const j = after.findIndex((item, index) => !usedAfter.has(index) &&
      findingKey(item) === findingKey(before[i]));
    if (j !== -1) {
      usedBefore.add(i);
      usedAfter.add(j);
      ambiguous.push({ before: before[i], after: after[j] });
    }
  }
  const resolved = before.filter((_, index) => !usedBefore.has(index));
  const newlyIntroduced = [];
  after.forEach((finding, index) => { if (!usedAfter.has(index)) newlyIntroduced.push(finding); });
  return { resolved, remaining, ambiguous, newlyIntroduced };
}

export function applyApprovedChanges(sources, proposals) {
  if (!Array.isArray(sources) || !Array.isArray(proposals) || !proposals.length) {
    throw new PatchReviewError("Select at least one approved proposal.");
  }
  const sourceMap = new Map(sources.map((source) => [source.name, source]));
  if (sourceMap.size !== sources.length) {
    throw new PatchReviewError("Duplicate project source paths are not allowed.");
  }
  const byPath = new Map();
  for (const proposal of proposals) {
    const source = sourceMap.get(proposal.path);
    if (!safePath(proposal.path) || !source || typeof source.content !== "string" || !Number.isInteger(proposal.startLine) ||
        !Number.isInteger(proposal.endLine) || proposal.startLine < 1 ||
        proposal.endLine < proposal.startLine || typeof proposal.original !== "string" ||
        typeof proposal.replacement !== "string") {
      throw new PatchReviewError("The approved proposal does not match a validated project file.");
    }
    const lines = linesOf(source.content);
    if (proposal.endLine > lines.length ||
        lines.slice(proposal.startLine - 1, proposal.endLine).join("\n") !== proposal.original) {
      throw new PatchReviewError("The original source changed; no patch was applied.", 409);
    }
    if (!byPath.has(proposal.path)) byPath.set(proposal.path, []);
    byPath.get(proposal.path).push(proposal);
  }
  const patches = [];
  const patched = sources.map((source) => {
    const changes = byPath.get(source.name);
    if (!changes) return { ...source };
    const sorted = [...changes].sort((a, b) => a.startLine - b.startLine);
    for (let index = 1; index < sorted.length; index++) {
      if (sorted[index].startLine <= sorted[index - 1].endLine) {
        throw new PatchReviewError("Approved edits overlap or conflict.", 409);
      }
    }
    const lines = linesOf(source.content);
    for (const change of [...sorted].reverse()) {
      lines.splice(change.startLine - 1, change.endLine - change.startLine + 1,
        ...linesOf(change.replacement));
      patches.push({ path: source.name, startLine: change.startLine,
        endLine: change.endLine, original: change.original, replacement: change.replacement });
    }
    return { ...source, content: lines.join("\n") + (source.content.endsWith("\n") ? "\n" : "") };
  });
  return { patched, patches: patches.reverse() };
}

export function createPatchReviewStore({ now = () => Date.now(), ttlMs = TTL_MS,
  maxSourceBytes = MAX_SOURCE_BYTES } = {}) {
  const reviews = new Map();
  const prune = () => {
    for (const [id, review] of reviews) if (now() >= review.expiresAt) reviews.delete(id);
  };
  const get = (snapshotId, ownerId) => {
    if (!validId(snapshotId)) throw new PatchReviewError("Invalid snapshot ID.");
    const review = reviews.get(snapshotId);
    if (!review || now() >= review.expiresAt) {
      reviews.delete(snapshotId);
      throw new PatchReviewError("The project snapshot expired or was discarded. Generate a new proposal.", 410);
    }
    if (review.ownerId !== ownerId) {
      throw new PatchReviewError("Project snapshot not found for this session.", 404);
    }
    return review;
  };
  return {
    create({ sources, findings, finding, proposals, ownerId }) {
      prune();
      if (reviews.size >= MAX_SNAPSHOTS) {
        throw new PatchReviewError("Too many active reviews. Discard one or wait for expiry.", 429);
      }
      if (!Array.isArray(sources) || !Array.isArray(findings) || !Array.isArray(proposals) ||
          !proposals.length || sources.reduce((size, source) =>
            size + Buffer.byteLength(source.content || "", "utf8"), 0) > maxSourceBytes) {
        throw new PatchReviewError("Project is too large for an isolated patch review.", 413);
      }
      if (new Set(sources.map((source) => source.name)).size !== sources.length) {
        throw new PatchReviewError("Duplicate project source paths are not allowed.");
      }
      const sourceCopy = sources.map(({ name, content }) => Object.freeze({ name, content }));
      const proposalCopy = proposals.map((proposal) => Object.freeze({ ...proposal, id: randomUUID() }));
      // Revalidate before storing, then revalidate again when verification is requested.
      validateFixBundle({ proposals: proposalCopy }, finding, sourceCopy,
        proposalCopy.map((proposal) => proposal.path));
      const snapshotId = randomUUID();
      reviews.set(snapshotId, {
        ownerId,
        expiresAt: now() + ttlMs,
        sources: Object.freeze(sourceCopy), findings: Object.freeze(findings.map((item) => Object.freeze({ ...item }))),
        finding: Object.freeze({ ...finding }), proposals: Object.freeze(proposalCopy),
        decisions: new Map(proposalCopy.map((proposal) => [proposal.id, "pending"])),
        revision: 0,
      });
      return { snapshotId, proposals: proposalCopy, expiresAt: reviews.get(snapshotId).expiresAt };
    },
    decide({ snapshotId, proposalId, decision, ownerId }) {
      const review = get(snapshotId, ownerId);
      if (!validId(proposalId) || !review.decisions.has(proposalId) ||
          !["approved", "rejected"].includes(decision)) {
        throw new PatchReviewError("Choose Approve or Reject for a proposal in this snapshot.");
      }
      review.decisions.set(proposalId, decision);
      review.revision++;
      return { proposalId, status: decision };
    },
    async verify({ snapshotId, scan, ownerId }) {
      const review = get(snapshotId, ownerId);
      if (typeof scan !== "function") throw new PatchReviewError("Scanner is unavailable.", 503);
      const validated = validateFixBundle({ proposals: review.proposals }, review.finding,
        review.sources, review.proposals.map((proposal) => proposal.path));
      // The stored proposal data, including the server-generated diff, is immutable.
      for (let i = 0; i < validated.proposals.length; i++) {
        if (validated.proposals[i].diff !== review.proposals[i].diff) {
          throw new ProposalValidationError("shape");
        }
      }
      const approved = validated.proposals.filter((_, index) =>
        review.decisions.get(review.proposals[index].id) === "approved");
      const revision = review.revision;
      const decisions = review.proposals.map((proposal) => ({ id: proposal.id, path: proposal.path,
        status: review.decisions.get(proposal.id) }));
      const { patched, patches } = applyApprovedChanges(review.sources, approved);
      const after = await scan(patched);
      if (get(snapshotId, ownerId) !== review || review.revision !== revision) {
        throw new PatchReviewError("Review decisions changed during verification. Run verification again.", 409);
      }
      if (!after || !Array.isArray(after.findings)) {
        throw new PatchReviewError("Semgrep verification did not return findings.", 503);
      }
      return {
        application: patches,
        decisions,
        beforeCount: review.findings.length,
        afterCount: after.findings.length,
        ...compareFindings(review.findings, after.findings, patches),
        warning: "A disappeared Semgrep finding is not proof of a secure fix. Review the patch and test it in a trusted environment.",
      };
    },
    discard({ snapshotId, ownerId }) {
      get(snapshotId, ownerId);
      reviews.delete(snapshotId);
      return { discarded: true };
    },
  };
}
