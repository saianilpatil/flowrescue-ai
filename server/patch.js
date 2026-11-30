import { randomUUID } from "node:crypto";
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

const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const validId = (value) => typeof value === "string" && /^[a-f0-9-]{36}$/.test(value);

function linesOf(content) {
  const lines = content.split("\n");
  if (lines.at(-1) === "") lines.pop();
  return lines;
}

function findingKey(finding) {
  return `${finding.rule}\0${finding.file}`;
}

export function compareFindings(before, after) {
  // Pair identical rule/file occurrences. Line movement from a patch does not
  // turn a persisting finding into a false "resolved" plus "new" pair.
  const buckets = new Map();
  for (const finding of before) {
    const key = findingKey(finding);
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(finding);
  }
  const remaining = [];
  const newlyIntroduced = [];
  for (const finding of after) {
    const bucket = buckets.get(findingKey(finding));
    if (bucket?.length) {
      remaining.push({ before: bucket.shift(), after: finding });
    } else {
      newlyIntroduced.push(finding);
    }
  }
  return { resolved: [...buckets.values()].flat(), remaining, newlyIntroduced };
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

export function createPatchReviewStore({ now = () => Date.now(), ttlMs = TTL_MS } = {}) {
  const reviews = new Map();
  const prune = () => {
    for (const [id, review] of reviews) if (now() >= review.expiresAt) reviews.delete(id);
  };
  const get = (snapshotId) => {
    if (!validId(snapshotId)) throw new PatchReviewError("Invalid snapshot ID.");
    const review = reviews.get(snapshotId);
    if (!review || now() >= review.expiresAt) {
      reviews.delete(snapshotId);
      throw new PatchReviewError("The project snapshot expired or was discarded. Generate a new proposal.", 410);
    }
    return review;
  };
  return {
    create({ sources, findings, finding, proposals }) {
      prune();
      if (reviews.size >= MAX_SNAPSHOTS) {
        throw new PatchReviewError("Too many active reviews. Discard one or wait for expiry.", 429);
      }
      if (!Array.isArray(sources) || !Array.isArray(findings) || !Array.isArray(proposals) ||
          !proposals.length || sources.reduce((size, source) =>
            size + Buffer.byteLength(source.content || "", "utf8"), 0) > MAX_SOURCE_BYTES) {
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
        expiresAt: now() + ttlMs,
        sources: Object.freeze(sourceCopy), findings: Object.freeze(findings.map((item) => Object.freeze({ ...item }))),
        finding: Object.freeze({ ...finding }), proposals: Object.freeze(proposalCopy),
        decisions: new Map(proposalCopy.map((proposal) => [proposal.id, "pending"])),
      });
      return { snapshotId, proposals: proposalCopy, expiresAt: reviews.get(snapshotId).expiresAt };
    },
    decide({ snapshotId, proposalId, decision }) {
      const review = get(snapshotId);
      if (!validId(proposalId) || !review.decisions.has(proposalId) ||
          !["approved", "rejected"].includes(decision)) {
        throw new PatchReviewError("Choose Approve or Reject for a proposal in this snapshot.");
      }
      review.decisions.set(proposalId, decision);
      return { proposalId, status: decision };
    },
    async verify({ snapshotId, scan }) {
      const review = get(snapshotId);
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
      const { patched, patches } = applyApprovedChanges(review.sources, approved);
      const after = await scan(patched);
      if (!after || !Array.isArray(after.findings)) {
        throw new PatchReviewError("Semgrep verification did not return findings.", 503);
      }
      return {
        application: patches,
        decisions: review.proposals.map((proposal) => ({ id: proposal.id, path: proposal.path,
          status: review.decisions.get(proposal.id) })),
        beforeCount: review.findings.length,
        afterCount: after.findings.length,
        ...compareFindings(review.findings, after.findings),
        warning: "A disappeared Semgrep finding is not proof of a secure fix. Review the patch and test it in a trusted environment.",
      };
    },
    discard({ snapshotId }) {
      get(snapshotId);
      reviews.delete(snapshotId);
      return { discarded: true };
    },
  };
}
