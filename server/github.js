const MB = 1024 * 1024;
export const MAX_GITHUB_ARCHIVE = 25 * MB;
const MAX_METADATA = MB;
const DOWNLOAD_TIMEOUT_MS = 45_000;

export class GitHubImportError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = "GitHubImportError";
    this.status = status;
  }
}

export function parseRepositoryUrl(input) {
  if (typeof input !== "string" || input.length > 300) {
    throw new GitHubImportError("Enter a valid public GitHub repository URL.");
  }

  let url;
  try {
    url = new URL(input.trim());
  } catch {
    throw new GitHubImportError("Invalid GitHub URL.");
  }

  if (url.protocol !== "https:" || url.hostname !== "github.com" ||
      url.port || url.username || url.password || url.search || url.hash) {
    throw new GitHubImportError("Use an HTTPS github.com repository URL without credentials, query, or fragment.");
  }

  const match = /^\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))\/([A-Za-z0-9._-]{1,100})\/?$/.exec(url.pathname);
  if (!match || match[2] === "." || match[2] === ".." || match[2].startsWith(".")) {
    throw new GitHubImportError("Use a repository URL like https://github.com/owner/repo.");
  }

  const owner = match[1];
  const repo = match[2].endsWith(".git") ? match[2].slice(0, -4) : match[2];
  if (!repo || repo.endsWith(".")) {
    throw new GitHubImportError("Invalid GitHub repository name.");
  }
  return { owner, repo, project: `${owner}/${repo}` };
}

async function readBounded(response, maxBytes, label) {
  if (!response.body) throw new GitHubImportError("GitHub returned an empty response.", 502);
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > maxBytes) {
    await response.body.cancel();
    throw new GitHubImportError(`${label} exceeds its download limit.`, 413);
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > maxBytes) {
      throw new GitHubImportError(`${label} exceeds its download limit.`, 413);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function checkDownloadUrl(url, first, owner, repo) {
  if (url.protocol !== "https:" || url.port || url.username || url.password ||
      url.search || url.hash ||
      url.hostname !== (first ? "api.github.com" : "codeload.github.com") ||
      (!first && !url.pathname.toLowerCase().startsWith(`/${owner}/${repo}/`.toLowerCase()))) {
    throw new GitHubImportError("GitHub returned an unsafe archive redirect.", 502);
  }
}

// GitHub's unauthenticated metadata API has a small, shared rate limit on
// free hosts. GitHub's HEAD archive URL resolves the repository's default
// branch without metadata. Accept only its direct codeload commit redirect.
async function downloadDefaultArchiveWithoutApi(parsed, fetchImpl, headers, signal, archiveLimit) {
  const headUrl = `https://github.com/${parsed.owner}/${parsed.repo}/archive/HEAD.zip`;
  const headResponse = await fetchImpl(headUrl, { headers, redirect: "manual", signal });
  if (headResponse.status === 404) {
    throw new GitHubImportError("Public GitHub repository not found.", 404);
  }
  if (headResponse.status === 403 || headResponse.status === 429) {
    throw new GitHubImportError("GitHub rate limit reached. Try again later.", 429);
  }
  if (headResponse.status !== 302) {
    throw new GitHubImportError("Unable to resolve the GitHub default branch archive.", 502);
  }
  const location = headResponse.headers.get("location");
  await headResponse.body?.cancel();
  if (!location) throw new GitHubImportError("GitHub archive redirect is missing.", 502);
  const archiveUrl = new URL(location, headUrl);
  checkDownloadUrl(archiveUrl, false, parsed.owner, parsed.repo);
  const parts = archiveUrl.pathname.split("/");
  if (parts.length !== 5 || parts[1].toLowerCase() !== parsed.owner.toLowerCase() ||
      parts[2].toLowerCase() !== parsed.repo.toLowerCase() || parts[3] !== "zip" ||
      !/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(parts[4])) {
    throw new GitHubImportError("GitHub returned an unsafe archive redirect.", 502);
  }
  const response = await fetchImpl(archiveUrl, { headers, redirect: "manual", signal });
  if (response.status === 403 || response.status === 429) {
    throw new GitHubImportError("GitHub rate limit reached. Try again later.", 429);
  }
  if (response.status === 404) {
    throw new GitHubImportError("GitHub repository archive not found.", 404);
  }
  if (!response.ok) throw new GitHubImportError("Unable to download GitHub archive.", 502);
  return { project: parsed.project, buffer: await readBounded(response, archiveLimit, "GitHub archive") };
}

export async function downloadPublicRepository(input, { fetchImpl = fetch,
  timeoutMs = DOWNLOAD_TIMEOUT_MS, maxArchiveBytes = MAX_GITHUB_ARCHIVE } = {}) {
  const parsed = parseRepositoryUrl(input);
  const archiveLimit = Number.isInteger(maxArchiveBytes) && maxArchiveBytes > 0
    ? Math.min(maxArchiveBytes, MAX_GITHUB_ARCHIVE) : MAX_GITHUB_ARCHIVE;
  const signal = AbortSignal.timeout(Math.min(DOWNLOAD_TIMEOUT_MS,
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DOWNLOAD_TIMEOUT_MS));
  const headers = {
    Accept: "application/vnd.github+json",
    "User-Agent": "FlowRescue-AI",
  };

  try {
    const metadataResponse = await fetchImpl(
      `https://api.github.com/repos/${parsed.owner}/${parsed.repo}`,
      { headers, redirect: "manual", signal }
    );
    if (metadataResponse.status === 404) {
      throw new GitHubImportError("Public GitHub repository not found.", 404);
    }
    if (metadataResponse.status === 403 || metadataResponse.status === 429) {
      await metadataResponse.body?.cancel();
      return downloadDefaultArchiveWithoutApi(parsed, fetchImpl, headers, signal, archiveLimit);
    }
    if (!metadataResponse.ok) {
      throw new GitHubImportError("Unable to verify the GitHub repository.", 502);
    }
    const metadata = JSON.parse((await readBounded(metadataResponse, MAX_METADATA, "GitHub metadata")).toString("utf8"));
    if (metadata.private !== false || !metadata.default_branch ||
        typeof metadata.default_branch !== "string") {
      throw new GitHubImportError("Only public GitHub repositories with a default branch are supported.");
    }

    let archiveUrl = new URL(`https://api.github.com/repos/${parsed.owner}/${parsed.repo}/zipball/${encodeURIComponent(metadata.default_branch)}`);
    for (let redirect = 0; redirect < 3; redirect++) {
      checkDownloadUrl(archiveUrl, redirect === 0, parsed.owner, parsed.repo);
      const response = await fetchImpl(archiveUrl, {
        headers, redirect: "manual", signal,
      });
      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (!location) throw new GitHubImportError("GitHub archive redirect is missing.", 502);
        archiveUrl = new URL(location, archiveUrl);
        checkDownloadUrl(archiveUrl, false, parsed.owner, parsed.repo);
        await response.body?.cancel();
        continue;
      }
      if (response.status === 403 || response.status === 429) {
        throw new GitHubImportError("GitHub rate limit reached. Try again later.", 429);
      }
      if (response.status === 404) {
        throw new GitHubImportError("GitHub repository archive not found.", 404);
      }
      if (!response.ok) throw new GitHubImportError("Unable to download GitHub archive.", 502);
      return { project: parsed.project, buffer: await readBounded(response, archiveLimit, "GitHub archive") };
    }
    throw new GitHubImportError("GitHub archive redirected too many times.", 502);
  } catch (error) {
    if (error instanceof GitHubImportError) throw error;
    if (signal.aborted) throw new GitHubImportError("GitHub download timed out.", 504);
    if (error instanceof SyntaxError) throw new GitHubImportError("GitHub returned invalid repository metadata.", 502);
    throw new GitHubImportError("Unable to reach GitHub.", 502);
  }
}
