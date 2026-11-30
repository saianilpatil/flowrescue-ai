# FlowRescue AI

**A security investigation workspace for the Homingo Hack Days Agents track.** FlowRescue AI scans JavaScript and TypeScript projects for potential security issues, then lets a read-only Gemini agent investigate findings across related files and propose reviewable repairs. Human reviewers can approve individual edits for an isolated Semgrep re-scan.

## The problem

Static analysis can identify suspicious operations, but a finding alone rarely explains whether untrusted input reaches the operation or which other files matter. Developers need a short path from a scan result to an evidence-based investigation.

## The solution

FlowRescue AI accepts a ZIP upload or a public GitHub repository URL. It inspects source files within bounded archive limits and runs local Semgrep rules. For a selected finding, Gemini can analyze a code excerpt or use two controlled, read-only tools to list project files and inspect selected line ranges. The dashboard shows the agent's activity timeline alongside its assessment. Phase 9A adds proposed replacements and unified diffs. Phase 9B lets a reviewer approve or reject each edit and run Semgrep on an isolated patched snapshot.

### Current features

- ZIP upload and public GitHub URL scanning of the repository's default branch.
- Four Semgrep rules for `eval()`, dynamic `Function`, shell execution, and `innerHTML` assignment.
- Findings with rule, severity, file, line, and description.
- Gemini investigation of the first finding using a nearby code excerpt.
- Autonomous investigation that can trace relevant imports and calls across multiple files using `list_project_files` and `read_project_file`.
- An activity timeline and partial-result handling when Gemini becomes temporarily unavailable.
- Read-only fix proposals with original code, replacement code, individually copyable unified diffs, side effects, verification suggestions, and confidence limits.
- Explicit per-file Approve and Reject decisions, with pending status until a reviewer acts.
- Temporary snapshot patch verification with before/after Semgrep counts, disappeared, remaining, and newly detected findings. The original upload and repository stay unchanged.
- Source-aware finding identities and a clearly labeled ambiguous category when a post-patch occurrence cannot be matched confidently.

## Architecture

```mermaid
flowchart LR
  UI[React dashboard] --> API[Express API]
  ZIP[ZIP upload] --> API
  GH[Public GitHub URL] --> DL[Bounded archive download]
  DL --> API
  API --> Inspect[ZIP inspection and source limits]
  Inspect --> SG[Local Semgrep rules]
  SG --> Results[Findings]
  Results --> Gemini[Gemini investigation]
  Inspect --> Gemini
  Gemini --> Fix[Validated fix proposal and diff]
  Fix --> UI
  UI --> Review[Explicit per-file decisions]
  Review --> Snapshot[Isolated source snapshot]
  Snapshot --> SG
  Gemini --> UI
```

| Layer | Technology |
| --- | --- |
| Dashboard | React, TypeScript, Vite |
| API | Node.js, Express, Multer |
| Archive inspection | `yauzl` |
| Static analysis | Semgrep with local YAML rules |
| Investigation | Google Gen AI SDK and Gemini |

## Run locally

Prerequisites: Node.js with built-in `fetch` support, npm, and the `semgrep` executable on your `PATH`. The deterministic archive tests also use the system `zip` command.

```bash
cd server
npm ci
cp .env.example .env
# Add your own Gemini key to server/.env if you want AI investigation.
npm run dev
```

In another terminal:

```bash
cd web
npm ci
npm run dev
```

Open `http://localhost:5173`. The API listens on `127.0.0.1:3001` by default. `PORT` changes the API port, `WEB_ORIGIN` sets its allowed dashboard origin, and `VITE_API_URL` sets the dashboard's API URL when starting Vite. The default configuration needs none of these overrides.

`server/.env.example` contains placeholders only. Keep `server/.env` local. Scanning works without a Gemini key; investigation requires `GEMINI_API_KEY`. You may set `GEMINI_MODEL` to a model available to your account, and `GEMINI_FIX_MODEL` to use a different model for structured fix proposals.

## API

ZIP endpoints accept `multipart/form-data` with a `project` ZIP file. GitHub endpoints accept `application/json` with `{"repositoryUrl":"https://github.com/owner/repo"}`.

| Action | ZIP endpoint | Public GitHub endpoint |
| --- | --- | --- |
| Scan | `POST /api/scan` | `POST /api/github/scan` |
| Investigate selected finding | `POST /api/investigate` | `POST /api/github/investigate` |
| Run read-only agent | `POST /api/agent/investigate` | `POST /api/github/agent/investigate` |
| Propose a fix | `POST /api/fix/propose` | `POST /api/github/fix/propose` |

`GET /health` reports API availability. Investigation and proposal endpoints accept an optional zero-based `findingIndex` query parameter; the server checks that it refers to a finding in the fresh scan. GitHub investigation requests download and scan the current default branch again, so results can change if that branch changes between requests. The fix endpoint runs the read-only agent first and returns its activity steps plus a `proposals` array. Each array item is a separate file edit with its own `original`, `replacement`, and `diff`. The legacy `proposal` field contains the selected finding file's edit. A malformed model response is rejected instead of displayed.

Successful fix responses also contain an opaque `snapshotId` and an `id` for each proposal. The dashboard sends the following JSON requests; these endpoints do not accept patch text or file paths from the browser:

| Action | Endpoint | JSON body |
| --- | --- | --- |
| Approve or reject one file edit | `POST /api/patch/decision` | `{"snapshotId":"...","proposalId":"...","decision":"approved"}` (or `"rejected"`) |
| Re-scan approved edits | `POST /api/patch/verify` | `{"snapshotId":"..."}` |
| Discard the snapshot | `POST /api/patch/discard` | `{"snapshotId":"..."}` |

Verification returns the applied edit excerpts, approval statuses, finding counts, and `resolved`, `remaining`, `ambiguous`, and `newlyIntroduced` groups. `resolved` means the finding disappeared from this Semgrep scan, not that the vulnerability is proven fixed. The UI calls these “Disappeared from Semgrep.”

## Security safeguards and limitations

- GitHub imports support only public `https://github.com/owner/repo` URLs. Downloads use GitHub's API and restricted archive redirects; private repositories and arbitrary download URLs are rejected.
- Archive downloads are limited to 25 MB and 45 seconds. ZIP inspection allows at most 500 entries, 80 MB total uncompressed size, and 3 MB per entry. Unsafe paths and symbolic links are rejected.
- Supported source extensions are `.js`, `.jsx`, `.ts`, and `.tsx`. Generated and dependency directories are skipped. Repository code is treated as data and is never executed.
- Gemini's tools read only approved in-memory source files and bounded line ranges. The agent does not modify project files.
- At most three distinct files can receive proposals. The finding file must be included; companion files must have been read successfully by the agent. Each edit is limited to a contiguous range of at most 40 lines within the source context sent to Gemini. The server checks the model's `original` against the imported file and derives each diff itself. It rejects invented paths, mismatched originals, obvious no-ops or behavior-disabling replacements, and direct `eval()` or `Function()` calls. These checks cannot prove a proposed repair is safe.
- Patch reviews live in process memory for 15 minutes, with at most four active reviews and 12 MB of source per review. Each proposal has a server-generated ID; approval changes only that review's decision record. Verification rechecks all stored proposals against the frozen imported source, detects conflicting ranges, and constructs a separate patched source snapshot. Rejected and pending edits are omitted. Semgrep writes this snapshot to its existing private temporary scan directory and removes it afterward. It never runs package scripts or imported code. Discard or expiry removes the review from memory.
- Semgrep findings include a rule ID, file path, start/end line and column, and a short fingerprint of the matched source text. Comparison first pairs the same rule, file, fingerprint, and mapped location after approved edits. It then checks the edited range for a still-detected rule. If two same-rule occurrences cannot be distinguished reliably, verification reports them as ambiguous rather than claiming that one was removed or introduced. Identical code moved outside a mapped edit, or unusual Unicode column offsets, can still be ambiguous. A scanner failure returns an error and leaves the original source untouched.
- Decision changes, expiry, or discard during a re-scan invalidate that verification response. Approval IDs belong to one snapshot and cannot be used on another. The dashboard offers retry controls and reports whether each decision and verification request succeeded.
- Public GitHub imports use a 45-second overall timeout, a 25 MB archive cap, a 1 MB metadata cap, manual redirects, and a codeload URL restricted to the requested owner/repository path. ZIP validation rejects traversal paths, duplicate source paths, and symbolic links.
- Gemini receives a JSON response schema. At most three model calls are made per proposal request, including transient 503/504 retries and one revision after a malformed or invalid response. Revision feedback is a short validation code and fixed instruction; imported source and model output are never echoed in error messages.
- Fix proposals currently require a simple project-relative path and LF line endings. The model can be temporarily unavailable. Approved edits are tested only in a temporary snapshot; there is no Apply Fix action against the original source.
- The Semgrep rules cover selected patterns, not every vulnerability. Findings and AI assessments require human verification. AI output is not a security audit.
- This is a local prototype. It does not include hosted deployment, authentication, private repository access, or persistent scan history.

## Development status and roadmap

**Implemented:** local ZIP and public GitHub scanning, Semgrep findings, Gemini excerpt investigation, read-only multi-file agent investigation, Phase 9A reviewable fix proposals, and individual approval plus isolated Semgrep re-scan. Phase 9C adds safer finding comparison and deterministic end-to-end verification.

**Next:** expand verification beyond the current Semgrep rules in a trusted environment, review AI changes manually, and design an explicit export or application workflow. FlowRescue AI does not modify imported repositories or uploaded ZIPs.

## Checks

```bash
cd server && npm test
cd ../web && npm run build && npm run lint
```

The server tests cover repository URL validation, redirect restrictions, download size and timeout limits, patch format, path and range checks, exact original-content matching, cross-file bundles, malformed model responses, model 503 errors, approval decisions, snapshot expiry, concurrent decision changes, conflicting edits, source preservation, and same-rule finding identities. Deterministic HTTP tests use scripted Gemini responses and a mocked public GitHub archive transport, while running the actual ZIP parser, agent tool loop, API routes, fix validator, and Semgrep scanner. They complete ZIP and GitHub flows through explicit approval and verification. These scripted tests do not establish live Gemini reliability. The public repository contains the synthetic `samples/multifile/` project for a GitHub import demonstration; that project is read, never executed.

In a local Phase 9C live check, both the sample ZIP and the public repository completed Gemini investigation, proposal, explicit approval, and isolated Semgrep verification. The selected ZIP finding disappeared (1 finding before, 0 after); the selected public repository finding disappeared (6 before, 5 after). A browser check completed the public repository dashboard flow through Discard Snapshot and checked the review layout at 390 px and 1200 px. These results depend on model availability and do not establish that the proposed code is correct or secure.

For a live demo, scan `https://github.com/saianilpatil/flowrescue-ai`. Select the `samples/multifile/executor.js` finding to show the agent tracing through `calculator.js` and `app.js`. The simpler `samples/demo.js` finding is useful for demonstrating a fix proposal. Model availability and proposal quality can vary; invalid or unsafe proposals are rejected and can be retried.
