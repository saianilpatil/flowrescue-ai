# FlowRescue AI

**A security investigation workspace for the Homingo Hack Days Agents track.** FlowRescue AI scans JavaScript and TypeScript projects for potential security issues, then lets a read-only Gemini agent investigate findings across related files and propose reviewable repairs.

## The problem

Static analysis can identify suspicious operations, but a finding alone rarely explains whether untrusted input reaches the operation or which other files matter. Developers need a short path from a scan result to an evidence-based investigation.

## The solution

FlowRescue AI accepts a ZIP upload or a public GitHub repository URL. It inspects source files within bounded archive limits and runs local Semgrep rules. For a selected finding, Gemini can analyze a code excerpt or use two controlled, read-only tools to list project files and inspect selected line ranges. The dashboard shows the agent's activity timeline alongside its assessment. Phase 9A adds a proposed replacement and unified diff for human review.

### Current features

- ZIP upload and public GitHub URL scanning of the repository's default branch.
- Four Semgrep rules for `eval()`, dynamic `Function`, shell execution, and `innerHTML` assignment.
- Findings with rule, severity, file, line, and description.
- Gemini investigation of the first finding using a nearby code excerpt.
- Autonomous investigation that can trace relevant imports and calls across multiple files using `list_project_files` and `read_project_file`.
- An activity timeline and partial-result handling when Gemini becomes temporarily unavailable.
- Read-only fix proposals with original code, replacement code, individually copyable unified diffs, side effects, verification suggestions, and confidence limits.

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

Prerequisites: Node.js with built-in `fetch` support, npm, and the `semgrep` executable on your `PATH`.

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

## Security safeguards and limitations

- GitHub imports support only public `https://github.com/owner/repo` URLs. Downloads use GitHub's API and restricted archive redirects; private repositories and arbitrary download URLs are rejected.
- Archive downloads are limited to 25 MB and 45 seconds. ZIP inspection allows at most 500 entries, 80 MB total uncompressed size, and 3 MB per entry. Unsafe paths and symbolic links are rejected.
- Supported source extensions are `.js`, `.jsx`, `.ts`, and `.tsx`. Generated and dependency directories are skipped. Repository code is treated as data and is never executed.
- Gemini's tools read only approved in-memory source files and bounded line ranges. The agent does not modify project files.
- At most three distinct files can receive proposals. The finding file must be included; companion files must have been read successfully by the agent. Each edit is limited to a contiguous range of at most 40 lines within the source context sent to Gemini. The server checks the model's `original` against the imported file and derives each diff itself. It rejects invented paths, mismatched originals, obvious no-ops or behavior-disabling replacements, and direct `eval()` or `Function()` calls. These checks cannot prove a proposed repair is safe. The dashboard displays code as text and has no Apply Fix action.
- Gemini receives a JSON response schema. At most three model calls are made per proposal request, including transient 503/504 retries and one revision after a malformed or invalid response. Revision feedback is a short validation code and fixed instruction; imported source and model output are never echoed in error messages.
- Fix proposals currently require a simple project-relative path and LF line endings. The model can be temporarily unavailable, and no proposed patch is automatically tested or applied.
- The Semgrep rules cover selected patterns, not every vulnerability. Findings and AI assessments require human verification. AI output is not a security audit.
- This is a local prototype. It does not include hosted deployment, authentication, private repository access, or persistent scan history.

## Development status and roadmap

**Implemented:** local ZIP and public GitHub scanning, Semgrep findings, Gemini excerpt investigation, read-only multi-file agent investigation, and Phase 9A reviewable fix proposals.

**Phase 9B goal:** require human approval before applying a proposed patch and verify approved fixes with a follow-up scan and relevant tests. Automatic patch application is not implemented.

## Checks

```bash
cd server && npm test
cd ../web && npm run build && npm run lint
```

The server tests cover valid and invalid repository URLs, public/private checks, redirect restrictions, download limits, rate-limit errors, patch format, path and range validation, exact original-content matching, cross-file bundles, malformed responses, and model failures. The sample ZIP files in `samples/` support local scanner checks. The public repository itself contains the synthetic `samples/multifile/` project for a GitHub import and agent demonstration; that project is read, never executed.

For a live demo, scan `https://github.com/saianilpatil/flowrescue-ai`. Select the `samples/multifile/executor.js` finding to show the agent tracing through `calculator.js` and `app.js`. The simpler `samples/demo.js` finding is useful for demonstrating a fix proposal. Model availability and proposal quality can vary; invalid or unsafe proposals are rejected and can be retried.
