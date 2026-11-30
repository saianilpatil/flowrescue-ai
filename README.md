# FlowRescue AI

**A security investigation workspace for the Homingo Hack Days Agents track.** FlowRescue AI scans JavaScript and TypeScript projects for potential security issues, then lets a read-only Gemini agent investigate findings across related files.

## The problem

Static analysis can identify suspicious operations, but a finding alone rarely explains whether untrusted input reaches the operation or which other files matter. Developers need a short path from a scan result to an evidence-based investigation.

## The solution

FlowRescue AI accepts a ZIP upload or a public GitHub repository URL. It inspects source files within bounded archive limits and runs local Semgrep rules. For a finding, Gemini can analyze a code excerpt or use two controlled, read-only tools to list project files and inspect selected line ranges. The dashboard shows the agent's activity timeline alongside its assessment.

### Current features

- ZIP upload and public GitHub URL scanning of the repository's default branch.
- Four Semgrep rules for `eval()`, dynamic `Function`, shell execution, and `innerHTML` assignment.
- Findings with rule, severity, file, line, and description.
- Gemini investigation of the first finding using a nearby code excerpt.
- Autonomous investigation that can trace relevant imports and calls across multiple files using `list_project_files` and `read_project_file`.
- An activity timeline and partial-result handling when Gemini becomes temporarily unavailable.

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

Open `http://localhost:5173`. The API listens on `127.0.0.1:3001` by default. `PORT` can change the API port for local testing; the dashboard currently targets port 3001.

`server/.env.example` contains placeholders only. Keep `server/.env` local. Scanning works without a Gemini key; investigation requires `GEMINI_API_KEY`. You may set `GEMINI_MODEL` to a model available to your account.

## API

ZIP endpoints accept `multipart/form-data` with a `project` ZIP file. GitHub endpoints accept `application/json` with `{"repositoryUrl":"https://github.com/owner/repo"}`.

| Action | ZIP endpoint | Public GitHub endpoint |
| --- | --- | --- |
| Scan | `POST /api/scan` | `POST /api/github/scan` |
| Investigate first finding | `POST /api/investigate` | `POST /api/github/investigate` |
| Run read-only agent | `POST /api/agent/investigate` | `POST /api/github/agent/investigate` |

`GET /health` reports API availability. GitHub investigation requests download and scan the current default branch again, so results can change if that branch changes between requests.

## Security safeguards and limitations

- GitHub imports support only public `https://github.com/owner/repo` URLs. Downloads use GitHub's API and restricted archive redirects; private repositories and arbitrary download URLs are rejected.
- Archive downloads are limited to 25 MB and 45 seconds. ZIP inspection allows at most 500 entries, 80 MB total uncompressed size, and 3 MB per entry. Unsafe paths and symbolic links are rejected.
- Supported source extensions are `.js`, `.jsx`, `.ts`, and `.tsx`. Generated and dependency directories are skipped. Repository code is treated as data and is never executed.
- Gemini's tools read only approved in-memory source files and bounded line ranges. The agent does not modify project files.
- The Semgrep rules cover selected patterns, not every vulnerability. Findings and AI assessments require human verification. AI output is not a security audit.
- This is a local prototype. It does not include hosted deployment, authentication, private repository access, or persistent scan history.

## Development status and roadmap

**Implemented:** local ZIP and public GitHub scanning, Semgrep findings, Gemini excerpt investigation, and read-only multi-file agent investigation.

**Phase 9 goal:** generate proposed fixes, require human approval before changes, and verify approved fixes with a follow-up scan and relevant tests. No automatic patch application is implemented yet.

## Checks

```bash
cd server && npm test
cd ../web && npm run build && npm run lint
```

The server tests cover valid and invalid repository URLs, public/private checks, redirect restrictions, download limits, and rate-limit errors. The sample ZIP files in `samples/` support local scanner checks.
