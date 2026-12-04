# FlowRescue AI

**A security investigation workspace for the Homingo Hack Days Agents track.** FlowRescue AI scans JavaScript and TypeScript projects for potential security issues, then lets a read-only Gemini agent investigate findings across related files and propose reviewable repairs. Human reviewers can approve individual edits for an isolated Semgrep re-scan.

**Release scope:** The access-controlled ZIP repair demo and public GitHub scanning with read-only investigation were verified on the Oregon staging backend on December 4, 2026. A safe live GitHub repair has **not** been reliably demonstrated. The preserved Singapore backend still receives Gemini HTTP 400 `location_unsupported`; the staging frontend now points to the separate Oregon service, where Gemini requests succeeded. Semgrep finding disappearance is a scanner observation, not proof that a repair is secure. See the [three-minute pitch](docs/HACKATHON_SUBMISSION.md) and [judge demo runbook](docs/DEMO_RUNBOOK.md).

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
- Public demo mode issues a separate, expiring session to each visitor without a password. A server-side access code remains available for controlled-mode rollback.

## Architecture

```mermaid
flowchart LR
  UI[React dashboard] --> Access[Demo access and per-session limits]
  Access --> API[Express API]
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

`server/.env.example` contains placeholders only. Keep `server/.env` local. Scanning works without a Gemini key; investigation requires `GEMINI_API_KEY`. You may set `GEMINI_MODEL` to a model available to your account, and `GEMINI_FIX_MODEL` to use a different model for structured fix proposals. Local development works without a demo code. For password-free visitor sessions locally, set `PUBLIC_DEMO_ACCESS=true`. Production requires either that flag or a valid `DEMO_ACCESS_CODE`.

## API

ZIP endpoints accept `multipart/form-data` with a `project` ZIP file. GitHub endpoints accept `application/json` with `{"repositoryUrl":"https://github.com/owner/repo"}`.

| Action | ZIP endpoint | Public GitHub endpoint |
| --- | --- | --- |
| Scan | `POST /api/scan` | `POST /api/github/scan` |
| Investigate selected finding | `POST /api/investigate` | `POST /api/github/investigate` |
| Run read-only agent | `POST /api/agent/investigate` | `POST /api/github/agent/investigate` |
| Propose a fix | `POST /api/fix/propose` | `POST /api/github/fix/propose` |

`GET /health` reports API availability. `GET /api/access` reports `authRequired` and `sessionRequired`. In public mode, `POST /api/session` accepts `{}` and returns a short-lived bearer token without a password. In controlled mode it accepts `{"code":"..."}`. The dashboard holds the token in memory and sends `Authorization: Bearer <token>` to all other `/api` endpoints. Never put the demo code or Gemini key in a `VITE_` variable. Investigation and proposal endpoints accept an optional zero-based `findingIndex` query parameter; the server checks that it refers to a finding in the fresh scan. GitHub investigation requests download and scan the current default branch again, so results can change if that branch changes between requests. The fix endpoint runs the read-only agent first and returns its activity steps plus a `proposals` array. Each array item is a separate file edit with its own `original`, `replacement`, and `diff`. The legacy `proposal` field contains the selected finding file's edit. A malformed model response is rejected instead of displayed.

Successful fix responses also contain an opaque `snapshotId` and an `id` for each proposal. The dashboard sends the following JSON requests; these endpoints do not accept patch text or file paths from the browser:

| Action | Endpoint | JSON body |
| --- | --- | --- |
| Approve or reject one file edit | `POST /api/patch/decision` | `{"snapshotId":"...","proposalId":"...","decision":"approved"}` (or `"rejected"`) |
| Re-scan approved edits | `POST /api/patch/verify` | `{"snapshotId":"..."}` |
| Discard the snapshot | `POST /api/patch/discard` | `{"snapshotId":"..."}` |

Verification returns the applied edit excerpts, approval statuses, finding counts, and `resolved`, `remaining`, `ambiguous`, and `newlyIntroduced` groups. `resolved` means the finding disappeared from this Semgrep scan, not that the vulnerability is proven fixed. The UI calls these “Disappeared from Semgrep.”

## Security safeguards and limitations

- GitHub imports support only public `https://github.com/owner/repo` URLs. Downloads use GitHub's API and restricted archive redirects; private repositories and arbitrary download URLs are rejected.
- Local archive downloads are limited to 25 MB and 45 seconds. Local ZIP inspection allows at most 500 entries, 80 MB total uncompressed size, and 3 MB per entry. Production's small-project profile uses 8 MB compressed, 20 MB total uncompressed, 1 MB per entry, and 200 entries. Unsafe paths and symbolic links are rejected.
- Supported source extensions are `.js`, `.jsx`, `.ts`, and `.tsx`. Generated and dependency directories are skipped. Repository code is treated as data and is never executed.
- Gemini's tools read only approved in-memory source files and bounded line ranges. The agent does not modify project files.
- At most three distinct files can receive proposals. The finding file must be included; companion files must have been read successfully by the agent. Each edit is limited to a contiguous range of at most 40 lines within the source context sent to Gemini. The server checks the model's `original` against the imported file and derives each diff itself. It rejects invented paths, mismatched originals, obvious no-ops or behavior-disabling replacements, and direct `eval()` or `Function()` calls. These checks cannot prove a proposed repair is safe.
- Each proposal must state intended behavior, assumptions, side effects, and verification recommendations. A narrow guard rejects replacing a known arithmetic expression such as `"2+2"` with `Number(...)`, `parseInt(...)`, or `parseFloat(...)`, which would not preserve the result. Gemini may return a bounded **No safe repair can be proposed** response; no review snapshot or patch is created. This guard covers an obvious case and cannot establish general functional correctness.
- ZIP inspection also retains bounded `package.json` files as read-only dependency metadata; the agent and Semgrep still work only on source files. New static imports, dynamic imports, and `require()` calls in proposals must resolve to an existing imported source file, a package root in the nearest existing manifest's runtime `dependencies`, or a Node built-in. Computed module names, package subpaths without export-map evidence, and unsupported resolution patterns are rejected. No package is installed and no manifest is edited. A declared dependency may still be absent from the target environment; human functional review remains necessary.
- Patch reviews live in process memory for 15 minutes, with at most four active reviews and 12 MB of source per review locally or 4 MB in production. Each review is bound to the session that created it. Each proposal has a server-generated ID; approval changes only that review's decision record. Verification rechecks all stored proposals against the frozen imported source, detects conflicting ranges, and constructs a separate patched source snapshot. Rejected and pending edits are omitted. Semgrep writes this snapshot to its existing private temporary scan directory and removes it afterward. It never runs package scripts or imported code. Discard or expiry removes the review from memory.
- Semgrep findings include a rule ID, file path, start/end line and column, and a short fingerprint of the matched source text. Comparison first pairs the same rule, file, fingerprint, and mapped location after approved edits. It then checks the edited range for a still-detected rule. If two same-rule occurrences cannot be distinguished reliably, verification reports them as ambiguous rather than claiming that one was removed or introduced. Identical code moved outside a mapped edit, or unusual Unicode column offsets, can still be ambiguous. A scanner failure returns an error and leaves the original source untouched.
- Decision changes, expiry, or discard during a re-scan invalidate that verification response. Approval IDs belong to one snapshot and cannot be used on another. The dashboard offers retry controls and reports whether each decision and verification request succeeded.
- Public GitHub imports use a 45-second overall timeout, a 25 MB local archive cap (8 MB in production), a 1 MB metadata cap, manual redirects, and a codeload URL restricted to the requested owner/repository path. If GitHub's public metadata API is rate limited, the importer requests GitHub's `archive/HEAD.zip` default-branch route and accepts only a same-repository codeload commit redirect. ZIP validation still rejects traversal paths, duplicate source paths, and symbolic links. The fallback cannot overcome a codeload outage or a private repository.
- Gemini receives a JSON response schema. At most three model calls are made per proposal request, including transient 503/504 retries and one revision after a malformed or invalid response. Revision feedback is a short validation code and fixed instruction; imported source and model output are never echoed in error messages.
- Fix proposals currently require a simple project-relative path and LF line endings. The model can be temporarily unavailable. Approved edits are tested only in a temporary snapshot; there is no Apply Fix action against the original source.
- The Semgrep rules cover selected patterns, not every vulnerability. Findings and AI assessments require human verification. AI output is not a security audit.
- Production startup requires an HTTPS `WEB_ORIGIN`, `GEMINI_API_KEY`, and either `PUBLIC_DEMO_ACCESS=true` or a 20–128 character `DEMO_ACCESS_CODE`. Public mode still requires a random, 30-minute visitor token for all scans and reviews. Session creation is rate limited per network peer and globally; requests are limited per session, per peer, and globally. Two imported-project requests, one Semgrep process, and one Gemini operation can run at a time. A busy request receives a safe `503` with `Retry-After`. The server uses exact-origin CORS, bounded JSON and ZIP bodies, no-store responses, and safe error messages. Semgrep uses one job, a 192 MiB per-rule memory setting, a 10-second per-rule timeout, and a 60-second process timeout.
- These limits and sessions are **process-local**. Run exactly one backend instance for this demo; multiple instances need a shared session store and distributed rate limiter. A restart or free-tier sleep invalidates sessions and reviews. Public access increases API quota-abuse and denial-of-service risk; shared IPs also share limits, and free-tier capacity may be exhausted. Network-peer limits assume the hosting reverse proxy supplies a trustworthy client address. There is no private repository access or persistent scan history.

## Controlled deployment preparation

**Recommended zero-cost demo layout:** a [Cloudflare Pages](https://developers.cloudflare.com/pages/configuration/build-configuration/) static site for React/Vite and one [Render Free Docker web service](https://render.com/docs/docker) for Express plus Semgrep. Render supports Docker and a long-running web service bound to `0.0.0.0:$PORT`; Semgrep Community Edition supports installation with `pip`. The included `server/Dockerfile` pins the Semgrep version and checks that its CLI exists during image build. The container uses short-lived `/tmp` files for scanning; it requires no persistent disk or background worker. The staging Docker build and small-project scans succeeded; memory and CPU peaks remain unmeasured because Render Free does not expose those metrics. See [Render compute plans](https://render.com/docs/compute-plans) and [Semgrep installation](https://semgrep.dev/products/community-edition).

1. After reviewing this branch, publish it to the repository through your normal Git workflow. Do not enable auto deployment until secrets and the intended branch are selected.
2. Create one Render **Web Service**, Docker runtime, root directory `server`, Dockerfile path `Dockerfile` (relative to that root), Free plan, health check `/health`. Select `phase-10a-deployment-hardening` for staging and turn auto-deploy off. Keep the instance count at one. Render sets `PORT`; production binds `0.0.0.0`. Add backend environment values from `server/.env.production.example` in Render's secret settings. Generate a random demo code of at least 20 characters and set the exact HTTPS frontend origin as `WEB_ORIGIN`. Never commit either secret.
3. Create a Cloudflare Pages project with root directory `web`, build command `npm run build`, output directory `dist`. Set `VITE_API_URL` to the Render HTTPS URL and `VITE_MAX_ZIP_MB=8` as build variables, using `web/.env.production.example` only as a template. No Gemini key or demo code belongs in the frontend build.
4. For public access, set `PUBLIC_DEMO_ACCESS=true` only on the backend. Keep `DEMO_ACCESS_CODE` in server-side settings so controlled mode can be restored quickly. Confirm `/health`, open the frontend in a fresh browser, and complete a small ZIP scan, public GitHub scan, agent investigation, explicit approval, verification, and discard without a password. Test an oversized ZIP and another browser session's inability to access the review. Check container memory and Semgrep startup logs. If abuse or resource pressure occurs, set `PUBLIC_DEMO_ACCESS=false` and roll Cloudflare Pages back to the previous password-screen deployment; do not disable rate or concurrency controls.

### Staging record

The staging frontend is `https://flowrescue-ai-staging.pages.dev`, deployed by Cloudflare Pages Direct Upload. Its active backend is the separate Oregon Render Free Docker service at `https://flowrescue-ai-oregon-diagnostic.onrender.com`; the original Singapore service at `https://flowrescue-ai-staging.onrender.com` remains preserved but is not used by the frontend. Build assets with `VITE_API_URL=https://flowrescue-ai-oregon-diagnostic.onrender.com VITE_MAX_ZIP_MB=8 npm run build` from `web/`, then upload the **contents** of `web/dist/` with `index.html` at the archive root. Direct Upload does not automatically redeploy new Git commits. Keep the Gemini key and any rollback demo access code only in Render's environment settings. Run only one active backend instance for this process-local session design; the Singapore service is retained for diagnosis.

On the first staging deploy, the Docker build completed and checked `semgrep --version`; Express started on Render's port `10000`. A live synthetic ZIP scan found the expected Semgrep rule. A live Gemini proposal completed, was rejected and then explicitly approved, and an isolated re-scan changed the synthetic finding count from 1 to 0. The review was discarded. A separate three-file ZIP investigation inspected `executor.js`, `calculator.js`, and `app.js`.

After deploying the bounded GitHub rate-limit fallback from `faee982`, a live scan of this public repository succeeded and reported six Semgrep findings, including the synthetic samples. A live GitHub investigation traced the synthetic `app.js` → `calculator.js` → `executor.js` flow. The first proposed patch was rejected by validation because it retained dynamic code execution. A single retry produced a reviewable patch, but it introduced an unavailable `mathjs` dependency; the edit was explicitly rejected, verification remained unavailable, and the review snapshot was discarded. Thus the GitHub import and investigation path passed in staging, while a safe, complete GitHub fix proposal was **not** demonstrated. Model proposals still require functional review beyond patch-format validation.

The previous demo access code was rejected after rotation, and the new code signed in. A request without a session was denied; CORS returned the staging frontend origin and omitted an unrelated origin. The backend health endpoint responded after the fallback deploy. The staging frontend rejected a 9 MiB synthetic ZIP against its 8 MiB limit. Render Free's dashboard did not expose application memory or CPU metrics without a paid plan, so peak usage remains unmeasured. These observations do not prove an AI patch is secure or that staging is ready for unrestricted public access.

After deploying dependency validation, the public GitHub scan and live read-only agent investigation succeeded again. A proposed change for `samples/demo.js` avoided new dependencies but changed `"2+2"` to `NaN`; it was rejected and its review discarded. A second proposal for the multi-file synthetic finding failed the dynamic-execution validator. No live GitHub proposal was approved or verified, so model repair quality remains a demo blocker. Two concurrent live ZIP scans showed the configured busy response for the second request; after the first finished, retrying the second succeeded. Render then deployed the final package-subpath restriction from `dfc13b8`; `/health` returned OK and an unauthenticated scan was denied. A pre-restart browser session was rejected with an expiry prompt and fresh sign-in succeeded. The full GitHub agent and patch flow was not repeated after the last redeploy.

At development commit `9b88839`, Render staging deployed the arithmetic regression guard and explicit no-safe-repair response. The updated Cloudflare Pages frontend was uploaded separately. The reproducible `samples/json-profile-demo.zip` contains a two-file, JSON-only input flow with unsafe `eval`. A live ZIP scan found `rules.unsafe-eval` at `parse-profile.js:3`; Gemini investigated both files and proposed `JSON.parse(input)` with its expected behavior, assumptions, and side effects. After explicit approval, an isolated Semgrep re-scan reported 1 finding before and 0 after, and the review snapshot was discarded. The original ZIP was not changed. The disappeared finding is evidence about this configured rule, not proof of functional or security correctness. A bounded live GitHub attempt against the public repository scanned successfully and ran the read-only agent. It inspected `samples/demo.js`, `samples/multifile/app.js`, and `calculator.js`; its report acknowledged that `executor.js` was not directly inspected, so the multi-file source-to-sink flow was not fully confirmed. Gemini returned “No safe repair can be proposed”; no patch or review snapshot was created. GitHub scanning and investigation are demonstrable, but a full GitHub repair is not yet verified. Do not weaken validation to force a proposal. The synthetic ZIP is documented in `samples/json-profile-demo/README.md`; it is intentionally vulnerable and must never be executed.

Additional restricted live checks on that staging build used two independent demo sessions. An unauthenticated review request returned HTTP 401. The backend itself rejected a 9 MiB multipart upload with HTTP 400, independent of the frontend's 8 MiB check. One session created a review; the other session's decision, verification, and discard requests each returned HTTP 404. The second session made 12 malformed scan requests that each returned HTTP 400, then the 13th returned HTTP 429, demonstrating the configured per-session scan limit. After 15 minutes, the original session's attempt to approve that still-pending review returned HTTP 410. These checks used synthetic data and did not approve or apply the new review.

After the last review request, staging received no deliberate backend traffic for about 16 minutes. The next `/health` request returned HTTP 200 with `status: ok` in 13.5 seconds. This confirms recovery after the idle interval, but without Render Free instance metrics it does not prove whether the container slept or quantify peak scan memory use. Allow warm-up time before a judge's scheduled demo.

[Render Free](https://render.com/docs/free) sleeps after 15 idle minutes and can take around a minute to wake; its filesystem is ephemeral, free hours and bandwidth are limited, and free services cannot scale beyond one instance. These are acceptable for a scheduled, controlled hackathon demonstration, not a general production service. [Cloudflare Pages Free](https://developers.cloudflare.com/pages/platform/limits/) currently limits builds per month. Gemini free-tier availability and quotas vary by account and model; set account-side quota/billing controls before sharing the demo code. There is no verified zero-cost guarantee under arbitrary traffic.

## Development status and roadmap

**Implemented:** local ZIP and public GitHub scanning, Semgrep findings, Gemini excerpt investigation, read-only multi-file agent investigation, Phase 9A reviewable fix proposals, and individual approval plus isolated Semgrep re-scan. Phase 9C adds safer finding comparison and deterministic end-to-end verification.

**Next:** expand verification beyond the current Semgrep rules in a trusted environment, review AI changes manually, and design an explicit export or application workflow. FlowRescue AI does not modify imported repositories or uploaded ZIPs.

## Checks

```bash
cd server && npm test
cd ../web && npm run build && npm run lint
```

The December 4 backend regression run passed **59 of 59 backend tests**, the frontend TypeScript/Vite build, and frontend lint. The backend suite includes ZIP and mocked GitHub import pipelines with the real archive parser, API routes, validator, and Semgrep re-scan. It tests safe classification of Gemini HTTP 400 errors, immediate termination without a retry, and a sanitized HTTP response for the location failure. On Oregon, a live browser ZIP workflow completed scan, multi-file Gemini investigation, validated `JSON.parse(input)` proposal, explicit approval, isolated re-scan (1 finding before, 0 after), and discard. A live browser GitHub import of this public repository scanned 25 files with 7 findings and completed read-only multi-file investigation. Full GitHub repair was not repeated or established. Browser console reported no errors; 320 px and 390 px mobile layouts had no horizontal overflow. No imported project code was executed.

The server tests cover repository URL validation, redirect restrictions, download size and timeout limits, patch format, path and range checks, exact original-content matching, cross-file bundles, malformed model responses, model 503 errors, approval decisions, snapshot expiry, concurrent decision changes, conflicting edits, source preservation, same-rule finding identities, demo sessions, quotas, CORS, oversized uploads, and review ownership. Deterministic HTTP tests use scripted Gemini responses and a mocked public GitHub archive transport, while running the actual ZIP parser, agent tool loop, API routes, fix validator, and Semgrep scanner. They complete ZIP and GitHub flows through explicit approval and verification. These scripted tests do not establish live Gemini reliability. The public repository contains the synthetic `samples/multifile/` project for a GitHub import demonstration; that project is read, never executed.

In a local Phase 9C live check, both the sample ZIP and the public repository completed Gemini investigation, proposal, explicit approval, and isolated Semgrep verification. The selected ZIP finding disappeared (1 finding before, 0 after); the selected public repository finding disappeared (6 before, 5 after). A browser check completed the public repository dashboard flow through Discard Snapshot and checked the review layout at 390 px and 1200 px. These results depend on model availability and do not establish that the proposed code is correct or secure.

For the controlled ZIP repair demo, upload `samples/json-profile-demo.zip`. The included source and `samples/json-profile-demo/README.md` define JSON text as the intended input; `parse-profile.js` uses unsafe `eval` and `handler.js` shows its caller. A plausible proposal replaces the eval expression with `JSON.parse(input)`, with the behavior change that non-JSON JavaScript input is rejected. Review the actual Gemini output before approval; if it differs or Gemini returns no safe repair, explain that outcome rather than approving a broken patch. After explicit approval, inspect the isolated Semgrep comparison and discard the review. Deterministic scripted-model tests complete this exact ZIP workflow; a live Gemini run must be reported separately.

For the controlled GitHub fallback demo, scan `https://github.com/saianilpatil/flowrescue-ai` and select the `samples/multifile/executor.js` finding. Show the Semgrep result and agent timeline tracing through `calculator.js` and `app.js`. The main branch's `samples/demo.js` contains `"2+2"`; a plain `Number(userInput)` proposal produces `NaN` and must be rejected. GitHub patch generation has not yet completed a suitable live repair, so do not present the fallback as a full repair workflow. Model availability and proposal quality vary; validation failure or no-safe output are acceptable, visible outcomes.
