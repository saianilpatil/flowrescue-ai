# Controlled judge demo runbook

Use the restricted staging frontend at <https://flowrescue-ai-staging.pages.dev/>. Share the access code only with scheduled judges through a private channel. Keep the Render environment page, API key, access code, session token, and browser developer tools off screen. Do not execute any imported source file.

## Before the session

1. Confirm the staged frontend loads and `/health` responds. Warm the Render Free backend shortly before the presentation; an observed response after about 16 idle minutes took 13.5 seconds.
2. Use `samples/json-profile-demo.zip` from this repository. It contains only synthetic `parse-profile.js`, `handler.js`, and a short README. Its documented input contract is JSON text.
3. Check that the demo account can sign in. Keep the access code out of the recording; enter it during a hidden or cut segment.
4. Close unrelated tabs and notifications. Prepare the ZIP and the public repository URL `https://github.com/saianilpatil/flowrescue-ai` in advance.

## Primary live walkthrough: ZIP repair

| Approximate time | Action | What to explain |
| --- | --- | --- |
| 0:00–0:20 | Open staging and sign in privately. Select **ZIP upload**. | Access is restricted; the Gemini key stays on the backend. |
| 0:20–0:45 | Upload `samples/json-profile-demo.zip` and scan. | Semgrep flags `rules.unsafe-eval` in `parse-profile.js:3`. |
| 0:45–1:20 | Run **Autonomous Investigation**. Show the **Agent Activity Timeline** and report. | The agent reads bounded file ranges and can inspect the caller in `handler.js`; it does not run project code. |
| 1:20–2:10 | Generate a proposal. Read the actual original, replacement, diff, intended behavior, assumptions, and side effects. | `JSON.parse(input)` is suitable only if the displayed proposal preserves this synthetic project's JSON-only contract. Do not approve a different or unsupported edit. |
| 2:10–2:40 | Explicitly approve the reviewed file change, then verify. | The server revalidates it and scans a separate snapshot. In the verified live run, findings went from 1 to 0. A disappeared Semgrep result is not proof of security. |
| 2:40–3:00 | Discard the review. | The original ZIP is unchanged. Point to the pending/rejected controls if useful. |

Model responses and hosting latency vary. If Gemini fails or returns **No safe repair can be proposed**, show the finding, timeline, and the honest error state; do not approve an unsuitable patch. The [pitch script](HACKATHON_SUBMISSION.md) can be delivered while the scan or model responds.

## Short backup: public GitHub scan and investigation

1. Choose **Public GitHub URL**, enter `https://github.com/saianilpatil/flowrescue-ai`, and scan its default branch. The repository contains intentionally vulnerable synthetic sample files.
2. Select the `samples/multifile/executor.js` finding. Run the read-only agent and show the file discovery and inspection timeline. Describe only files it actually inspected; a prior live report did not directly inspect `executor.js`.
3. Stop after the scan and investigation. Live GitHub fix generation is not reliable enough to promise a successful repair. If the model declines or validation rejects a proposal, show that as a safety outcome.

## Backup recording plan

Record a real run of the staged application before judging, using the Mac's built-in screen recording (`Shift-Command-5` or QuickTime Player). Capture only the browser window, with the access code entered off camera or removed during editing. Show the actual scan, timeline, proposal, approval, isolated re-scan, and discard; avoid staged or fabricated result screens. Record at least one separate short clip of GitHub scanning and investigation. Review the entire recording for credentials, tokens, notifications, and unrelated tabs before sharing it privately. Label the recording with its date and explain that model output may differ in the live session. If a safe proposal is unavailable during recording, keep the failed attempt as evidence and use the scan/investigation fallback; do not substitute a simulated success.
