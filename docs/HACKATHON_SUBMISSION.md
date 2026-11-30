# FlowRescue AI — hackathon submission

**Track:** Homingo Hack Days 2026, Agents

## Project description

FlowRescue AI turns a security finding into a reviewable investigation and repair workflow. A developer imports a JavaScript or TypeScript ZIP, or a public GitHub repository URL. Semgrep identifies selected risky patterns. A Gemini agent can list project files, inspect bounded source ranges, and explain how a finding relates to nearby code. For a selected finding, it may propose a minimal edit with a unified diff, intended behavior, assumptions, and possible side effects. Every file edit starts pending. A human can approve or reject each one, then re-scan approved edits in an isolated snapshot. FlowRescue never executes imported project code or changes the original ZIP or repository. The controlled ZIP repair demo has completed on staging. GitHub scanning and read-only investigation work, while live GitHub repair quality remains unreliable; the agent can explicitly decline to propose a repair. A disappeared Semgrep finding is not a security guarantee.

## Three-minute pitch script

**0:00–0:25 — The problem.** “Static scanners are useful, but a warning is often where a developer's work begins. The report points to a dangerous call. It may not show the route that supplies its input, the related files, or what a safe change would do to expected behavior. That gap between detection and a defensible repair is what FlowRescue AI addresses.”

**0:25–0:55 — What FlowRescue does.** “We import a bounded ZIP or a public GitHub repository, inspect JavaScript and TypeScript files, and run four local Semgrep rules. Today I’ll use a deliberately vulnerable, two-file synthetic ZIP. It accepts JSON text, but its parser uses `eval`. Semgrep flags the call and shows the file and line.”

**0:55–1:25 — Why it is agentic.** “The Gemini investigator can choose from controlled tools to list files and read specific source ranges. Watch the activity timeline: each file inspection is visible. Its report distinguishes what it saw from what remains uncertain. It can follow a caller into another file without executing any imported code.”

**1:25–2:05 — Repair with human control.** “The fix generator returns a proposed replacement, a diff, the intended behavior, assumptions, and side effects. In this demo, `JSON.parse(input)` is a plausible replacement because the synthetic project's documented contract is JSON text. That change also rejects JavaScript expressions that `eval` used to accept. I review the actual proposal before approving this file. If it is wrong or the model cannot justify a safe repair, I reject it or stop.”

**2:05–2:35 — Isolated verification.** “After approval, FlowRescue revalidates the edit against the frozen source and runs Semgrep again on a temporary snapshot. We compare findings before and after. The original ZIP and any GitHub repository remain untouched. When the finding disappears, the UI says exactly that: it disappeared from this Semgrep scan. It does not claim the code is proven secure.”

**2:35–3:00 — Scope and future.** “The public GitHub path already supports scanning and read-only investigation. Live GitHub repair generation has sometimes failed validation or returned no safe proposal, so I’m not presenting it as a completed repair demo. Next we would broaden trusted verification and improve proposal quality while preserving explicit human approval. FlowRescue shows how an agent can move from detection to evidence and a reviewable candidate repair without taking control away from the developer.”

## Architecture in one sentence

React/Vite dashboard → guarded Express API → bounded ZIP or GitHub import → local Semgrep → read-only Gemini file tools → validated proposal and server-generated diff → human decisions → isolated in-memory patch and Semgrep comparison.

## Submission facts to keep accurate

- The staged ZIP repair workflow and its approval, re-scan, and discard steps were observed with live Gemini.
- Deterministic tests use scripted Gemini replies and a mocked GitHub archive transport; they do not prove live model reliability.
- Live GitHub scanning and agent investigation succeeded, but the most recent repair attempt returned no safe proposal. In that run the agent did not directly inspect the final `executor.js` sink.
- FlowRescue uses four selected Semgrep rules. It is not a complete security audit and does not apply a patch to the user's source.
