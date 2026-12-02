
import { useEffect, useState } from "react";
import type { ChangeEvent, DragEvent } from "react";
import ReactMarkdown from "react-markdown";
import "./App.css";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:3001";
const MAX_ZIP_MB = Number(import.meta.env.VITE_MAX_ZIP_MB || 25);
const MAX_FILE_SIZE = MAX_ZIP_MB * 1024 * 1024;

const workflow = [
  { number: "01", label: "Scan", detail: "Find signals" },
  { number: "02", label: "Investigate", detail: "Trace context" },
  { number: "03", label: "Review", detail: "Decide on edits" },
  { number: "04", label: "Verify", detail: "Compare findings" },
] as const;

function validGitHubUrl(input: string) {
  if (!input.trim() || input.length > 300) return false;
  try {
    const url = new URL(input.trim());
    if (url.protocol !== "https:" || url.hostname !== "github.com" ||
        url.port || url.username || url.password || url.search || url.hash) return false;
    const match = /^\/([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100})\/?$/.exec(url.pathname);
    if (!match || match[2].startsWith(".")) return false;
    const repo = match[2].endsWith(".git") ? match[2].slice(0, -4) : match[2];
    return Boolean(repo) && !repo.endsWith(".");
  } catch { return false; }
}

function severityTone(severity: string) {
  const value = severity.toLowerCase();
  if (value === "high" || value === "critical" || value === "error") return "high";
  if (value === "medium" || value === "warning") return "medium";
  return "low";
}

function formatFileSize(bytes: number) {
  return bytes === 0 ? "0 KB" : bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` :
    `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

function FlowMark() {
  return <span className="brand-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none">
    <path d="M12 2.5 20 5.8v5.7c0 4.8-3 8-8 10-5-2-8-5.2-8-10V5.8L12 2.5Z" stroke="currentColor" strokeWidth="1.7" />
    <path d="m8.8 12 2.2 2.2 4.4-4.7" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
  </svg></span>;
}

// -------------------------------------------
// TYPES
// -------------------------------------------

type Finding = {
  id?: string;
  rule: string;
  severity: string;
  file: string;
  line: number;
  column?: number;
  endLine?: number;
  endColumn?: number;
  fingerprint?: string | null;
  description: string;
  status: string;
};

type ScanResult = {
  project: string;
  filesScanned: number;
  findings: Finding[];
  engine: string;
  disclaimer: string;
};

type InvestigationResult = {
  project: string;
  finding: Finding | null;
  analysis: string | null;
  model?: string;
  message?: string;
  disclaimer?: string;
};

type AgentStep = {
  tool: string;
  path: string | null;
  success: boolean;
};

type AgentResult = {
  project: string;
  filesScanned?: number;
  finding?: Finding | null;
  status: "complete" | "partial";
  analysis: string;
  steps: AgentStep[];
  model: string;
  retryable?: boolean;
  engine?: string;
  disclaimer?: string;
};

type FixProposal = {
  id: string;
  path: string;
  startLine: number;
  endLine: number;
  original: string;
  replacement: string;
  diff: string;
  vulnerability: string;
  explanation: string;
  intendedBehavior: string;
  assumptions: string;
  sideEffects: string;
  verification: string;
  limitations: string;
  model: string;
};

type PatchVerification = {
  application: { path: string; original: string; replacement: string }[];
  beforeCount: number;
  afterCount: number;
  resolved: Finding[];
  remaining: { before: Finding; after: Finding }[];
  ambiguous: { before: Finding; after: Finding }[];
  newlyIntroduced: Finding[];
  warning: string;
};

// -------------------------------------------
// MAIN APPLICATION
// -------------------------------------------

function App() {
  const [authRequired, setAuthRequired] = useState<boolean | null>(null);
  const [sessionToken, setSessionToken] = useState("");
  const [demoCode, setDemoCode] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [accessError, setAccessError] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [sourceMode, setSourceMode] = useState<"zip" | "github">("zip");
  const [repositoryUrl, setRepositoryUrl] = useState("");
  const [error, setError] = useState("");
  const [dragging, setDragging] = useState(false);

  // Semgrep scanning
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(
    null
  );

  // Original Gemini investigation
  const [investigating, setInvestigating] = useState(false);
  const [investigation, setInvestigation] =
    useState<InvestigationResult | null>(null);

  // Phase 8: Autonomous agent
  const [agentRunning, setAgentRunning] = useState(false);
  const [agentResult, setAgentResult] =
    useState<AgentResult | null>(null);
  const [selectedFindingIndex, setSelectedFindingIndex] = useState(0);
  const [proposing, setProposing] = useState(false);
  const [fixProposals, setFixProposals] = useState<FixProposal[]>([]);
  const [noSafeRepairReason, setNoSafeRepairReason] = useState("");
  const [snapshotId, setSnapshotId] = useState("");
  const [decisions, setDecisions] = useState<Record<string, "pending" | "approved" | "rejected">>({});
  const [verification, setVerification] = useState<PatchVerification | null>(null);
  const [patchBusy, setPatchBusy] = useState(false);
  const [patchStatus, setPatchStatus] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const [copiedPath, setCopiedPath] = useState("");

  const busy = scanning || investigating || agentRunning || proposing || patchBusy;
  const githubUrlValid = validGitHubUrl(repositoryUrl);
  const sourceReady = sourceMode === "zip" ? Boolean(file) : githubUrlValid;
  const approvedCount = fixProposals.filter((proposal) => decisions[proposal.id] === "approved").length;
  const rejectedCount = fixProposals.filter((proposal) => decisions[proposal.id] === "rejected").length;
  const pendingCount = fixProposals.length - approvedCount - rejectedCount;
  const stageNumber = verification || (snapshotId && approvedCount > 0) ? 4 :
    fixProposals.length || noSafeRepairReason || agentResult || investigation ? 3 : result ? 2 : 1;
  const severityCounts = result?.findings.reduce((counts, finding) => {
    counts[severityTone(finding.severity)] += 1;
    return counts;
  }, { high: 0, medium: 0, low: 0 }) || { high: 0, medium: 0, low: 0 };

  useEffect(() => { void checkAccess(); }, []);

  async function checkAccess() {
    setAccessError("");
    try {
      const response = await fetch(`${API_URL}/api/access`);
      const data = await response.json();
      if (!response.ok || typeof data.authRequired !== "boolean") throw new Error();
      setAuthRequired(data.authRequired);
    } catch {
      setAuthRequired(null);
      setAccessError("The scanner is unavailable. Retry when the demo server is ready.");
    }
  }

  async function startDemoSession() {
    if (!demoCode || authBusy) return;
    setAuthBusy(true);
    setAccessError("");
    try {
      const response = await fetch(`${API_URL}/api/session`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: demoCode }),
      });
      const data = await response.json();
      if (!response.ok || typeof data.token !== "string") {
        throw new Error(data.error || "Demo access failed.");
      }
      setSessionToken(data.token);
      setDemoCode("");
    } catch (err) {
      setAccessError(err instanceof Error ? err.message : "Demo access failed.");
    } finally {
      setAuthBusy(false);
    }
  }

  async function apiFetch(url: string, options: RequestInit) {
    const response = await fetch(url, options);
    if (response.status === 401 && authRequired) {
      setSessionToken("");
      setAccessError("Demo session expired. Enter the access code again.");
    }
    return response;
  }

  function releaseSnapshot(id: string) {
    if (!id) return;
    void fetch(`${API_URL}/api/patch/discard`, {
      method: "POST", headers: { "Content-Type": "application/json",
        ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}) },
      body: JSON.stringify({ snapshotId: id }),
    }).catch(() => { /* Server expiry remains the fallback. */ });
  }

  function resetReports() {
    releaseSnapshot(snapshotId);
    setError("");
    setResult(null);
    setInvestigation(null);
    setAgentResult(null);
    setFixProposals([]);
    setNoSafeRepairReason("");
    setSnapshotId("");
    setDecisions({});
    setVerification(null);
    setPatchStatus("");
    setCopyStatus("");
    setCopiedPath("");
    setSelectedFindingIndex(0);
  }

  function selectFinding(index: number) {
    if (busy || index === selectedFindingIndex) return;
    releaseSnapshot(snapshotId);
    setSelectedFindingIndex(index);
    setInvestigation(null);
    setAgentResult(null);
    setFixProposals([]);
    setNoSafeRepairReason("");
    setSnapshotId("");
    setDecisions({});
    setVerification(null);
    setPatchStatus("");
    setCopyStatus("");
    setCopiedPath("");
    setError("");
  }

  function projectRequest(): { prefix: string; options: RequestInit } {
    const authHeaders: Record<string, string> = {};
    if (sessionToken) authHeaders.Authorization = `Bearer ${sessionToken}`;
    if (sourceMode === "github") {
      return {
        prefix: "/api/github",
        options: {
          method: "POST",
          headers: { "Content-Type": "application/json", ...authHeaders },
          body: JSON.stringify({ repositoryUrl: repositoryUrl.trim() }),
        },
      };
    }
    const formData = new FormData();
    formData.append("project", file!);
    return { prefix: "/api", options: { method: "POST", body: formData,
      headers: authHeaders } };
  }

  // -------------------------------------------
  // 1. SELECT PROJECT FILE
  // -------------------------------------------

  function selectFile(selected?: File) {
    if (busy) return;

    resetReports();
    setFile(null);
    setDragging(false);

    if (!selected) return;

    if (!selected.name.toLowerCase().endsWith(".zip")) {
      setError("Please select a ZIP file.");
      return;
    }

    if (selected.size > MAX_FILE_SIZE) {
      setError(`Maximum ZIP size is ${MAX_ZIP_MB} MB.`);
      return;
    }

    setFile(selected);
  }

  function handleInput(
    event: ChangeEvent<HTMLInputElement>
  ) {
    selectFile(event.target.files?.[0]);
    event.target.value = "";
  }

  function handleDrop(
    event: DragEvent<HTMLDivElement>
  ) {
    event.preventDefault();
    setDragging(false);

    if (busy) return;

    selectFile(event.dataTransfer.files[0]);
  }

  // -------------------------------------------
  // 2. SEMGREP PROJECT SCAN
  // -------------------------------------------

  async function scanProject() {
    if (!sourceReady || busy) return;

    setScanning(true);
    resetReports();
    const request = projectRequest();

    try {
      const response = await apiFetch(
        `${API_URL}${request.prefix}/scan`,
        request.options
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.error || "Security scan failed."
        );
      }

      setResult(data as ScanResult);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to the scanner."
      );
    } finally {
      setScanning(false);
    }
  }

  // -------------------------------------------
  // 3. ORIGINAL GEMINI INVESTIGATION
  // -------------------------------------------

  async function investigateProject() {
    if (!result?.findings.length || busy) {
      return;
    }

    setInvestigating(true);
    setError("");
    setInvestigation(null);

    const request = projectRequest();

    try {
      const response = await apiFetch(
        `${API_URL}${request.prefix}/investigate?findingIndex=${selectedFindingIndex}`,
        request.options
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.error || "AI investigation failed."
        );
      }

      setInvestigation(
        data as InvestigationResult
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to connect to Gemini AI."
      );
    } finally {
      setInvestigating(false);
    }
  }

  // -------------------------------------------
  // 4. PHASE 8: AUTONOMOUS AGENT
  // -------------------------------------------

  async function runAutonomousInvestigation() {
    if (!result?.findings.length || busy) {
      return;
    }

    setAgentRunning(true);
    setAgentResult(null);
    setError("");

    const request = projectRequest();

    try {
      const response = await apiFetch(
        `${API_URL}${request.prefix}/agent/investigate?findingIndex=${selectedFindingIndex}`,
        request.options
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(
          data.error ||
            "Autonomous investigation failed."
        );
      }

      if (
        data.status !== "complete" &&
        data.status !== "partial"
      ) {
        throw new Error(
          "Unexpected response from the security agent."
        );
      }

      setAgentResult(data as AgentResult);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to run the security agent."
      );
    } finally {
      setAgentRunning(false);
    }
  }

  async function proposeFix() {
    if (!result?.findings.length || busy) return;
    releaseSnapshot(snapshotId);
    setProposing(true);
    setFixProposals([]);
    setNoSafeRepairReason("");
    setSnapshotId("");
    setDecisions({});
    setVerification(null);
    setPatchStatus("");
    setCopyStatus("");
    setCopiedPath("");
    setError("");
    const request = projectRequest();
    try {
      const response = await apiFetch(
        `${API_URL}${request.prefix}/fix/propose?findingIndex=${selectedFindingIndex}`,
        request.options
      );
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Fix proposal failed.");
      const proposals = data.proposals;
      if (Array.isArray(proposals) && proposals.length === 0 &&
          typeof data.noSafeRepairReason === "string" &&
          data.noSafeRepairReason.trim().length >= 12 && data.noSafeRepairReason.length <= 500 &&
          !data.snapshotId) {
        setNoSafeRepairReason(data.noSafeRepairReason);
        if (data.investigation?.status === "complete" && Array.isArray(data.investigation.steps)) {
          setAgentResult({ project: data.project, finding: data.finding,
            ...data.investigation } as AgentResult);
        }
        return;
      }
      if (!Array.isArray(proposals) || proposals.length < 1 || proposals.length > 3 ||
          !proposals.some((item) => item?.path === result.findings[selectedFindingIndex]?.file) ||
          new Set(proposals.map((item) => item?.path)).size !== proposals.length ||
          proposals.some((proposal) => !proposal || typeof proposal.id !== "string" ||
            typeof proposal.path !== "string" ||
            !Number.isInteger(proposal.startLine) || !Number.isInteger(proposal.endLine) ||
            typeof proposal.original !== "string" ||
            typeof proposal.replacement !== "string" ||
            typeof proposal.diff !== "string" ||
            typeof proposal.vulnerability !== "string" ||
            typeof proposal.explanation !== "string" ||
            typeof proposal.intendedBehavior !== "string" ||
            typeof proposal.assumptions !== "string" ||
            typeof proposal.sideEffects !== "string" ||
            typeof proposal.verification !== "string" ||
            typeof proposal.limitations !== "string" ||
            !proposal.diff.startsWith(`--- a/${proposal.path}\n+++ b/${proposal.path}\n`)) ||
          typeof data.snapshotId !== "string") {
        throw new Error("The fix proposal response was invalid.");
      }
      setFixProposals(proposals as FixProposal[]);
      setSnapshotId(data.snapshotId);
      setDecisions(Object.fromEntries(proposals.map((proposal) => [proposal.id, "pending"])));
      if (data.investigation?.status === "complete" &&
          Array.isArray(data.investigation.steps)) {
        setAgentResult({
          project: data.project,
          finding: data.finding,
          ...data.investigation,
        } as AgentResult);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to generate a fix proposal.");
    } finally {
      setProposing(false);
    }
  }

  async function copyPatch(proposal: FixProposal) {
    try {
      await navigator.clipboard.writeText(proposal.diff);
      setCopiedPath(proposal.path);
      setCopyStatus("Patch copied to clipboard.");
    } catch {
      setCopiedPath(proposal.path);
      setCopyStatus("Clipboard access failed. Select and copy the diff above.");
    }
  }

  async function patchRequest(path: string, payload: object) {
    const response = await apiFetch(`${API_URL}/api/patch/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json",
        ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}) },
      body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({
      error: "The server returned an invalid response. Retry this action.",
    }));
    if (!response.ok) throw new Error(data.error || "Patch review failed.");
    return data;
  }

  async function decidePatch(proposalId: string, decision: "approved" | "rejected") {
    if (!snapshotId || patchBusy) return;
    setPatchBusy(true);
    setError("");
    setPatchStatus("");
    try {
      await patchRequest("decision", { snapshotId, proposalId, decision });
      setDecisions((current) => ({ ...current, [proposalId]: decision }));
      setVerification(null);
      setPatchStatus(decision === "approved" ? "Approved for isolated verification." : "Rejected; this edit will not be verified.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to record the decision.");
    } finally {
      setPatchBusy(false);
    }
  }

  async function verifyPatch() {
    if (!snapshotId || patchBusy) return;
    setPatchBusy(true);
    setError("");
    setVerification(null);
    setPatchStatus("Running Semgrep on approved edits in an isolated snapshot...");
    try {
      const data = await patchRequest("verify", { snapshotId }) as PatchVerification;
      if (!Array.isArray(data.application) || !Array.isArray(data.resolved) ||
          !Array.isArray(data.remaining) || !Array.isArray(data.ambiguous) ||
          !Array.isArray(data.newlyIntroduced) ||
          !Number.isInteger(data.beforeCount) || !Number.isInteger(data.afterCount)) {
        throw new Error("Verification returned incomplete results. Retry the scan.");
      }
      setVerification(data);
      setPatchStatus("Isolated Semgrep re-scan complete. Review the findings below.");
    } catch (err) {
      setPatchStatus("");
      setError(err instanceof Error ? err.message : "Verification failed. Original source is unchanged.");
    } finally {
      setPatchBusy(false);
    }
  }

  async function discardPatch() {
    if (!snapshotId || patchBusy) return;
    setPatchBusy(true);
    try {
      await patchRequest("discard", { snapshotId });
      setFixProposals([]);
      setSnapshotId("");
      setDecisions({});
      setVerification(null);
      setPatchStatus("");
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to discard the snapshot.");
    } finally {
      setPatchBusy(false);
    }
  }

  // -------------------------------------------
  // 5. USER INTERFACE
  // -------------------------------------------

  if (authRequired === null || (authRequired && !sessionToken)) {
    return <main className="app access-page">
      <header className="navbar"><div className="brand"><FlowMark />
        <span>FlowRescue<span className="accent"> AI</span></span></div>
        <span className="nav-tag"><span className="status-dot" /> Controlled demo</span></header>
      <section className="access-card" aria-label="Controlled demo access">
        <span className="section-kicker">PRIVATE WORKSPACE · HUMAN CONTROLLED</span>
        <h1>{authRequired === null ? "Connecting to your security workspace" : "Welcome to FlowRescue AI"}</h1>
        <p>{authRequired === null
          ? "The scanner may need a moment to start on the demo host."
          : "From vulnerable code to a reviewed repair. Enter the shared demo code to open a temporary, private review session."}</p>
        {accessError && <div className="alert error-alert" role="alert"><strong>Connection needs attention</strong><span>{accessError}</span></div>}
        {authRequired === null ?
          <button type="button" className="primary-button" onClick={checkAccess}>Retry connection <span aria-hidden="true">↗</span></button>
          : <form onSubmit={(event) => { event.preventDefault(); void startDemoSession(); }}>
            <label htmlFor="demo-code">Demo access code</label>
            <input id="demo-code" type="password" autoComplete="off" value={demoCode}
              onChange={(event) => setDemoCode(event.target.value)} maxLength={128} />
            <button type="submit" className="primary-button" disabled={authBusy || !demoCode}>
              {authBusy ? <><span className="button-spinner" /> Checking access...</> : <>Enter workspace <span aria-hidden="true">↗</span></>}
            </button>
          </form>}
        <p className="access-footnote">Scanning is read only. AI proposals require your approval before isolated verification.</p>
      </section>
    </main>;
  }

  return (
    <main className="app">
      <header className="navbar">
        <div className="brand">
          <FlowMark />
          <span>FlowRescue<span className="accent"> AI</span></span>
        </div>
        <span className="nav-tag"><span className="status-dot" /> Controlled demo <span className="nav-divider" /> Read-only analysis</span>
      </header>

      <section className="hero">
        <div className="hero-copy">
          <div className="eyebrow"><span className="eyebrow-line" /> AI SECURITY INVESTIGATION</div>
          <h1>From vulnerable code<br />to a <span className="accent">reviewed repair.</span></h1>
          <p>Detect potential vulnerabilities, investigate code autonomously, and verify human-approved fixes.</p>
          <div className="hero-proof"><span className="proof-icon" aria-hidden="true">✓</span>
            Your source stays unchanged. Every edit requires a human decision.</div>
        </div>
        <div className="workflow-panel" aria-label="Security workflow progress">
          <div className="workflow-panel-top"><span>THE WORKFLOW</span><span className="workflow-state">Stage {stageNumber} of 4</span></div>
          <ol className="workflow-list">
            {workflow.map((step, index) => <li className={`workflow-step ${stageNumber === index + 1 ? "current" : ""} ${stageNumber > index + 1 ? "done" : ""}`} key={step.number}
              aria-current={stageNumber === index + 1 ? "step" : undefined}>
              <span className="workflow-number">{stageNumber > index + 1 ? "✓" : step.number}</span>
              <span className="workflow-step-copy"><strong>{step.label}</strong><small>{step.detail}</small></span>
              <span className="workflow-step-state">{stageNumber > index + 1 ? "Complete" : stageNumber === index + 1 ? "Current" : "Next"}</span>
            </li>)}
          </ol>
          <p>Progress reflects this session's actual scan and review state.</p>
        </div>
      </section>

      <section className="upload-card" aria-labelledby="import-heading">
        <div className="panel-heading">
          <div><span className="section-kicker">01 / SCAN</span><h2 id="import-heading">Import a project</h2>
            <p>Select a source to scan with the configured Semgrep rules.</p></div>
          <span className="panel-tag">Public repos or ZIP</span>
        </div>

        <div className="source-tabs" aria-label="Project source">
          <button type="button" className={sourceMode === "zip" ? "active" : ""}
            disabled={busy} aria-pressed={sourceMode === "zip"}
            onClick={() => { setSourceMode("zip"); resetReports(); }}>
            <span className="source-icon" aria-hidden="true">↑</span><span>Upload ZIP<small>Local project archive</small></span>
          </button>
          <button type="button" className={sourceMode === "github" ? "active" : ""}
            disabled={busy} aria-pressed={sourceMode === "github"}
            onClick={() => { setSourceMode("github"); resetReports(); }}>
            <span className="source-icon github-mark" aria-hidden="true">GH</span><span>GitHub Repository<small>Public default branch</small></span>
          </button>
        </div>

        {sourceMode === "zip" ? <div
          className={`dropzone ${
            dragging ? "dragging" : ""
          }`}
          onDragOver={(event) => {
            event.preventDefault();
            if (!busy) setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
        >
          <div className="upload-icon" aria-hidden="true">↑</div>
          <h3>Drop a ZIP to start scanning</h3>
          <p>Or choose a project archive from your computer.</p>

          <input
            id="project-upload"
            type="file"
            accept=".zip,application/zip"
            disabled={busy}
            onChange={handleInput}
          />

          <label htmlFor="project-upload" className="upload-button">Choose ZIP file</label>
          <span className="file-hint">.zip only · Up to {MAX_ZIP_MB} MB · Source is never executed</span>
        </div> : <div className="github-source">
          <label htmlFor="repository-url">Public repository URL</label>
          <input id="repository-url" type="url" inputMode="url"
            placeholder="https://github.com/owner/repo"
            value={repositoryUrl} disabled={busy}
            aria-invalid={Boolean(repositoryUrl.trim()) && !githubUrlValid}
            aria-describedby="repository-hint"
            onChange={(event) => { setRepositoryUrl(event.target.value); resetReports(); }} />
          <span id="repository-hint" className={`file-hint ${repositoryUrl.trim() && !githubUrlValid ? "input-warning" : ""}`}>
            {repositoryUrl.trim() && !githubUrlValid ? "Enter a public https://github.com/owner/repo URL without a query or branch path." :
              `Default branch · Public repositories only · Up to ${MAX_ZIP_MB} MB archive`}
          </span>
        </div>}

        {sourceMode === "zip" && file && (
          <div className="file-selected" role="status">
            <span className="file-selected-icon" aria-hidden="true">✓</span>
            <span><strong>{file.name}</strong><small>Ready to scan</small></span>
            <span className="file-size">{formatFileSize(file.size)}</span>
          </div>
        )}

        <button
          className="primary-button scan-button"
          onClick={scanProject}
          disabled={!sourceReady || busy}
        >
          {scanning ? <><span className="button-spinner" /> Scanning project...</> : <>Scan project <span aria-hidden="true">→</span></>}
        </button>

        <p className="security-note">Controlled demo · Semgrep static analysis · Imported code is read only and never executed.</p>
      </section>

      {/* ERRORS */}

      {error && (
        <div className="alert error-alert global-error" role="alert">
          <strong>Action needs attention</strong><span>{error}</span>
          <small>Your imported source is unchanged. Retry the action when ready.</small>
        </div>
      )}

      {/* SCAN RESULTS */}

      {result && (
        <section
          className="results"
          aria-live="polite"
        >
          <div className="panel-heading results-heading">
            <div><span className="section-kicker">SCAN COMPLETE</span><h2>Security Scan Results</h2>
              <p className="result-subtitle">Project: <strong>{result.project}</strong> · {result.engine}</p></div>
            <span className="panel-tag">Potential findings, not verdicts</span>
          </div>

          <div className="result-stats">
            <div className="stat-card primary-stat">
              <strong>{result.filesScanned}</strong>
              <span>Files scanned</span>
            </div>
            <div className="stat-card primary-stat">
              <strong>{result.findings.length}</strong>
              <span>Potential findings</span>
            </div>
            <div className="stat-card severity-stat high"><strong>{severityCounts.high}</strong><span>High</span></div>
            <div className="stat-card severity-stat medium"><strong>{severityCounts.medium}</strong><span>Medium</span></div>
            <div className="stat-card severity-stat low"><strong>{severityCounts.low}</strong><span>Low / info</span></div>
          </div>

          <div className="subsection-heading"><div><span className="section-kicker">FINDINGS</span>
            <h3>What the scanner observed</h3></div><span>{result.findings.length} result{result.findings.length === 1 ? "" : "s"}</span></div>
          {result.findings.length === 0 ? (
            <div className="empty-state">
              <strong>No findings from these rules</strong>
              <p>The configured Semgrep rules found no matching patterns. This does not mean the project is free of vulnerabilities.</p>
            </div>
          ) : (
            <div className="finding-grid">{result.findings.map((finding, index) => (
              <article className={`finding ${selectedFindingIndex === index ? "selected" : ""}`}
                key={`${finding.rule}-${finding.file}-${finding.line}-${index}`}>
                <button type="button" className="finding-card-button" onClick={() => selectFinding(index)}
                  disabled={busy} aria-pressed={selectedFindingIndex === index}
                  aria-label={`Select ${finding.rule} in ${finding.file} line ${finding.line}`}>
                  <span className="finding-header"><span className="finding-rule">{finding.rule}</span>
                    <span className={`severity ${severityTone(finding.severity)}`}>{finding.severity}</span></span>
                  <span className="finding-description">{finding.description}</span>
                  <span className="finding-location">{finding.file}<span>Line {finding.line}</span></span>
                  <span className="finding-footer"><span>{finding.status.replaceAll("_", " ")}</span>
                    <span>{selectedFindingIndex === index ? "Selected for investigation" : "Select finding →"}</span></span>
                </button>
              </article>
            ))}</div>
          )}

          {result.findings.length > 0 && (
            <div className="finding-choice">
              <label htmlFor="finding-select">Selected finding</label>
              <select id="finding-select" value={selectedFindingIndex} disabled={busy}
                onChange={(event) => selectFinding(Number(event.target.value))}>
                {result.findings.map((finding, index) => (
                  <option key={`${finding.file}-${finding.line}-${index}`} value={index}>
                    {finding.rule} — {finding.file}:{finding.line}
                  </option>
                ))}
              </select>
            </div>
          )}

          {/* STANDARD AI INVESTIGATION */}

          {result.findings.length > 0 && (
            <div className="investigation-section compact-action">
              <div><span className="section-kicker">QUICK CONTEXT</span><h3>AI Security Investigator</h3>
                <p className="result-subtitle">Ask Gemini for an assessment of the selected finding and its nearby code.</p></div>
              <button className="secondary-button" onClick={investigateProject} disabled={busy}>
                {investigating ? <><span className="button-spinner" /> Investigating...</> : "Investigate excerpt →"}
              </button>
              {investigating && <p className="inline-status" role="status">Gemini is analyzing the finding.</p>}
            </div>
          )}

          {/* STANDARD AI REPORT */}

          {investigation?.analysis && (
            <div className="ai-report excerpt-report">
              <div className="ai-report-header">
                <div><span className="section-kicker">AI ASSESSMENT</span><h3>Security investigation</h3></div>

                <span className="ai-model-tag">
                  {investigation.model || "Gemini AI"}
                </span>
              </div>

              {investigation.finding && (
                <p className="result-subtitle">
                  Investigating:{" "}
                  {investigation.finding.file}
                  {" — Line "}
                  {investigation.finding.line}
                </p>
              )}

              <div className="ai-content">
                <ReactMarkdown>
                  {investigation.analysis}
                </ReactMarkdown>
              </div>

              <p className="security-note">
                {investigation.disclaimer ||
                  "AI-generated analysis requires human verification."}
              </p>
            </div>
          )}

          {/* AUTONOMOUS AGENT BUTTON */}

          {result.findings.length > 0 && (
            <div className="investigation-section agent-action">
              <div><span className="section-kicker">02 / INVESTIGATE</span><h3>Autonomous Security Agent</h3>
                <p className="result-subtitle">See the agent discover files, read relevant source ranges, and build an evidence-based assessment. Its tools are read only.</p></div>
              <button className="primary-button" onClick={runAutonomousInvestigation} disabled={busy}>
                {agentRunning ? <><span className="button-spinner" /> Investigating...</> : <>Run autonomous investigation <span aria-hidden="true">→</span></>}
              </button>
              {agentRunning && <p className="inline-status" role="status">The agent is inspecting source files. Its activity timeline will appear when this request finishes.</p>}
            </div>
          )}

          {/* AUTONOMOUS AGENT REPORT */}

          {agentResult && (
            <div className="ai-report agent-report">
              <div className="ai-report-header">
                <div><span className="section-kicker">READ-ONLY AGENT</span><h3>Autonomous Investigation Report</h3></div>

                <span
                  className={`agent-status ${agentResult.status}`}
                >
                  {agentResult.status === "complete"
                    ? "Complete"
                    : "Incomplete"}
                </span>
              </div>

              <p className="result-subtitle">Model: {agentResult.model} · Tool activity below reflects this run.</p>

              {/* ACTIVITY TIMELINE */}

              <h4>Agent Activity Timeline</h4>

              <div className="agent-timeline">
                {agentResult.steps.length === 0 ? (
                  <p className="result-subtitle">
                    No tool activity was recorded.
                  </p>
                ) : (
                  agentResult.steps.map(
                    (step, index) => (
                      <div
                        className={`agent-step ${step.success ? "success" : "failed"}`}
                        key={`${step.tool}-${index}`}
                      >
                        <span className="step-index" aria-hidden="true">{String(index + 1).padStart(2, "0")}</span>

                        <div>
                          <strong>
                            {step.tool ===
                            "list_project_files"
                              ? "Project File Discovery"
                              : step.tool ===
                                  "read_project_file"
                                ? "Source File Inspection"
                                : step.tool}
                          </strong>

                          {step.path && (
                            <p>{step.path}</p>
                          )}

                          <code>{step.tool}</code>
                        </div>
                        <span className="tool-outcome">{step.success ? "Succeeded" : "Failed"}</span>
                      </div>
                    )
                  )
                )}
              </div>

              {/* AGENT ASSESSMENT */}

              <h4>
                {agentResult.status === "complete"
                  ? "Security Assessment"
                  : "Incomplete Investigation"}
              </h4>

              <div className="ai-content">
                <ReactMarkdown>
                  {agentResult.analysis}
                </ReactMarkdown>
              </div>

              {agentResult.status === "partial" && (
                <p className="agent-warning" role="status">
                  Gemini became unavailable before the
                  investigation finished. The tool
                  activity above is preserved, but the
                  final risk assessment is incomplete.
                  You can retry the investigation.
                </p>
              )}

              <p className="security-note">
                {agentResult.disclaimer ||
                  "AI-generated assessments require human verification."}
              </p>
            </div>
          )}

          {result.findings.length > 0 && (
            <div className="investigation-section proposal-action">
              <div><span className="section-kicker">03 / REVIEW</span><h3>Proposed Security Fix</h3>
                <p className="result-subtitle">Request a reviewable code change for this finding. The agent reads source files but never changes them.</p></div>
              <button className="primary-button" onClick={proposeFix} disabled={busy}>
                {proposing ? <><span className="button-spinner" /> Investigating and proposing...</> : <>Generate fix proposal <span aria-hidden="true">→</span></>}
              </button>
              {proposing && <p className="inline-status" role="status">Gemini is investigating the finding and preparing a patch for review.</p>}
              {noSafeRepairReason && <div className="alert caution-alert" role="status">
                <strong>No safe repair can be proposed</strong><span>{noSafeRepairReason}</span>
                <small>No patch was created. Review this finding manually.</small>
              </div>}
            </div>
          )}

          {fixProposals.map((fixProposal) => (
            <section className="ai-report fix-proposal" aria-label={`Proposed Security Fix for ${fixProposal.path}`} key={fixProposal.path}>
              <div className="ai-report-header">
                <div><span className="section-kicker">FILE EDIT · HUMAN REVIEW REQUIRED</span><h3>Proposed Security Fix</h3></div>
                <span className="ai-model-tag">{fixProposal.model || "Gemini AI"}</span>
              </div>
              <div className="proposal-meta"><code>{fixProposal.path}</code><span>Lines {fixProposal.startLine}–{fixProposal.endLine}</span>
                <span className={`review-status ${decisions[fixProposal.id] || "pending"}`}>{decisions[fixProposal.id] || "pending"}</span></div>
              <div className="proposal-summary"><span>VULNERABILITY ADDRESSED</span><p>{fixProposal.vulnerability}</p></div>
              <div className="fix-comparison">
                <div className="code-card before"><h4>Original code</h4><pre><code>{fixProposal.original}</code></pre></div>
                <div className="code-card after"><h4>Proposed replacement</h4><pre><code>{fixProposal.replacement}</code></pre></div>
              </div>
              <div className="diff-heading"><h4>Reviewable unified diff</h4><span>Read-only proposal</span></div>
              <pre className="diff-view"><code>{fixProposal.diff.split("\n").map((line, index) => (
                <span className={line.startsWith("+") && !line.startsWith("+++") ? "diff-add" :
                  line.startsWith("-") && !line.startsWith("---") ? "diff-remove" :
                  line.startsWith("@@") ? "diff-hunk" : ""} key={index}>{line}{"\n"}</span>
              ))}</code></pre>
              <div className="patch-actions">
                <button type="button" className="secondary-button" onClick={() => copyPatch(fixProposal)}>Copy patch</button>
                <button type="button" className="review-button approve" disabled={busy}
                  onClick={() => decidePatch(fixProposal.id, "approved")} aria-label={`Approve proposed edit to ${fixProposal.path}`}>Approve edit</button>
                <button type="button" className="review-button reject" disabled={busy}
                  onClick={() => decidePatch(fixProposal.id, "rejected")} aria-label={`Reject proposed edit to ${fixProposal.path}`}>Reject edit</button>
                {copiedPath === fixProposal.path && copyStatus && <span role="status">{copyStatus}</span>}
              </div>
              <div className="proposal-details">
                <div><h4>Why this change</h4><p>{fixProposal.explanation}</p></div>
                <div><h4>Intended behavior</h4><p>{fixProposal.intendedBehavior}</p></div>
                <div><h4>Assumptions</h4><p>{fixProposal.assumptions}</p></div>
                <div><h4>Possible side effects</h4><p>{fixProposal.sideEffects}</p></div>
                <div className="wide"><h4>Recommended verification</h4><p>{fixProposal.verification}</p></div>
              </div>
              <p className="agent-warning"><strong>Confidence limits:</strong> {fixProposal.limitations} Approval permits only an isolated Semgrep re-scan.</p>
            </section>
          ))}

          {snapshotId && <section className="ai-report patch-review" aria-label="Patch Review and Verification">
            <div className="ai-report-header"><div><span className="section-kicker">04 / VERIFY</span><h3>Patch Review &amp; Verification</h3></div>
              <span className="panel-tag">Isolated snapshot only</span></div>
            <p>Review each file separately. Only approved edits enter a temporary snapshot. The uploaded ZIP and GitHub repository remain unchanged.</p>
            <div className="decision-summary" aria-label="Approval status">
              <span className="approved">{approvedCount} approved</span><span className="rejected">{rejectedCount} rejected</span><span className="pending">{pendingCount} pending</span>
            </div>
            {patchStatus && <p className="inline-status" role="status">{patchStatus}</p>}
            <div className="patch-actions">
              <button type="button" className="primary-button" onClick={verifyPatch}
                disabled={busy || approvedCount === 0}>
                {patchBusy ? <><span className="button-spinner" /> Verifying...</> : <>Verify approved changes <span aria-hidden="true">→</span></>}
              </button>
              <button type="button" className="secondary-button" onClick={discardPatch} disabled={busy}>Discard snapshot</button>
            </div>
            {verification && <div className="verification-results">
              <div className="subsection-heading"><div><span className="section-kicker">SEMGREP RE-SCAN COMPLETE</span><h4>Before and after</h4></div></div>
              <div className="verification-counts"><div><strong>{verification.beforeCount}</strong><span>Before</span></div>
                <span aria-hidden="true">→</span><div><strong>{verification.afterCount}</strong><span>After</span></div></div>
              <div className="verification-categories">
                <span className="resolved">{verification.resolved.length} disappeared</span>
                <span className="remaining">{verification.remaining.length} remaining</span>
                <span className="ambiguous">{verification.ambiguous.length} ambiguous</span>
                <span className="new">{verification.newlyIntroduced.length} newly detected</span>
              </div>
              <h4>Applied to the isolated snapshot</h4>
              {verification.application.map((change, index) => <div key={`${change.path}-${index}`}>
                <p className="applied-path">{change.path}</p>
                <div className="fix-comparison">
                  <div className="code-card before"><h4>Original</h4><pre><code>{change.original}</code></pre></div>
                  <div className="code-card after"><h4>Patched snapshot</h4><pre><code>{change.replacement}</code></pre></div>
                </div>
              </div>)}
              <div className="finding-comparison-list">
                {verification.resolved.length > 0 && <div className="comparison-group resolved"><h4>Disappeared from Semgrep</h4>{verification.resolved.map((item, index) => <p key={index}>{item.rule} · {item.file}:{item.line}</p>)}</div>}
                {verification.remaining.length > 0 && <div className="comparison-group remaining"><h4>Remaining findings</h4>{verification.remaining.map((item, index) => <p key={index}>{item.after.rule} · {item.after.file}:{item.after.line} (was line {item.before.line})</p>)}</div>}
                {verification.ambiguous.length > 0 && <div className="comparison-group ambiguous"><h4>Identity uncertain</h4><p>Matching could not distinguish these same-rule occurrences. Review both locations.</p>{verification.ambiguous.map((item, index) => <p key={index}>{item.before.rule} · {item.before.file}: before line {item.before.line}, after line {item.after.line}</p>)}</div>}
                {verification.newlyIntroduced.length > 0 && <div className="comparison-group new"><h4>Newly detected findings</h4>{verification.newlyIntroduced.map((item, index) => <p key={index}>{item.rule} · {item.file}:{item.line}</p>)}</div>}
              </div>
              <p className="agent-warning">{verification.warning}</p>
              <p className="security-note">A finding disappearing from Semgrep is not proof that the code is secure.</p>
            </div>}
          </section>}

          {/* SCANNER DISCLAIMER */}

          <p className="security-note results-disclaimer">{result.disclaimer}</p>
        </section>
      )}

      {/* FEATURES */}

      <section className="features">
        <div>
          <span className="feature-icon">◎</span>
          <h3>Detect</h3>
          <p>
            Find potential security weaknesses
            using Semgrep static analysis.
          </p>
        </div>

        <div>
          <span className="feature-icon">◇</span>
          <h3>Investigate</h3>
          <p>
            Investigate security findings through
            Gemini and read-only agent tools.
          </p>
        </div>

        <div>
          <span className="feature-icon">✓</span>
          <h3>Propose & Review</h3>
          <p>
            Approve individual edits and compare Semgrep findings
            on an isolated patched snapshot.
          </p>
        </div>
      </section>

      {/* FOOTER */}

      <footer>
        FlowRescue AI · Homingo Hack Days 2026
      </footer>
    </main>
  );
}

export default App;
