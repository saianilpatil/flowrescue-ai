
import { useEffect, useState } from "react";
import type { ChangeEvent, DragEvent } from "react";
import ReactMarkdown from "react-markdown";
import "./App.css";

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:3001";
const MAX_ZIP_MB = Number(import.meta.env.VITE_MAX_ZIP_MB || 25);
const MAX_FILE_SIZE = MAX_ZIP_MB * 1024 * 1024;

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
    if ((sourceMode === "zip" ? !file : !repositoryUrl.trim()) || busy) return;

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
      setCopyStatus("Clipboard access failed. Select and copy the diff below.");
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
    return <main className="app">
      <header className="navbar"><div className="brand"><span className="brand-icon">✦</span>
        <span>FlowRescue<span className="accent"> AI</span></span></div>
        <span className="nav-tag">Security Workspace</span></header>
      <section className="upload-card access-card" aria-label="Controlled demo access">
        <h1>{authRequired === null ? "Connecting to FlowRescue AI" : "Enter the demo access code"}</h1>
        <p>{authRequired === null
          ? "The scanner may need a moment to start."
          : "A temporary session keeps your scan and patch review separate from other visitors."}</p>
        {accessError && <p className="error" role="alert">{accessError}</p>}
        {authRequired === null ?
          <button type="button" className="scan-button" onClick={checkAccess}>Retry connection</button>
          : <form onSubmit={(event) => { event.preventDefault(); void startDemoSession(); }}>
            <label htmlFor="demo-code">Demo access code</label>
            <input id="demo-code" type="password" autoComplete="off" value={demoCode}
              onChange={(event) => setDemoCode(event.target.value)} maxLength={128} />
            <button type="submit" className="scan-button" disabled={authBusy || !demoCode}>
              {authBusy ? "Checking access..." : "Enter secure demo"}
            </button>
          </form>}
      </section>
    </main>;
  }

  return (
    <main className="app">

      {/* NAVIGATION */}

      <header className="navbar">
        <div className="brand">
          <span className="brand-icon">✦</span>
          <span>
            FlowRescue
            <span className="accent"> AI</span>
          </span>
        </div>

        <span className="nav-tag">
          Security Workspace
        </span>
      </header>

      {/* HERO */}

      <section className="hero">
        <div className="eyebrow">
          AI-POWERED SECURITY ENGINEERING
        </div>

        <h1>
          Your code deserves
          <br />
          <span className="accent">
            better protection.
          </span>
        </h1>

        <p>
          Discover vulnerabilities, investigate
          potential risks, and prepare secure fixes
          with your AI security engineer.
        </p>
      </section>

      {/* PROJECT UPLOAD */}

      <section className="upload-card">
        <div className="section-heading">
          <h2>Start a security audit</h2>
          <p>Import your project to begin.</p>
        </div>

        <div className="source-tabs" aria-label="Project source">
          <button type="button" className={sourceMode === "zip" ? "active" : ""}
            disabled={busy} aria-pressed={sourceMode === "zip"}
            onClick={() => { setSourceMode("zip"); resetReports(); }}>
            ZIP upload
          </button>
          <button type="button" className={sourceMode === "github" ? "active" : ""}
            disabled={busy} aria-pressed={sourceMode === "github"}
            onClick={() => { setSourceMode("github"); resetReports(); }}>
            Public GitHub URL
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
          <div className="upload-icon">↑</div>

          <h3>Drop your project here</h3>
          <p>or browse your files to get started</p>

          <input
            id="project-upload"
            type="file"
            accept=".zip,application/zip"
            disabled={busy}
            onChange={handleInput}
          />

          <label
            htmlFor="project-upload"
            className="upload-button"
          >
            Choose ZIP File
          </label>

          <span className="file-hint">
            ZIP format · Maximum {MAX_ZIP_MB} MB
          </span>
        </div> : <div className="github-source">
          <label htmlFor="repository-url">Public repository URL</label>
          <input id="repository-url" type="url" inputMode="url"
            placeholder="https://github.com/owner/repo"
            value={repositoryUrl} disabled={busy}
            onChange={(event) => { setRepositoryUrl(event.target.value); resetReports(); }} />
          <span className="file-hint">Default branch · Public repositories · Maximum {MAX_ZIP_MB} MB archive</span>
        </div>}

        {sourceMode === "zip" && file && (
          <div className="file-selected">
            <span>📦 {file.name}</span>
            <span>
              {(file.size / 1024 / 1024).toFixed(2)} MB
            </span>
          </div>
        )}

        <button
          className="scan-button"
          onClick={scanProject}
          disabled={(sourceMode === "zip" ? !file : !repositoryUrl.trim()) || busy}
        >
          {scanning
            ? "Scanning project..."
            : "Scan Project"}
        </button>

        <p className="security-note">
          Local prototype. Scanning uses Semgrep static analysis.
          Repository code is read only and never executed.
        </p>
      </section>

      {/* ERRORS */}

      {error && (
        <div className="results" role="alert">
          <p className="error">{error}</p>
        </div>
      )}

      {/* SCAN RESULTS */}

      {result && (
        <section
          className="results"
          aria-live="polite"
        >
          <h2>Security Scan Results</h2>

          <p className="result-subtitle">
            Project: {result.project}
          </p>

          <div className="result-stats">
            <div>
              <strong>{result.filesScanned}</strong>
              <span>Files scanned</span>
            </div>

            <div>
              <strong>{result.findings.length}</strong>
              <span>Potential issues</span>
            </div>
          </div>

          {/* SEMGREP FINDINGS */}

          {result.findings.length === 0 ? (
            <div className="finding">
              No findings were reported by the
              configured rules. This does not mean
              the project is free of vulnerabilities.
            </div>
          ) : (
            result.findings.map((finding, index) => (
              <article
                className="finding"
                key={`${finding.rule}-${finding.file}-${finding.line}-${index}`}
              >
                <div className="finding-header">
                  <h3>{finding.rule}</h3>

                  <span className="severity">
                    {finding.severity}
                  </span>
                </div>

                <p>{finding.description}</p>

                <div className="finding-location">
                  {finding.file} — Line {finding.line}
                </div>

                <small>
                  Status: {finding.status}
                </small>
              </article>
            ))
          )}

          {result.findings.length > 0 && (
            <div className="finding-choice">
              <label htmlFor="finding-select">Finding to investigate and repair</label>
              <select id="finding-select" value={selectedFindingIndex} disabled={busy}
                onChange={(event) => {
                  releaseSnapshot(snapshotId);
                  setSelectedFindingIndex(Number(event.target.value));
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
                }}>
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
            <div className="investigation-section">
              <h3>AI Security Investigator</h3>

              <p className="result-subtitle">
                Ask Gemini to investigate the selected
                finding using the relevant
                code excerpt.
              </p>

              <button
                className="scan-button"
                onClick={investigateProject}
                disabled={busy}
              >
                {investigating
                  ? "Gemini is investigating..."
                  : "✦ Investigate Selected Finding with AI"}
              </button>

              {investigating && (
                <p
                  className="security-note"
                  role="status"
                >
                  Gemini is analyzing the finding.
                </p>
              )}
            </div>
          )}

          {/* STANDARD AI REPORT */}

          {investigation?.analysis && (
            <div className="ai-report">
              <div className="ai-report-header">
                <h3>✦ AI Security Investigation</h3>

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
            <div className="investigation-section">
              <h3>Autonomous Security Agent</h3>

              <p className="result-subtitle">
                Go beyond predefined code excerpts.
                Allow Gemini to discover and inspect
                project files using controlled,
                read-only tools.
              </p>

              <button
                className="scan-button"
                onClick={runAutonomousInvestigation}
                disabled={busy}
              >
                {agentRunning
                  ? "Agent is investigating..."
                  : "✦ Run Autonomous Investigation"}
              </button>

              {agentRunning && (
                <p
                  className="security-note"
                  role="status"
                >
                  The agent is inspecting source files.
                  Its activity timeline will appear
                  when the request finishes.
                </p>
              )}
            </div>
          )}

          {/* AUTONOMOUS AGENT REPORT */}

          {agentResult && (
            <div className="ai-report">
              <div className="ai-report-header">
                <h3>
                  ✦ Autonomous Investigation Report
                </h3>

                <span
                  className={`agent-status ${agentResult.status}`}
                >
                  {agentResult.status === "complete"
                    ? "Complete"
                    : "Incomplete"}
                </span>
              </div>

              <p className="result-subtitle">
                Model: {agentResult.model}
              </p>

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
                        className="agent-step"
                        key={`${step.tool}-${index}`}
                      >
                        <span aria-hidden="true">
                          {step.success ? "✓" : "!"}
                        </span>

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

                          <p>
                            {step.success
                              ? "Tool executed successfully"
                              : "Tool execution failed"}
                          </p>
                        </div>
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
            <div className="investigation-section">
              <h3>Proposed Security Fix</h3>
              <p className="result-subtitle">
                Generate a reviewable proposal for the selected finding.
                The agent reads source files but never changes them.
              </p>
              <button className="scan-button" onClick={proposeFix} disabled={busy}>
                {proposing ? "Investigating and proposing..." : "✦ Generate Fix Proposal"}
              </button>
              {proposing && <p className="security-note" role="status">
                Gemini is investigating the finding and preparing a patch for review.
              </p>}
              {noSafeRepairReason && <p className="agent-warning" role="status">
                <strong>No safe repair can be proposed:</strong> {noSafeRepairReason}
                {" "}No patch was created; review this finding manually.
              </p>}
            </div>
          )}

          {fixProposals.map((fixProposal) => (
            <section className="ai-report fix-proposal" aria-label={`Proposed Security Fix for ${fixProposal.path}`} key={fixProposal.path}>
              <div className="ai-report-header">
                <h3>Proposed Security Fix</h3>
                <span className="ai-model-tag">{fixProposal.model || "Gemini AI"}</span>
              </div>
              <p className="result-subtitle">{fixProposal.path}, lines {fixProposal.startLine}–{fixProposal.endLine}</p>
              <p className="review-status">Review status: <strong>{decisions[fixProposal.id] || "pending"}</strong></p>
              <h4>Vulnerability addressed</h4>
              <p>{fixProposal.vulnerability}</p>
              <div className="fix-comparison">
                <div><h4>Before</h4><pre><code>{fixProposal.original}</code></pre></div>
                <div><h4>Proposed replacement</h4><pre><code>{fixProposal.replacement}</code></pre></div>
              </div>
              <h4>Reviewable diff</h4>
              <div className="patch-actions">
                <button type="button" className="upload-button" onClick={() => copyPatch(fixProposal)}>Copy Patch</button>
                <button type="button" className="review-button approve" disabled={patchBusy}
                  onClick={() => decidePatch(fixProposal.id, "approved")}>Approve</button>
                <button type="button" className="review-button reject" disabled={patchBusy}
                  onClick={() => decidePatch(fixProposal.id, "rejected")}>Reject</button>
                {copiedPath === fixProposal.path && copyStatus && <span role="status">{copyStatus}</span>}
              </div>
              <pre className="diff-view"><code>{fixProposal.diff.split("\n").map((line, index) => (
                <span className={line.startsWith("+") && !line.startsWith("+++") ? "diff-add" :
                  line.startsWith("-") && !line.startsWith("---") ? "diff-remove" :
                  line.startsWith("@@") ? "diff-hunk" : ""} key={index}>{line}{"\n"}</span>
              ))}</code></pre>
              <h4>Why this change</h4><p>{fixProposal.explanation}</p>
              <h4>Intended behavior</h4><p>{fixProposal.intendedBehavior}</p>
              <h4>Assumptions</h4><p>{fixProposal.assumptions}</p>
              <h4>Possible side effects</h4><p>{fixProposal.sideEffects}</p>
              <h4>Recommended verification</h4><p>{fixProposal.verification}</p>
              <p className="agent-warning"><strong>Confidence limits:</strong> {fixProposal.limitations} Approval permits only an isolated Semgrep re-scan.</p>
            </section>
          ))}

          {snapshotId && <section className="ai-report patch-review" aria-label="Patch Review and Verification">
            <div className="ai-report-header"><h3>Patch Review &amp; Verification</h3></div>
            <p>Review each file separately. Only approved edits are applied to a temporary snapshot; the uploaded ZIP and GitHub repository remain unchanged.</p>
            <p>{fixProposals.filter((proposal) => decisions[proposal.id] === "approved").length} approved · {fixProposals.filter((proposal) => decisions[proposal.id] === "rejected").length} rejected · {fixProposals.filter((proposal) => decisions[proposal.id] === "pending").length} pending</p>
            {patchStatus && <p className="security-note" role="status">{patchStatus}</p>}
            <div className="patch-actions">
              <button type="button" className="scan-button" onClick={verifyPatch}
                disabled={patchBusy || !fixProposals.some((proposal) => decisions[proposal.id] === "approved")}>
                {patchBusy ? "Working..." : "Verify Approved Changes"}
              </button>
              <button type="button" className="review-button reject" onClick={discardPatch} disabled={patchBusy}>Discard Snapshot</button>
            </div>
            {verification && <div className="verification-results" role="status">
              <h4>Isolated patch application</h4>
              {verification.application.map((change, index) => <div key={`${change.path}-${index}`}>
                <p>{change.path}: applied to snapshot</p>
                <div className="fix-comparison">
                  <div><h4>Original</h4><pre><code>{change.original}</code></pre></div>
                  <div><h4>Patched</h4><pre><code>{change.replacement}</code></pre></div>
                </div>
              </div>)}
              <h4>Semgrep findings: {verification.beforeCount} before → {verification.afterCount} after</h4>
              <p>Disappeared: {verification.resolved.length} · Remaining: {verification.remaining.length} · Ambiguous: {verification.ambiguous.length} · Newly detected: {verification.newlyIntroduced.length}</p>
              {verification.resolved.length > 0 && <div><h4>Disappeared from Semgrep</h4>{verification.resolved.map((item, index) => <p key={index}>{item.rule} · {item.file}:{item.line}</p>)}</div>}
              {verification.remaining.length > 0 && <div><h4>Remaining findings</h4>{verification.remaining.map((item, index) => <p key={index}>{item.after.rule} · {item.after.file}:{item.after.line} (was line {item.before.line})</p>)}</div>}
              {verification.ambiguous.length > 0 && <div className="agent-warning"><h4>Identity uncertain</h4><p>These findings share a rule and file, but their source fingerprints and locations do not establish whether the same occurrence survived. Review both locations.</p>{verification.ambiguous.map((item, index) => <p key={index}>{item.before.rule} · {item.before.file}: before line {item.before.line}, after line {item.after.line}</p>)}</div>}
              {verification.newlyIntroduced.length > 0 && <div className="agent-warning"><h4>Newly detected findings</h4>{verification.newlyIntroduced.map((item, index) => <p key={index}>{item.rule} · {item.file}:{item.line}</p>)}</div>}
              <p className="agent-warning">{verification.warning}</p>
            </div>}
          </section>}

          {/* SCANNER DISCLAIMER */}

          <p className="security-note">
            {result.disclaimer}
          </p>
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
