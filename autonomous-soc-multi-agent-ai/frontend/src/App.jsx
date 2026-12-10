import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createAlert,
  getAiStatus,
  getAlerts,
  getStats,
  investigateAlert,
} from "./services/api";

const emptyStats = {
  total_alerts: 0,
  high: 0,
  critical: 0,
  medium: 0,
  investigated: 0,
};

const priorityClass = (priority) => `priority priority-${priority.toLowerCase()}`;
const modelExplanationPrefix =
  "Model explanation (AI-generated, not independently verified): ";

const providerName = (provider) =>
  ({ groq: "GroqCloud", ollama: "Ollama", none: "AI disabled" })[provider] ??
  provider ??
  "AI";

const inferenceName = (status) =>
  ({
    success: "last inference succeeded",
    not_run: "no inference run yet",
    disabled: "disabled; rule-based mode",
    missing_api_key: "API key missing; rule-based fallback",
    timeout: "last inference timed out; rule-based fallback",
    rate_limited: "rate limited; rule-based fallback",
    authentication_error: "authentication failed; rule-based fallback",
    malformed_response: "invalid model response; rule-based fallback",
    provider_error: "provider unavailable; rule-based fallback",
  })[status] ?? `last inference: ${status ?? "unknown"}`;

const aiStatusText = (status) => {
  const active = `${providerName(status.provider)} · ${status.model ?? "no model"}`;
  const activeState = status.configured
    ? "configured"
    : inferenceName(status.status);
  if (status.last_inference_status === "not_run") {
    return `${active} · ${activeState}${status.configured ? "; no inference yet" : ""}`;
  }
  const lastRunProvider = status.last_inference_provider
    ? `${providerName(status.last_inference_provider)} · ${status.last_inference_model ?? "no model"}`
    : active;
  return `${active} · ${activeState} · Last run (${lastRunProvider}): ${inferenceName(status.last_inference_status)}`;
};

function App() {
  const sourceInputRef = useRef(null);
  const [stats, setStats] = useState(emptyStats);
  const [alerts, setAlerts] = useState([]);
  const [aiStatus, setAiStatus] = useState(null);
  const [source, setSource] = useState("manual");
  const [message, setMessage] = useState("");
  const [selectedInvestigation, setSelectedInvestigation] = useState(null);
  const [isInvestigationOpen, setIsInvestigationOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [investigatingId, setInvestigatingId] = useState(null);
  const [error, setError] = useState("");

  const updateSpotlight = (event) => {
    const bounds = event.currentTarget.getBoundingClientRect();
    event.currentTarget.style.setProperty("--spot-x", `${event.clientX - bounds.left}px`);
    event.currentTarget.style.setProperty("--spot-y", `${event.clientY - bounds.top}px`);
    event.currentTarget.style.setProperty("--spot-opacity", "1");
  };

  const clearSpotlight = (event) => {
    event.currentTarget.style.setProperty("--spot-opacity", "0");
  };

  const refresh = useCallback(async () => {
    setError("");
    try {
      const [nextStats, nextAlerts, nextAiStatus] = await Promise.all([
        getStats(),
        getAlerts(),
        getAiStatus(),
      ]);
      setStats(nextStats);
      setAlerts(nextAlerts);
      setAiStatus(nextAiStatus);
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const submitAlert = async (event) => {
    event.preventDefault();
    if (!message.trim()) return;

    setSubmitting(true);
    setError("");
    try {
      await createAlert({ source: source.trim() || "manual", raw_message: message.trim() });
      setMessage("");
      await refresh();
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setSubmitting(false);
    }
  };

  const runInvestigation = async (alertId) => {
    setInvestigatingId(alertId);
    setError("");
    try {
      const result = await investigateAlert(alertId);
      setSelectedInvestigation(result);
      setIsInvestigationOpen(true);
      await refresh();
    } catch (requestError) {
      setError(requestError.message);
    } finally {
      setInvestigatingId(null);
    }
  };

  const sortedAlerts = useMemo(
    () => [...alerts].sort((left, right) => right.id - left.id),
    [alerts],
  );
  const aiStatusClass =
    aiStatus?.last_inference_status === "success" &&
    aiStatus?.last_inference_provider === aiStatus?.provider &&
    aiStatus?.last_inference_model === aiStatus?.model
      ? "online"
      : aiStatus && (!aiStatus.configured || aiStatus.last_inference_status !== "not_run")
        ? "error"
        : "";

  return (
    <div className="app-shell">
      <div className="ambient-glow ambient-glow-one" />
      <div className="ambient-glow ambient-glow-two" />
      <header className="topbar">
        <div>
          <p className="eyebrow">Security Operations Center</p>
          <h1>Autonomous SOC</h1>
        </div>
        <div
          className="system-state"
          title={aiStatus?.last_inference_at ? `Last inference: ${aiStatus.last_inference_at}` : ""}
        >
          <span className={`status-dot ${aiStatusClass}`} />
          {aiStatus
            ? aiStatusText(aiStatus)
            : "Checking AI configuration"}
        </div>
      </header>

      <main className="content">
        {error && <div className="error-banner">{error}</div>}

        <section className="stats-grid" aria-label="SOC summary">
          <StatCard label="Total alerts" value={stats.total_alerts} onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight} />
          <StatCard label="Critical" value={stats.critical} tone="critical" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight} />
          <StatCard label="High priority" value={stats.high} tone="high" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight} />
          <StatCard label="Medium priority" value={stats.medium} tone="medium" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight} />
          <StatCard label="Investigated" value={stats.investigated} tone="success" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight} />
        </section>

        <section className="workspace-grid">
          <div className="panel spotlight-panel" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight}>
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Manual testing</p>
                  <h2>Submit a manual alert</h2>
              </div>
              <button
                className="panel-icon"
                type="button"
                aria-label="Start a manual alert"
                onClick={() => sourceInputRef.current?.focus()}
              >
                +
              </button>
            </div>
            <form onSubmit={submitAlert} className="alert-form">
              <label>
                Alert source
                <input
                  ref={sourceInputRef}
                  value={source}
                  onChange={(event) => setSource(event.target.value)}
                  placeholder="e.g. firewall-monitor"
                />
              </label>
              <label>
                Raw alert message
                <textarea
                  value={message}
                  onChange={(event) => setMessage(event.target.value)}
                  placeholder="Failed SSH login for admin from suspicious IP..."
                  rows="6"
                  required
                />
              </label>
              <button className="primary-button" type="submit" disabled={submitting}>
                {submitting ? "Analyzing..." : "Analyze manual alert"}
              </button>
            </form>
          </div>

          <div className="panel investigation-panel spotlight-panel" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight}>
            <div className="panel-heading">
              <div>
                <p className="eyebrow">Explainable response</p>
                <h2>Investigation result</h2>
              </div>
              {selectedInvestigation && (
                <span className={priorityClass(selectedInvestigation.risk_level)}>
                  {selectedInvestigation.risk_level}
                </span>
              )}
            </div>
            {selectedInvestigation ? (
              <div className="result-preview">
                <InvestigationResult result={selectedInvestigation} compact />
                <button
                  className="secondary-button"
                  type="button"
                  onClick={() => setIsInvestigationOpen(true)}
                >
                  Open full result
                </button>
              </div>
            ) : (
              <div className="empty-state">
                Select <strong>Investigate</strong> on an alert to view the agent findings,
                verdict, recommendation, and collected evidence.
              </div>
            )}
          </div>
        </section>

        <section className="panel alerts-panel spotlight-panel" onMouseMove={updateSpotlight} onMouseLeave={clearSpotlight}>
          <div className="panel-heading">
            <div>
              <p className="eyebrow">Live queue</p>
              <h2>Alert triage queue</h2>
            </div>
            <button className="secondary-button" type="button" onClick={refresh}>
              Refresh
            </button>
          </div>
          {loading ? (
            <div className="empty-state">Loading alerts...</div>
          ) : sortedAlerts.length === 0 ? (
            <div className="empty-state">
              No alerts yet. Submit a manual alert or send one from Wazuh to begin triage.
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Alert</th>
                    <th>Classification</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {sortedAlerts.map((alert) => (
                    <tr key={alert.id}>
                      <td>
                        <div className="alert-title">{alert.source}</div>
                        <div className="alert-message">{alert.raw_message}</div>
                        <div className="alert-reason">{alert.reason}</div>
                      </td>
                      <td>
                        <div>{alert.alert_type}</div>
                        <span className={priorityClass(alert.priority)}>{alert.priority}</span>
                      </td>
                      <td>{Math.round(alert.confidence * 100)}%</td>
                      <td>
                        <span className={`status-pill status-${alert.status}`}>{alert.status}</span>
                      </td>
                      <td className="action-cell">
                        <button
                          className="secondary-button"
                          type="button"
                          onClick={() => runInvestigation(alert.id)}
                          disabled={investigatingId === alert.id}
                        >
                          {investigatingId === alert.id ? "Running..." : "Investigate"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </main>
      {isInvestigationOpen && selectedInvestigation && (
        <InvestigationModal
          result={selectedInvestigation}
          onClose={() => setIsInvestigationOpen(false)}
        />
      )}
    </div>
  );
}

function StatCard({ label, value, tone = "", onMouseMove, onMouseLeave }) {
  return (
    <div className={`stat-card spotlight-panel ${tone}`} onMouseMove={onMouseMove} onMouseLeave={onMouseLeave}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function downloadInvestigation(result) {
  const modelExplanation = result.evidence.find((item) =>
    item.startsWith(modelExplanationPrefix)
  );
  const evidence = result.evidence.filter(
    (item) => !item.startsWith(modelExplanationPrefix)
  );
  const content = [
    "AUTONOMOUS SOC - INVESTIGATION REPORT",
    "",
    `Verdict: ${result.verdict.replaceAll("_", " ")}`,
    `Risk level: ${result.risk_level}`,
    `AI provider: ${providerName(result.ai_provider)}`,
    `AI model: ${result.ai_model ?? "none"}`,
    `Investigation mode: ${result.investigation_mode ?? "not recorded"}`,
    `Inference status: ${inferenceName(result.inference_status)}`,
    `Summary: ${result.summary}`,
    `Recommendation: ${result.recommendation}`,
    "",
    ...(result.ai_analysis
      ? [
          "Structured AI assessment (advisory; not independently verified):",
          result.ai_analysis.summary,
          "Evidence:",
          ...result.ai_analysis.evidence.map((item) => `- ${item}`),
          "Hypotheses:",
          ...result.ai_analysis.hypotheses.map(
            (item) => `- ${item.hypothesis} (${Math.round(item.confidence * 100)}% confidence)`,
          ),
          "Missing information:",
          ...result.ai_analysis.missing_information.map((item) => `- ${item}`),
          `Uncertainty: ${result.ai_analysis.uncertainty}`,
          "AI recommendations:",
          ...result.ai_analysis.recommendations.map((item) => `- ${item}`),
          "",
        ]
      : []),
    `Alert source: ${result.alert?.source ?? "unknown"}`,
    `Submitted alert text (not independently verified): ${result.alert?.raw_message ?? "Unavailable"}`,
    "",
    ...(modelExplanation
      ? [
          "AI assessment (not independently verified):",
          modelExplanation.slice(modelExplanationPrefix.length),
          "",
        ]
      : []),
    "Alert-text observations and rule-based findings (not independently verified):",
    ...evidence.map((item) => `- ${item}`),
  ].join("\n");
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `soc-investigation-${result.alert?.id ?? "report"}.txt`;
  link.click();
  URL.revokeObjectURL(url);
}

function InvestigationModal({ result, onClose }) {
  return (
    <div className="modal-backdrop" role="presentation" onClick={onClose}>
      <section
        className="investigation-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="investigation-title"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="modal-heading">
          <div>
            <p className="eyebrow">Investigation report</p>
            <h2 id="investigation-title">Security analysis result</h2>
          </div>
          <button className="close-button" type="button" onClick={onClose} aria-label="Close result">
            ×
          </button>
        </div>
        <InvestigationResult result={result} />
        <div className="modal-actions">
          <button className="secondary-button" type="button" onClick={() => downloadInvestigation(result)}>
            Download result
          </button>
          <button className="primary-button" type="button" onClick={onClose}>
            Done
          </button>
        </div>
      </section>
    </div>
  );
}

function InvestigationResult({ result, compact = false }) {
  const modelExplanation = result.evidence.find((item) =>
    item.startsWith(modelExplanationPrefix)
  );
  const evidence = result.evidence.filter(
    (item) => !item.startsWith(modelExplanationPrefix)
  );

  return (
    <div className="investigation-result">
      <div className="verdict-box">
        <span>Verdict</span>
        <strong className={`verdict-${result.verdict.toLowerCase()}`}>
          {result.verdict.replaceAll("_", " ")}
        </strong>
      </div>
      <p>{result.summary}</p>
      <div className="ai-metadata">
        {providerName(result.ai_provider)} · {result.ai_model ?? "no model"} ·{" "}
        {result.investigation_mode ?? "mode not recorded"} ·{" "}
        {inferenceName(result.inference_status)}
      </div>
      {!compact && <div className="result-section">
        <span className="result-label">Recommendation</span>
        <p>{result.recommendation}</p>
      </div>}
      {!compact && result.ai_analysis && <div className="result-section ai-analysis">
        <span className="result-label">Structured AI assessment (advisory)</span>
        <p>{result.ai_analysis.summary}</p>
        <span className="result-label">Evidence</span>
        <ul>{result.ai_analysis.evidence.map((item, index) => <li key={`ai-evidence-${index}`}>{item}</li>)}</ul>
        <span className="result-label">Hypotheses</span>
        <ul>
          {result.ai_analysis.hypotheses.map((item, index) => (
            <li key={`hypothesis-${index}`}>
              {item.hypothesis} ({Math.round(item.confidence * 100)}% confidence)
            </li>
          ))}
        </ul>
        <span className="result-label">Missing information</span>
        <ul>{result.ai_analysis.missing_information.map((item, index) => <li key={`missing-${index}`}>{item}</li>)}</ul>
        <span className="result-label">Uncertainty</span>
        <p>{result.ai_analysis.uncertainty}</p>
        <span className="result-label">Investigation recommendations</span>
        <ul>{result.ai_analysis.recommendations.map((item, index) => <li key={`ai-recommendation-${index}`}>{item}</li>)}</ul>
      </div>}
      {!compact && result.alert && <div className="result-section">
        <span className="result-label">Submitted alert (not independently verified)</span>
        <p>{result.alert.raw_message}</p>
      </div>}
      {!compact && modelExplanation && <div className="result-section">
        <span className="result-label">AI assessment (not independently verified)</span>
        <p>{modelExplanation.slice(modelExplanationPrefix.length)}</p>
      </div>}
      {!compact && <div className="result-section">
        <span className="result-label">
          Alert-text observations, rule-based findings, and coverage limitations
        </span>
        <ul>
          {evidence.map((item, index) => (
            <li key={`${item}-${index}`}>{item}</li>
          ))}
        </ul>
      </div>}
    </div>
  );
}

export default App;
