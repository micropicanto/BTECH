import { Timeline } from "./Incidents";
import { Grounding } from "./Knowledge";
import { formatDuration } from "../utils/duration";
import { useState } from "react";
import {
  ArrowLeft,
  Download,
  ExternalLink,
  FileJson,
  Fingerprint,
  ShieldAlert,
} from "lucide-react";
import StatusTag from "./StatusTag";
import { PageHeader } from "./Shell";

const tabs = [
  "Overview",
  "Evidence",
  "AI Analysis",
  "Agent Execution",
  "Raw Data",
];

function formatTime(value) {
  if (!value) return "Time not recorded";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "Time not recorded" : date.toLocaleString();
}

function observedEvidence(result) {
  return (result?.evidence ?? []).filter(
    (item) =>
      !item.startsWith("AI evidence:") &&
      !item.startsWith("AI summary:") &&
      !item.startsWith("AI uncertainty:") &&
      !item.startsWith("AI-generated assessment"),
  );
}

function KeyValue({ label, value, tone = "" }) {
  return (
    <div className="investigation-kv">
      <span>{label}</span>
      <strong className={tone}>{value ?? "Not recorded"}</strong>
    </div>
  );
}

export function ExecutionTrace({ entries = [] }) {
  if (!entries.length) {
    return (
      <div className="empty-panel">
        <ShieldAlert size={18} />
        <div>
          <strong>No persisted execution trace</strong>
          <p>Historical investigations may predate graph tracing, or this alert has not been investigated.</p>
        </div>
      </div>
    );
  }
  return (
    <ol className="trace-timeline">
      {entries.map((entry) => (
        <li key={`${entry.order}-${entry.node_name}`} className={`trace-item trace-${entry.status}`}>
          <span className="trace-marker" aria-hidden="true" />
          <div className="trace-content">
            <div className="trace-title-row">
              <span className="trace-order mono">{String(entry.order).padStart(2, "0")}</span>
              <strong>{entry.node_name}</strong>
              <StatusTag status={entry.status} />
              <span className="trace-duration mono">{formatDuration(entry.elapsed_ms)}</span>
            </div>
            {entry.selected_branch && (
              <p className="trace-detail">
                Selected branch <code>{entry.selected_branch}</code>
              </p>
            )}
            {entry.details && <p className="trace-detail">{entry.details}</p>}
            {entry.error_type && (
              <p className="trace-detail trace-error-detail">
                Sanitized error type: <code>{entry.error_type}</code>
              </p>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

export default function InvestigationWorkspace({
  alert,
  result,
  onBack,
  onInvestigate,
  investigating,
  onDownload,
}) {
  const [activeTab, setActiveTab] = useState("Overview");
  const risk = result?.risk_level ?? alert?.latest_risk_level;
  const verdict = result?.verdict ?? alert?.latest_verdict;
  const isReviewRequired =
    result?.human_review_required ?? alert?.latest_human_review_required;

  if (!alert) {
    return (
      <div className="page-stack">
        <PageHeader title="Investigation workspace" />
        <div className="empty-panel">
          <ShieldAlert size={18} />
          <div>
            <strong>Alert not found in the current API response</strong>
            <p>Refresh alerts and select a stored record.</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="page-stack">
      <div className="workspace-back-row">
        <button type="button" className="button button-subtle button-small" onClick={onBack}>
          <ArrowLeft size={14} /> Back to investigations
        </button>
        <div className="workspace-actions">
          {result && (
            <button type="button" className="button button-outline button-small" onClick={onDownload}>
              <Download size={14} /> Download report
            </button>
          )}
          <button
            type="button"
            className="button button-primary button-small"
            onClick={() => onInvestigate(alert.id)}
            disabled={investigating}
          >
            <Fingerprint size={14} />
            {investigating ? "Investigation running…" : "Run investigation"}
          </button>
        </div>
      </div>

      <section className="workspace-title">
        <div className="workspace-heading-main">
          <div className="workspace-title-icon" aria-hidden="true">
            <ShieldAlert size={18} />
          </div>
          <div>
            <h2>{alert.alert_type || "Security alert"}</h2><span className="table-secondary">Initial triage classification</span>
            <p className="workspace-subtitle">
              <span className="mono">#{alert.id}</span>
              {alert.case_id && <a href={"#/incidents?case="+alert.case_id}>Incident {alert.case_id.slice(0,8)}</a>}
              <span>{alert.source || "Unknown source"}</span>
              <span>{formatTime(alert.created_at)}</span>
            </p>
          </div>
        </div>
        <div className="workspace-state">
          {risk && (
            <span className={`severity-pill severity-${String(risk).toLowerCase()}`}>
              Risk {risk}
            </span>
          )}
          {verdict && <StatusTag status={verdict === "REQUIRES_REVIEW" ? "degraded" : "neutral"}>{verdict.replaceAll("_", " ")}</StatusTag>}
          {isReviewRequired && <span className="review-required">Human review required</span>}
        </div>
      </section>

      <section className="investigation-workspace-panel">
        {result && <div className="source-meta-row" style={{overflowWrap:"anywhere"}}>
          <span>Investigation <strong>{result.investigation_id ?? "Legacy"}</strong></span>
          <span>{formatTime(result.created_at)}</span>
          <span>{result.investigation_mode} · {result.inference_status}</span>
        </div>}
        <div className="investigation-kv-grid">
          <KeyValue label="Initial priority" value={alert.priority} tone={`severity-text-${String(alert.priority).toLowerCase()}`} />
          <KeyValue label="Final investigation risk" value={risk ?? "Not investigated"} />
          <KeyValue label="Verdict" value={verdict?.replaceAll("_", " ") ?? "No saved verdict"} />
          <KeyValue label="Human review" value={isReviewRequired == null ? "Not recorded" : isReviewRequired ? "Required" : "Not required"} />
        </div>
        <div className="workspace-tabs" role="group" aria-label="Investigation sections">
          {tabs.map((tab) => (
            <button
              type="button"
              aria-pressed={activeTab === tab}
              className={`workspace-tab${activeTab === tab ? " is-active" : ""}`}
              key={tab}
              onClick={() => setActiveTab(tab)}
            >
              {tab}
              {tab === "Agent Execution" && result?.execution_trace?.length > 0 && (
                <span className="tab-count">{result.execution_trace.length}</span>
              )}
            </button>
          ))}
        </div>
        <div className="workspace-tab-panel">
          {activeTab === "Overview" && (
            result ? (
              <div className="investigation-overview">
                <Timeline data={result.correlation} />
                <div>
                  <h3>Investigation summary</h3>
                  <p>{result.summary}</p>
                  <div className="source-meta-row">
                    <span>Engine <strong>{result.orchestration_engine ?? "Historical / not recorded"}</strong></span>
                    <span>Provider <strong>{result.ai_provider ?? "Not recorded"}</strong></span>
                    <span>Model <strong className="mono">{result.ai_model ?? "Not recorded"}</strong></span>
                    <span>Inference <StatusTag compact status={result.inference_status === "success" ? "healthy" : "unverified"}>{result.inference_status}</StatusTag></span>
                  </div>
                </div>
                <div className="recommendation-block">
                  {result.assessment && <><h3>Investigation assessment</h3><p>{result.assessment.summary}</p><small>{result.assessment.basis}</small></>}
                  <h3>Investigation recommendation</h3>
                  <p>{result.correlation?.case_id ? result.recommendation : result.assessment?.recommendation || result.recommendation}</p>
                  <p className="advisory-note">Advisory only. No endpoint or account action was executed.</p>
                </div>
                {result.risk_rationale && (
                  <div className="risk-rationale">
                    <h3>Risk rationale</h3>
                    <p>{result.risk_rationale}</p>
                    <p className="advisory-note">Initial triage priority is separate from this final risk assessment.</p>
                  </div>
                )}
              </div>
            ) : (
              <div className="empty-panel">
                <Fingerprint size={18} />
                <div>
                  <strong>No investigation has been saved for this alert.</strong>
                  <p>Review the alert text and triage metadata, then run an investigation only when needed.</p>
                </div>
              </div>
            )
          )}
          {activeTab === "Evidence" && result.cti?.length > 0 && <section>
            <h3>Historical reputation</h3>
            {result.cti.map((r,i) => <p key={i}>{r.provider} · {r.indicator} · {r.status} · {r.detail} · {r.cached ? "cached" : "recorded"} · {r.checked_at || "time unavailable"}</p>)}
            <p>Zero detections do not establish benign activity.</p>
          </section>}
          {activeTab === "Evidence" && (
            <div className="evidence-columns">
              <section>
                <h3>Observed evidence and coverage</h3>
                <ul className="evidence-list">
                  {(observedEvidence(result).length
                    ? observedEvidence(result)
                    : [alert.reason || "No rule-based or observed evidence recorded."]
                  ).map((item, index) => <li key={`observed-${index}`}>{item}</li>)}
                </ul>
              </section>
              <section>
                <h3>Initial triage</h3>
                <dl className="detail-list">
                  <div><dt>Classifier</dt><dd>{alert.triage_classifier ?? "Historical / not recorded"}</dd></div>
                  <div><dt>Model</dt><dd className="mono">{alert.triage_model_id ?? "Not recorded"}</dd></div>
                  <div><dt>Revision</dt><dd className="mono">{alert.triage_model_revision ?? "Not recorded"}</dd></div>
                  <div><dt>Mode / status</dt><dd>{alert.triage_inference_mode ?? "Not recorded"} · {alert.triage_inference_status ?? "not recorded"}</dd></div>
                  <div><dt>Semantic score</dt><dd>{alert.triage_score == null ? "Not recorded" : `${Number(alert.triage_score).toFixed(3)} · uncalibrated`}</dd></div>
                  <div><dt>Routing</dt><dd>{alert.routing_reason ?? "Not recorded"}</dd></div>
                </dl>
                {alert.triage_candidates?.length > 0 && (
                  <div className="candidate-list">
                    <h4>Alternative classifications · uncalibrated scores</h4>
                    {alert.triage_candidates.map((candidate) => (
                      <div className="candidate-row" key={candidate.category}>
                        <span>{candidate.category}</span>
                        <span className="mono">{Number(candidate.score).toFixed(3)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}
          {activeTab === "AI Analysis" && (
            result?.ai_analysis ? (
              <div className="ai-analysis-panel">
                <div className="advisory-banner">
                  <span>Advisory model output</span>
                  <span>Hypothesis scores are not calibrated probabilities.</span>
                </div>
                <section>
                  <h3>Model assessment</h3>
                  <p>{result.ai_analysis.summary}</p>
                  <h4>Model-reported evidence</h4>
                  <ul>{result.ai_analysis.evidence.map((item, index) => <li key={`model-evidence-${index}`}>{item}</li>)}</ul>
                </section>
                <section>
                  <h3>Hypotheses</h3>
                  {result.ai_analysis.hypotheses.length > 0 ? (
                    result.ai_analysis.hypotheses.map((item, index) => (
                      <article className="hypothesis-row" key={`hyp-${index}`}>
                        <div>
                          <strong>{item.hypothesis}</strong>
                          <p>{(item.supporting_evidence ?? []).join(" · ") || "No supporting evidence listed."}</p>
                          {item.contradicting_evidence?.length > 0 && (
                            <p className="contradiction-note">Contradicting: {item.contradicting_evidence.join(" · ")}</p>
                          )}
                        </div>
                        <span className="hypothesis-score mono">
                          {Math.round(item.confidence * 100)}%
                          <small>not calibrated</small>
                        </span>
                      </article>
                    ))
                  ) : <p>No hypotheses returned.</p>}
                </section>
                <div className="evidence-columns">
                  <section>
                    <h3>Missing information</h3>
                    <ul>{result.ai_analysis.missing_information.map((item, index) => <li key={`missing-${index}`}>{item}</li>)}</ul>
                  </section>
                  <section>
                    <h3>Uncertainty</h3>
                    <p>{result.ai_analysis.uncertainty || "No uncertainty statement returned."}</p>
                  </section>
                </div>
                <section>
                  <h3>Recommendations</h3>
                  <ul>{result.ai_analysis.recommendations.map((item, index) => <li key={`rec-${index}`}>{item}</li>)}</ul>
                  <p className="advisory-note">Recommendations require analyst validation; agents do not perform response actions.</p>
                </section>
              </div>
            ) : (
              <div className="empty-panel">
                <ExternalLink size={18} />
                <div>
                  <strong>No structured model assessment</strong>
                  <p>{result?.inference_status ? `Inference status: ${result.inference_status}.` : "An investigation has not been run."} Rule-based findings remain available.</p>
                </div>
              </div>
            )
          )}
          {activeTab === "Agent Execution" && (
            <div>
              {result?.graph_path?.length > 0 && (
                <p className="graph-path-label">
                  Workflow path: <span className="mono">{result.graph_path.join(" → ")}</span>
                </p>
              )}
              <ExecutionTrace entries={result?.execution_trace ?? []} />
            </div>
          )}
          {["AI Analysis", "Agent Execution"].includes(activeTab) && <Grounding result={result} />}
          {activeTab === "Raw Data" && (
            <div className="raw-data-panel">
              <div className="raw-data-heading"><FileJson size={15} /><span>Stored alert and investigation response</span></div>
              <pre className="raw-json">{JSON.stringify({ alert, investigation: result ?? null }, null, 2)}</pre>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
