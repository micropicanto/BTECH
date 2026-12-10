import {
  BookOpen,
  Download,
  ExternalLink,
  FileText,
  Globe2,
  Network,
  ShieldCheck,
} from "lucide-react";
import { ExecutionTrace } from "./InvestigationWorkspace";
import StatusTag from "./StatusTag";
import { PageHeader } from "./Shell";

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
}

function InvestigationList({ alerts, onOpen, onDownload, reports = false }) {
  const rows = alerts.filter((alert) => alert.status === "investigated");
  return (
    <div className="data-section list-section">
      {rows.length === 0 ? (
        <div className="empty-panel">
          {reports ? <FileText size={18} /> : <ShieldCheck size={18} />}
          <div>
            <strong>{reports ? "No saved reports" : "No saved investigations"}</strong>
            <p>Run a manual investigation from an alert to create a persisted report and execution trace.</p>
          </div>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="alerts-table listing-table">
            <thead>
              <tr>
                <th scope="col">Alert</th>
                <th scope="col">Classification</th>
                <th scope="col">Priority</th>
                <th scope="col">{reports ? "Report / verdict" : "Final risk"}</th>
                <th scope="col">Updated</th>
                <th scope="col">Human review</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((alert) => (
                <tr key={alert.id}>
                  <td data-label="Alert">
                    <button className="table-id-button mono" type="button" onClick={() => onOpen(alert)}>
                      #{alert.id}
                    </button>
                    <span className="table-secondary">{alert.source}</span>
                  </td>
                  <td data-label="Classification">{alert.alert_type}</td>
                  <td data-label="Priority">
                    <span className={`severity-pill severity-${String(alert.priority).toLowerCase()}`}>{alert.priority}</span>
                  </td>
                  <td data-label={reports ? "Report / verdict" : "Final risk"}>
                    {alert.latest_risk_level ? (
                      <span className={`severity-pill severity-${String(alert.latest_risk_level).toLowerCase()}`}>
                        {alert.latest_risk_level}
                      </span>
                    ) : <span className="table-secondary">Not recorded</span>}
                    {alert.latest_verdict && <span className="table-secondary verdict-inline">{alert.latest_verdict.replaceAll("_", " ")}</span>}
                  </td>
                  <td data-label="Updated" className="mono table-time">{formatTime(alert.created_at)}</td>
                  <td data-label="Human review">
                    {alert.latest_human_review_required == null
                      ? <span className="table-secondary">Not recorded</span>
                      : <StatusTag compact status={alert.latest_human_review_required ? "degraded" : "healthy"}>
                          {alert.latest_human_review_required ? "Required" : "Not required"}
                        </StatusTag>}
                  </td>
                  <td data-label="Action" className="table-actions-cell">
                    <button type="button" className="button button-subtle button-small" onClick={() => onOpen(alert)}>
                      Open
                    </button>
                    {reports && (
                      <button type="button" className="button button-outline button-small" onClick={() => onDownload(alert)}>
                        <Download size={13} /> Export
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="table-footer-note">
        {rows.length.toLocaleString()} saved {reports ? "reports" : "investigations"} · Source: current alert API response
      </p>
    </div>
  );
}

export function InvestigationsPage({ alerts, onOpen }) {
  return (
    <div className="page-stack">
      <PageHeader
        title="Investigations"
        description="Saved analyst-triggered investigations. Opening a record does not rerun inference."
      />
      <InvestigationList alerts={alerts} onOpen={onOpen} />
    </div>
  );
}

export function ReportsPage({ alerts, onOpen, onDownload }) {
  return (
    <div className="page-stack">
      <PageHeader
        title="Reports"
        description="Export the persisted investigation report, including actual graph trace and triage provenance."
      />
      <InvestigationList alerts={alerts} onOpen={onOpen} onDownload={onDownload} reports />
    </div>
  );
}

function validIpv4(value) {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => {
    const number = Number(part);
    return part !== "" && number >= 0 && number <= 255 && String(number) === part;
  });
}

export function ThreatIntelligencePage({ alerts }) {
  const indicators = new Map();
  for (const alert of alerts) {
    const matches = String(alert.raw_message ?? "").match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
    for (const ip of new Set(matches.filter(validIpv4))) {
      const current = indicators.get(ip) ?? { ip, count: 0, alertIds: [] };
      current.count += 1;
      current.alertIds.push(alert.id);
      indicators.set(ip, current);
    }
  }
  const values = [...indicators.values()].sort((left, right) => right.count - left.count);

  return (
    <div className="page-stack">
      <PageHeader
        title="Threat intelligence"
        description="Local indicator extraction from stored alert text; no external reputation lookup is configured."
      />
      <div className="capability-note">
        <Globe2 size={16} aria-hidden="true" />
        <p>IP strings below are extracted from alert text only. They are not confirmed indicators of compromise and have not been checked against a threat-intelligence source.</p>
      </div>
      <div className="data-section indicator-section">
        <div className="section-heading">
          <div><h3>Extracted IPv4 values</h3><p>Derived from the current alert response</p></div>
          <StatusTag status="not_implemented">External CTI not implemented</StatusTag>
        </div>
        {values.length === 0 ? (
          <div className="empty-panel">
            <Globe2 size={18} />
            <div><strong>No IPv4 addresses found</strong><p>No alert text in the current response contains a valid IPv4 address.</p></div>
          </div>
        ) : (
          <div className="indicator-table">
            {values.map((indicator) => (
              <div className="indicator-row" key={indicator.ip}>
                <code className="mono">{indicator.ip}</code>
                <span>{indicator.count} alert{indicator.count === 1 ? "" : "s"}</span>
                <span className="table-secondary">Alerts {indicator.alertIds.map((id) => `#${id}`).join(", ")}</span>
                <StatusTag compact status="unverified">Not reputation-checked</StatusTag>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

export function KnowledgeBasePage() {
  return (
    <div className="page-stack">
      <PageHeader
        title="Knowledge base"
        description="No retrieval corpus is connected in this phase."
      />
      <div className="unavailable-surface">
        <BookOpen size={20} aria-hidden="true" />
        <h3>RAG is not implemented</h3>
        <p>There is no knowledge index or document search to show. This page will become available in the dedicated RAG phase; no sample documents are shown as if they were real.</p>
        <StatusTag status="not_implemented">Unavailable</StatusTag>
      </div>
    </div>
  );
}

export function AgentActivityPage({ investigations, loading }) {
  return (
    <div className="page-stack">
      <PageHeader
        title="Agent activity"
        description="Persisted traces from completed investigations. No historical run is animated as live."
      />
      {loading ? (
        <div className="data-section"><div className="table-skeleton"><span /><span /><span /></div></div>
      ) : investigations.length === 0 ? (
        <div className="empty-panel">
          <Network size={18} />
          <div><strong>No persisted execution traces found</strong><p>Run a manual investigation to record actual agent node execution.</p></div>
        </div>
      ) : (
        investigations.map((investigation) => (
          <section className="data-section activity-investigation" key={investigation.investigation_id ?? investigation.alert?.id}>
            <div className="section-heading">
              <div>
                <h3>Alert #{investigation.alert?.id} · {investigation.alert?.alert_type}</h3>
                <p>{investigation.alert?.source} · {formatTime(investigation.created_at)}</p>
              </div>
              <StatusTag status={investigation.inference_status === "success" ? "healthy" : "unverified"}>
                {investigation.inference_status}
              </StatusTag>
            </div>
            <ExecutionTrace entries={investigation.execution_trace ?? []} />
          </section>
        ))
      )}
    </div>
  );
}

function IntegrationRow({ name, status, detail, source }) {
  return (
    <div className="integration-row">
      <div className="integration-name">
        <strong>{name}</strong>
        <span>{detail}</span>
      </div>
      <span className="integration-source">{source}</span>
      <StatusTag status={status} />
    </div>
  );
}

function slmHealth(slmStatus) {
  if (!slmStatus?.enabled || !slmStatus?.artifact_present) return "unavailable";
  if (["error", "timeout"].includes(slmStatus?.last_inference_status)) return "degraded";
  if (slmStatus?.artifact_checksum_verified && slmStatus?.loaded && slmStatus?.last_inference_status === "success") return "healthy";
  return "configured";
}

function aiHealth(aiStatus) {
  if (!aiStatus?.configured) return "unavailable";
  if (aiStatus.last_inference_status === "success" && aiStatus.last_inference_provider === aiStatus.provider && aiStatus.last_inference_model === aiStatus.model) return "healthy";
  if (aiStatus.last_inference_status && aiStatus.last_inference_status !== "not_run") return "degraded";
  return "configured";
}

export function IntegrationsPage({
  slmStatus,
  aiStatus,
  dataHealthy,
  graphVerified,
}) {
  const slmState = slmHealth(slmStatus);
  const aiState = aiHealth(aiStatus);
  return (
    <div className="page-stack">
      <PageHeader
        title="Integrations"
        description="Health states reflect observed responses or persisted execution—not secret presence."
      />
      <section className="data-section integrations-list">
        <IntegrationRow
          name="SLM · CPU ONNX"
          status={slmState}
          detail={`${slmStatus?.model_id ?? "DeBERTa model"} · ${slmStatus?.artifact_checksum_verified ? "artifact checksum verified" : "artifact not yet verified"}`}
          source="GET /api/slm/status"
        />
        <IntegrationRow
          name="Investigation LLM · Groq"
          status={aiState}
          detail={`${aiStatus?.provider ?? "Provider not recorded"} · ${aiStatus?.model ?? "Model not recorded"} · last run ${aiStatus?.last_inference_status ?? "not known"}`}
          source="GET /api/ai/status"
        />
        <IntegrationRow
          name="LangGraph"
          status={graphVerified ? "healthy" : "unverified"}
          detail={graphVerified ? "A persisted LangGraph trace was returned by the API." : "No persisted LangGraph trace has been loaded yet."}
          source="Persisted investigation trace"
        />
        <IntegrationRow
          name="Neon PostgreSQL"
          status={dataHealthy ? "healthy" : "unverified"}
          detail={dataHealthy ? "Database-backed alerts and all-record metrics returned successfully." : "Database connectivity is not yet verified by a successful data query."}
          source="GET /api/alerts + /api/dashboard/stats"
        />
        <IntegrationRow
          name="Wazuh"
          status="unverified"
          detail="Inbound webhook capability exists; dashboard has no independent Wazuh connectivity check."
          source="No status endpoint"
        />
        <IntegrationRow
          name="RAG"
          status="not_implemented"
          detail="Knowledge retrieval is planned for a later phase."
          source="Not implemented"
        />
        <IntegrationRow
          name="External threat intelligence"
          status="not_implemented"
          detail="No external provider is queried; only local IP extraction is available."
          source="Not implemented"
        />
        <IntegrationRow
          name="Event correlation"
          status="not_implemented"
          detail="Related alerts are not queried or correlated."
          source="Not implemented"
        />
      </section>
      <p className="safe-config-note">
        <ExternalLink size={13} /> Credentials and connection strings are never displayed here.
      </p>
    </div>
  );
}

export function SettingsPage({ theme, onThemeChange, slmStatus, aiStatus }) {
  return (
    <div className="page-stack">
      <PageHeader
        title="Settings"
        description="Local display preferences and non-secret runtime metadata."
      />
      <section className="data-section settings-section">
        <div className="settings-group">
          <div>
            <h3>Appearance</h3>
            <p>Choose a high-contrast theme. Dark is the default workstation mode.</p>
          </div>
          <div className="segmented-control" role="group" aria-label="Color theme">
            {["dark", "light"].map((value) => (
              <button
                type="button"
                key={value}
                className={theme === value ? "is-selected" : ""}
                aria-pressed={theme === value}
                onClick={() => onThemeChange(value)}
              >
                {value === "dark" ? "Dark" : "Light"}
              </button>
            ))}
          </div>
        </div>
        <div className="settings-group">
          <div><h3>Alert triage</h3><p>Configured classifier metadata</p></div>
          <dl className="detail-list">
            <div><dt>Model</dt><dd className="mono">{slmStatus?.model_id ?? "Not reported"}</dd></div>
            <div><dt>Revision</dt><dd className="mono">{slmStatus?.model_revision ?? "Not reported"}</dd></div>
            <div><dt>Mode</dt><dd>{slmStatus?.inference_mode ?? "Not reported"}</dd></div>
          </dl>
        </div>
        <div className="settings-group">
          <div><h3>Investigation inference</h3><p>Configured provider metadata</p></div>
          <dl className="detail-list">
            <div><dt>Provider</dt><dd>{aiStatus?.provider ?? "Not reported"}</dd></div>
            <div><dt>Model</dt><dd className="mono">{aiStatus?.model ?? "Not reported"}</dd></div>
            <div><dt>Last inference</dt><dd>{aiStatus?.last_inference_status ?? "Not reported"}</dd></div>
          </dl>
        </div>
        <p className="safe-config-note">Secret values are intentionally omitted.</p>
      </section>
    </div>
  );
}
