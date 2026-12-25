import { aiHealth, slmHealth } from "../utils/providerStatus";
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
                    {alert.latest_investigation_id && <span className="table-secondary mono" title={alert.latest_investigation_id}>Run {alert.latest_investigation_id.slice(0,8)}</span>}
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

export function IntegrationsPage({
  knowledge,
  ctiStatus,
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
        description="Inference badges describe the last observed run for the configured model. Current availability can change."
      />
      <section className="data-section integrations-list">
        <IntegrationRow
          name="SLM · CPU ONNX"
          status={slmState}
          detail={`${slmStatus?.model_id ?? "DeBERTa model"} · ${slmStatus?.persisted_success ? "successful inference recorded for this model revision" : slmStatus?.artifact_checksum_verified ? "artifact checksum verified" : "artifact not yet verified"}`}
          source="GET /api/slm/status"
        />
        <IntegrationRow
          name="Investigation LLM"
          status={aiState}
          detail={`${aiStatus?.provider ?? "Provider not recorded"} · ${aiStatus?.model ?? "Model not recorded"}`}
          source="GET /api/ai/status"
        />
        <IntegrationRow
          name="LangGraph"
          status={graphVerified ? "healthy" : "unverified"}
          detail={graphVerified ? "The database contains a LangGraph trace with a completed node." : "No completed LangGraph run has been verified from stored traces."}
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
          status={aiStatus?.wazuh || "unavailable"}
          detail="Latest authenticated delivery. Contract tests do not verify manager delivery."
          source="Persisted receipt and workflow"
        />
        <IntegrationRow
          name="RAG"
          status={knowledge?.available && knowledge.persisted_retrieval ? "healthy" : knowledge?.available ? "configured" : "unverified"}
          detail={knowledge?.available
            ? knowledge.persisted_retrieval ? "Index available. A stored investigation retrieved passages from this index revision." : "Index available. Awaiting a recorded retrieval from this revision."
            : `Index status: ${knowledge?.state ?? "checking"}.`}
          source="GET /api/knowledge"
        />
        {["AbuseIPDB","VirusTotal"].map(provider => {
          const info = ctiStatus?.providers?.find(row => row.provider === provider);
          return <IntegrationRow key={provider} name={provider}
            status={info?.verified ? "healthy" : info?.configured ? "configured" : "unverified"}
            detail={!info ? "Status unavailable" : !info.configured ? "Provider key is missing" :
              info.checked_at ? `Last recorded lookup: ${info.status} · ${formatTime(info.checked_at)}` : "Awaiting a recorded provider lookup"}
            source="Persisted investigation observations" />;
        })}
        <IntegrationRow
          name="Event correlation"
          status={aiStatus?.persisted_correlation ? "healthy" : "unverified"}
          detail={aiStatus?.persisted_correlation ? "Saved investigation contains a completed event comparison." : "Awaiting a recorded event comparison."}
          source="Investigation records"
        />
      </section>
      <p className="safe-config-note">
        <ExternalLink size={13} /> Credentials and connection strings are never displayed here.
      </p>
    </div>
  );
}

export function SettingsPage({ role, theme, onThemeChange, slmStatus, aiStatus }) {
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
        {role === "admin" && (
          <div className="settings-group">
            <div><h3>Developer tools</h3><p>Explore and test the API with your current administrator session.</p></div>
            <a className="button" href="/api/docs" target="_blank" rel="noopener">
              API Documentation <ExternalLink size={14} aria-hidden="true" />
            </a>
          </div>
        )}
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
            <div><dt>Last observed model status</dt><dd>{aiHealth(aiStatus)}</dd></div>
          </dl>
        </div>
        <p className="safe-config-note">Secret values are intentionally omitted.</p>
      </section>
    </div>
  );
}
