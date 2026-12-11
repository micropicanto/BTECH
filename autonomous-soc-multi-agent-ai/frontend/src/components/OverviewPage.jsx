import { metricCaption } from "../utils/dashboard";
import { useMemo, useState } from "react";
import { ArrowRight, Clock3 } from "lucide-react";
import AlertTable from "./AlertTable";
import { PageHeader } from "./Shell";

function dayKey(date) {
  const value = new Date(date);
  if (Number.isNaN(value.getTime())) return null;
  return `${value.getFullYear()}-${value.getMonth()}-${value.getDate()}`;
}

function buildDailySeries(alerts, days) {
  const today = new Date();
  const bins = Array.from({ length: days }, (_, index) => {
    const date = new Date(today);
    date.setHours(0, 0, 0, 0);
    date.setDate(today.getDate() - (days - index - 1));
    return {
      date,
      key: dayKey(date),
      label: new Intl.DateTimeFormat(undefined, { weekday: "short" }).format(date),
      count: 0,
    };
  });
  const counts = new Map(bins.map((bin) => [bin.key, bin]));
  for (const alert of alerts) {
    const bin = counts.get(dayKey(alert.created_at));
    if (bin) bin.count += 1;
  }
  return bins;
}

function ActivityChart({ alerts, range, loading, alertsLoaded }) {
  const points = useMemo(
    () => buildDailySeries(alerts, range === "30d" ? 30 : 7),
    [alerts, range],
  );
  const maxCount = Math.max(1, ...points.map((point) => point.count));
  const width = 720;
  const height = 152;
  const padding = { top: 12, right: 12, bottom: 24, left: 12 };
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;
  const coords = points.map((point, index) => ({
    ...point,
    x: padding.left + (index / Math.max(1, points.length - 1)) * plotWidth,
    y: padding.top + plotHeight - (point.count / maxCount) * plotHeight,
  }));
  const path = coords.map((point, index) =>
    `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`,
  ).join(" ");
  const labelStep = range === "30d" ? 5 : 1;

  return (
    <div className="activity-chart-wrap">
      {loading ? (
        <div className="chart-empty">Loading alert timestamps…</div>
      ) : !alertsLoaded ? (
        <div className="chart-empty">Alert timestamps are unavailable.</div>
      ) : points.every((point) => point.count === 0) ? (
        <div className="chart-empty">
          No alerts arrived in this period. Counts are based on stored alert timestamps.
        </div>
      ) : (
        <svg
          className="activity-chart"
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`Alert volume over the last ${range === "30d" ? "30" : "7"} days`}
        >
          {[0, 0.5, 1].map((fraction) => {
            const y = padding.top + plotHeight * fraction;
            return (
              <line
                key={fraction}
                x1={padding.left}
                x2={width - padding.right}
                y1={y}
                y2={y}
                className="chart-grid-line"
              />
            );
          })}
          <path d={path} className="chart-line" />
          {coords.map((point, index) => (
            <g key={point.key}>
              <circle
                cx={point.x}
                cy={point.y}
                r={range === "30d" ? 2 : 3}
                className="chart-point"
              >
                <title>{`${point.date.toLocaleDateString()}: ${point.count} alerts`}</title>
              </circle>
              {index % labelStep === 0 && (
                <text
                  x={point.x}
                  y={height - 5}
                  textAnchor="middle"
                  className="chart-label"
                >
                  {range === "30d" ? point.date.getDate() : point.label}
                </text>
              )}
            </g>
          ))}
        </svg>
      )}
    </div>
  );
}

function SeverityDistribution({ stats, alerts, onNavigate, loading, alertsLoaded }) {
  const known = [
    { label: "Critical", key: "critical", className: "critical", count: stats?.critical ?? (alertsLoaded ? alerts.filter((alert) => alert.priority === "CRITICAL").length : null) },
    { label: "High", key: "high", className: "high", count: stats?.high ?? (alertsLoaded ? alerts.filter((alert) => alert.priority === "HIGH").length : null) },
    { label: "Medium", key: "medium", className: "medium", count: stats?.medium ?? (alertsLoaded ? alerts.filter((alert) => alert.priority === "MEDIUM").length : null) },
    {
      label: "Low",
      key: "low",
      className: "low",
      count: alertsLoaded ? alerts.filter((alert) => alert.priority === "LOW").length : null,
    },
  ];
  const total = stats?.total_alerts ?? (alertsLoaded ? alerts.length : null);

  return (
    <div className="severity-distribution">
      {loading && <div className="chart-empty">Loading alert priorities…</div>}
      {!loading && !stats && !alertsLoaded && <div className="chart-empty">Alert priorities are unavailable.</div>}
      {!loading && (stats || alertsLoaded) && known.map((item) => (
        <button
          type="button"
          className="severity-row"
          key={item.key}
          onClick={() => onNavigate("alerts", { priority: item.key.toUpperCase() })}
        >
          <span className="severity-row-name">
            <span className={`severity-key severity-key-${item.className}`} aria-hidden="true" />
            {item.label}
          </span>
          <span className="severity-bar-track">
            <span
              className={`severity-bar-fill severity-bar-${item.className}`}
              style={{ width: `${total && item.count != null ? Math.min(100, (item.count / total) * 100) : 0}%` }}
            />
          </span>
          <span className="mono severity-count">{item.count == null ? "—" : item.count.toLocaleString()}</span>
        </button>
      ))}
      {(stats || alertsLoaded) && <p className="chart-footnote">All stored alerts; priority assigned at initial triage.</p>}
    </div>
  );
}

function Metric({ label, value, note, onClick, className = "", state }) {
  const caption = metricCaption(state, note);
  return (
    <button
      type="button"
      className={`metric-cell ${className}`}
      onClick={onClick}
      aria-label={`${label}: ${value ?? "—"}. ${caption}`}
    >
      <span className="metric-label">{label}</span>
      <strong className="metric-value">{value == null ? "—" : Number(value).toLocaleString()}</strong>
      <span className="metric-note">{caption}</span>
      <ArrowRight size={14} className="metric-arrow" aria-hidden="true" />
    </button>
  );
}

export default function OverviewPage({
  stats,
  metricState,
  alertsStale,
  alerts,
  alertsLoaded,
  loading,
  onOpenAlert,
  onInvestigate,
  investigatingId,
  onNavigate,
}) {
  const [range, setRange] = useState("7d");
  const recent = alerts.slice(0, 6);
  const criticalAndHigh = stats ? stats.critical + stats.high : null;

  return (
    <div className="page-stack">
      <PageHeader
        title="Operations overview"
        description="All-time counts from the alert store. Activity chart uses the selected time window."
      />
      <section className="metrics-strip" aria-label="All-record alert metrics">
        <Metric
          label="Total alerts"
          value={stats?.total_alerts}
          note="All records"
          state={metricState}
          onClick={() => onNavigate("alerts")}
        />
        <Metric
          label="Critical + high"
          value={criticalAndHigh}
          note="Initial triage priority"
          className="metric-alert"
          state={metricState}
          onClick={() => onNavigate("alerts", { priority: "CRITICAL,HIGH" })}
        />
        <Metric
          label="Investigated"
          value={stats?.investigated}
          note="Saved investigation"
          state={metricState}
          onClick={() => onNavigate("investigations")}
        />
        <Metric
          label="Human review"
          value={stats?.alerts_requiring_review}
          note="Latest saved assessment"
          className="metric-review"
          state={metricState}
          onClick={() => onNavigate("alerts", { review: true })}
        />
      </section>

      <section className="overview-analytics">
        <div className="data-section activity-section">
          <div className="section-heading">
            <div>
              <h3>Alert volume</h3>
              <p>{alertsStale ? "Stale · last available alert records" : "Counts by alert creation date"}</p>
            </div>
            <label className="range-select">
              <Clock3 size={14} aria-hidden="true" />
              <span className="sr-only">Alert volume time range</span>
              <select value={range} onChange={(event) => setRange(event.target.value)}>
                <option value="7d">Last 7 days</option>
                <option value="30d">Last 30 days</option>
              </select>
            </label>
          </div>
          <ActivityChart alerts={alerts} range={range} loading={loading} alertsLoaded={alertsLoaded} />
          <p className="chart-footnote">Time window: {range === "7d" ? "last 7 days" : "last 30 days"} · Based on returned alert records</p>
        </div>
        <div className="data-section distribution-section">
          <div className="section-heading">
            <div>
              <h3>Priority distribution</h3>
              <p>{metricState === "stale" || alertsStale ? "Includes stale data" : "All stored alerts"}</p>
            </div>
          </div>
          <SeverityDistribution stats={stats} alerts={alerts} onNavigate={onNavigate} loading={loading} alertsLoaded={alertsLoaded} />
        </div>
      </section>

      <section className="data-section recent-section">
        <div className="section-heading">
          <div>
            <h3>Recent alerts</h3>
            <p>{loading ? "Loading stored records…" : !alertsLoaded ? "Alert data unavailable" : `${alertsStale ? "Stale · " : ""}${alerts.length.toLocaleString()} total records`}</p>
          </div>
          <a
            className="text-link"
            href="#/alerts"
            onClick={(event) => {
              event.preventDefault();
              onNavigate("alerts");
            }}
          >
            View all alerts <ArrowRight size={14} />
          </a>
        </div>
        {loading ? (
          <div className="table-skeleton" aria-label="Loading alerts">
            {[0, 1, 2, 3].map((item) => <span key={item} />)}
          </div>
        ) : alertsLoaded && (
          <AlertTable
            alerts={recent}
            compact
            onOpen={onOpenAlert}
            onInvestigate={onInvestigate}
            investigatingId={investigatingId}
          />
        )}
      </section>
    </div>
  );
}
