import { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Search,
  SlidersHorizontal,
} from "lucide-react";
import StatusTag from "./StatusTag";

const pageSize = 20;
const priorityOrder = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

function StatusCell({ alert }) {
  if (alert.auto_investigation_status === "in_progress") {
    return <StatusTag status="in_progress" />;
  }
  if (alert.auto_investigation_status === "pending") {
    return <StatusTag status="pending" />;
  }
  if (alert.auto_investigation_status === "failed") {
    return <StatusTag status="failed" />;
  }
  return <StatusTag status={alert.status ?? "unverified"} />;
}

export default function AlertTable({
  alerts,
  onOpen,
  onInvestigate,
  investigatingId,
  initialPriority = "all",
  initialReview = false,
  compact = false,
  searchRef,
}) {
  const [query, setQuery] = useState("");
  const [priority, setPriority] = useState(initialPriority);
  const [reviewOnly, setReviewOnly] = useState(initialReview);
  const [status, setStatus] = useState("all");
  const [sortKey, setSortKey] = useState("created_at");
  const [sortDirection, setSortDirection] = useState("desc");
  const [page, setPage] = useState(1);

  useEffect(() => {
    setPriority(initialPriority);
    setPage(1);
  }, [initialPriority]);

  useEffect(() => {
    setReviewOnly(initialReview);
    setPage(1);
  }, [initialReview]);

  const filteredAlerts = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase();
    const priorities = priority.split(",").filter(Boolean);
    const filtered = alerts.filter((alert) => {
      if (priority !== "all" && !priorities.includes(alert.priority)) return false;
      if (status !== "all" && alert.status !== status) return false;
      if (reviewOnly && alert.latest_human_review_required !== true) return false;
      if (!normalizedQuery) return true;
      return [
        alert.id,
        alert.source,
        alert.raw_message,
        alert.alert_type,
        alert.reason,
        alert.latest_verdict,
      ]
        .filter((value) => value != null)
        .some((value) => String(value).toLowerCase().includes(normalizedQuery));
    });

    return filtered.sort((left, right) => {
      let comparison = 0;
      if (sortKey === "priority") {
        comparison =
          (priorityOrder[left.priority] ?? 0) -
          (priorityOrder[right.priority] ?? 0);
      } else if (sortKey === "source") {
        comparison = String(left.source).localeCompare(String(right.source));
      } else if (sortKey === "status") {
        comparison = String(left.status).localeCompare(String(right.status));
      } else if (sortKey === "created_at") {
        comparison =
          new Date(left.created_at).getTime() -
          new Date(right.created_at).getTime();
      } else {
        comparison = Number(left.id) - Number(right.id);
      }
      return sortDirection === "asc" ? comparison : -comparison;
    });
  }, [alerts, priority, query, reviewOnly, sortDirection, sortKey, status]);

  const pageCount = Math.max(1, Math.ceil(filteredAlerts.length / pageSize));
  const currentPage = Math.min(page, pageCount);
  const visibleAlerts = filteredAlerts.slice(
    (currentPage - 1) * pageSize,
    currentPage * pageSize,
  );

  const chooseSort = (key) => {
    setPage(1);
    if (sortKey === key) {
      setSortDirection((direction) => (direction === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDirection(key === "created_at" || key === "id" ? "desc" : "asc");
    }
  };

  const sortButton = (label, key) => (
    <button
      type="button"
      className="table-sort"
      onClick={() => chooseSort(key)}
      aria-label={`Sort by ${label}`}
    >
      {label}
      {sortKey === key &&
        (sortDirection === "asc" ? (
          <ArrowUp size={12} aria-hidden="true" />
        ) : (
          <ArrowDown size={12} aria-hidden="true" />
        ))}
    </button>
  );

  return (
    <section className={`alert-table-panel${compact ? " alert-table-compact" : ""}`}>
      {!compact && (
        <div className="table-toolbar">
          <label className="search-field">
            <Search size={15} aria-hidden="true" />
            <span className="sr-only">Search alerts</span>
            <input
              ref={searchRef}
              type="search"
              value={query}
              onChange={(event) => {
                setQuery(event.target.value);
                setPage(1);
              }}
              placeholder="Search ID, source, or alert text"
            />
            <kbd>/</kbd>
          </label>
          <label className="select-field">
            <SlidersHorizontal size={14} aria-hidden="true" />
            <span className="sr-only">Filter by priority</span>
            <select
              value={priority}
              onChange={(event) => {
                setPriority(event.target.value);
                setPage(1);
              }}
            >
              <option value="all">All priorities</option>
              <option value="CRITICAL,HIGH">Critical + high</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </label>
          <label className="select-field">
            <span className="sr-only">Filter by status</span>
            <select
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(1);
              }}
            >
              <option value="all">All statuses</option>
              <option value="triaged">Triaged</option>
              <option value="investigated">Investigated</option>
            </select>
          </label>
        </div>
      )}
      {reviewOnly && (
        <div className="active-filter-note">
          Showing alerts whose latest saved investigation requires human review.
          <button type="button" className="active-filter-clear" onClick={() => setReviewOnly(false)}>Clear filter</button>
        </div>
      )}
      <div className="table-scroll">
        <table className="alerts-table">
          <thead>
            <tr>
              <th scope="col">{sortButton("ID", "id")}</th>
              <th scope="col">{sortButton("Time", "created_at")}</th>
              <th scope="col">{sortButton("Source", "source")}</th>
              <th scope="col">Classification</th>
              <th scope="col">{sortButton("Priority", "priority")}</th>
              <th scope="col">{sortButton("Status", "status")}</th>
              <th scope="col">Final assessment</th>
              <th scope="col" className="table-action-heading">
                Action
              </th>
            </tr>
          </thead>
          <tbody>
            {visibleAlerts.map((alert) => (
              <tr key={alert.id}>
                <td data-label="ID">
                  <button
                    type="button"
                    className="table-id-button mono"
                    onClick={() => onOpen(alert)}
                    aria-label={`Open alert ${alert.id}`}
                  >
                    #{alert.id}
                  </button>
                  {alert.case_id && <a className="text-link" href={"#/incidents?case="+encodeURIComponent(alert.case_id)}>Incident {alert.case_id.slice(0,8)}</a>}
                </td>
                <td data-label="Time" className="mono table-time" title={alert.created_at}>
                  {formatTime(alert.created_at)}
                </td>
                <td data-label="Source">
                  <span className="table-source">{alert.source || "Unknown source"}</span>
                  <span className="table-summary" title={alert.raw_message}>
                    {alert.raw_message}
                  </span>
                </td>
                <td data-label="Classification">
                  <span>{alert.alert_type}</span>
                  <span className="table-secondary">
                    {alert.triage_classifier === "slm"
                      ? "SLM triage"
                      : alert.triage_classifier === "regex"
                        ? "Rule baseline"
                        : "Historical"}
                  </span>
                </td>
                <td data-label="Priority">
                  <span className={`severity-pill severity-${String(alert.priority).toLowerCase()}`}>
                    {alert.priority}
                  </span>
                </td>
                <td data-label="Status">
                  <StatusCell alert={alert} />
                </td>
                <td data-label="Final assessment">
                  {alert.latest_risk_level || alert.latest_verdict ? (
                    <>
                      {alert.latest_risk_level && (
                        <span className={`severity-pill severity-${String(alert.latest_risk_level).toLowerCase()}`}>
                          {alert.latest_risk_level}
                        </span>
                      )}
                      {alert.latest_verdict && (
                        <span className="table-secondary verdict-inline">
                          {alert.latest_verdict.replaceAll("_", " ")}
                        </span>
                      )}
                    </>
                  ) : (
                    <span className="table-secondary">Not investigated</span>
                  )}
                  {alert.latest_human_review_required && (
                    <span className="review-required">Analyst review</span>
                  )}
                </td>
                <td data-label="Action" className="table-actions-cell">
                  <button
                    type="button"
                    className="button button-subtle button-small"
                    onClick={() => onOpen(alert)}
                    aria-label={`View alert ${alert.id}`}
                  >
                    View
                  </button>
                  <button
                    type="button"
                    className="button button-outline button-small"
                    onClick={() => onInvestigate(alert.id)}
                    aria-label={`Investigate alert ${alert.id}`}
                    disabled={investigatingId != null}
                    title={
                      investigatingId != null
                        ? "An investigation request is already running"
                        : "Run a manual investigation"
                    }
                  >
                    {investigatingId === alert.id ? "Running…" : "Investigate"}
                  </button>
                </td>
              </tr>
            ))}
            {visibleAlerts.length === 0 && (
              <tr>
                <td colSpan="8">
                  <div className="table-empty-state">
                    <strong>No alerts match these filters.</strong>
                    <span>Change the query, priority, or status filter.</span>
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {!compact && (
        <div className="table-pagination">
          <span>
            {filteredAlerts.length === 0
              ? "0 alerts"
              : `${(currentPage - 1) * pageSize + 1}–${Math.min(currentPage * pageSize, filteredAlerts.length)} of ${filteredAlerts.length} alerts`}
          </span>
          <div className="pagination-controls">
            <button
              type="button"
              className="icon-button"
              aria-label="Previous page"
              onClick={() => setPage((value) => Math.max(1, value - 1))}
              disabled={currentPage === 1}
            >
              <ChevronLeft size={15} />
            </button>
            <span className="mono pagination-page">
              {currentPage} / {pageCount}
            </span>
            <button
              type="button"
              className="icon-button"
              aria-label="Next page"
              onClick={() => setPage((value) => Math.min(pageCount, value + 1))}
              disabled={currentPage === pageCount}
            >
              <ChevronRight size={15} />
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
