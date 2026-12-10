const statusNames = {
  healthy: "Verified healthy",
  configured: "Configured",
  degraded: "Degraded",
  unavailable: "Unavailable",
  unverified: "Not verified",
  not_implemented: "Not implemented",
  running: "Running",
  completed: "Investigated",
  investigated: "Investigated",
  triaged: "Triaged",
  pending: "Pending",
  in_progress: "In progress",
  failed: "Failed",
  success: "Success",
  skipped: "Skipped",
};

export default function StatusTag({ status, children, compact = false }) {
  const tone = ["healthy", "completed", "investigated", "success"].includes(status)
    ? "healthy"
    : ["degraded", "failed"].includes(status)
      ? "degraded"
      : ["unavailable", "not_implemented"].includes(status)
        ? "unavailable"
        : ["running", "pending", "in_progress"].includes(status)
          ? "active"
          : "neutral";

  return (
    <span className={`status-tag status-${tone}${compact ? " status-tag-compact" : ""}`}>
      <span className="status-indicator" aria-hidden="true" />
      {children ?? statusNames[status] ?? status ?? "Unknown"}
    </span>
  );
}
