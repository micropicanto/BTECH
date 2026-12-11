export const initialMetrics = { values: null, state: "loading" };

export function metricCaption(state, note) {
  if (state === "loading") return "Loading";
  if (state === "unavailable") return "Unavailable";
  if (state === "stale") return `Stale · ${note}`;
  return note;
}

export function statsFromAlerts(alerts) {
  return {
    total_alerts: alerts.length,
    critical: alerts.filter(alert => alert.priority === "CRITICAL").length,
    high: alerts.filter(alert => alert.priority === "HIGH").length,
    medium: alerts.filter(alert => alert.priority === "MEDIUM").length,
    investigated: alerts.filter(alert => alert.status === "investigated").length,
    alerts_requiring_review: alerts.filter(alert => alert.latest_human_review_required === true).length,
  };
}

export function nextMetrics(previous, stats, alerts) {
  if (stats) return { values: stats, state: "current" };
  if (alerts) return { values: statsFromAlerts(alerts), state: "current" };
  return { values: previous.values, state: previous.values ? "stale" : "unavailable" };
}
