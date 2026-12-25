export const apiRequest = async (path, options = {}) => {
  const response = await fetch(`/api${path}`, {
    credentials: "same-origin",
    headers: {
      "X-SOC-Request": "1",
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event("soc-expired"));
    let message = `Request failed with status ${response.status}`;
    try {
      const body = await response.json();
      message = body.detail || message;
    } catch {
      // Keep the HTTP error when the server does not return JSON.
    }
    throw new Error(message);
  }

  return response.json();
};

export async function getStats() {
  const stats = await apiRequest("/dashboard/stats");
  const fields = ["total_alerts", "critical", "high", "medium", "investigated", "alerts_requiring_review"];
  if (!fields.every(key => Number.isSafeInteger(stats?.[key]) && stats[key] >= 0)) {
    throw new Error("Invalid dashboard counts");
  }
  return stats;
}

export async function getAlerts() {
  const alerts = await apiRequest("/alerts");
  if (!Array.isArray(alerts)) throw new Error("Invalid alert list");
  return alerts;
}
export const getAiStatus = () => apiRequest("/ai/status");
export const getSlmStatus = () => apiRequest("/slm/status");

export const createAlert = (payload) =>
  apiRequest("/alerts", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const investigateAlert = (alertId) =>
  apiRequest(`/alerts/${alertId}/investigate`, {
    method: "POST",
  });

export const getAlertInvestigation = async (alertId, runId) => {
  const query = runId ? "?investigation_id=" + encodeURIComponent(runId) : "";
  const saved = await apiRequest(`/alerts/${alertId}/investigation${query}`);
  if (saved.alert_id !== alertId || (runId && saved.investigation_id !== runId)) {
    throw new Error("Saved investigation does not match the selected run.");
  }
  return saved;
};

export const getKnowledge = () => apiRequest("/knowledge");
export const searchKnowledge = query => apiRequest("/knowledge/search", { method: "POST", body: JSON.stringify({query}) });

export const getCtiStatus = () => apiRequest("/cti/status");
export const getCti = filters => apiRequest("/cti?" + new URLSearchParams(filters));

export const getIncidents = (offset,id) => apiRequest("/incidents?" + new URLSearchParams({offset,case_id:id || ""}));
