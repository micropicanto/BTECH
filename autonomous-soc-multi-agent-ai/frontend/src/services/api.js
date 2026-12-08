const apiRequest = async (path, options = {}) => {
  const response = await fetch(`/api${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!response.ok) {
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

export const getStats = () => apiRequest("/dashboard/stats");
export const getAlerts = () => apiRequest("/alerts");
export const getAiStatus = () => apiRequest("/ai/status");

export const createAlert = (payload) =>
  apiRequest("/alerts", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const investigateAlert = (alertId) =>
  apiRequest(`/alerts/${alertId}/investigate`, {
    method: "POST",
  });
