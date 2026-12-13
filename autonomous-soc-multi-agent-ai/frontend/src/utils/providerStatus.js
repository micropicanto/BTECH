export function aiHealth(status) {
  if (status?.configured === false) return "unavailable";
  if (status?.configured !== true || !status.provider || !status.model) return "unknown";
  if (status.last_inference_provider !== status.provider || status.last_inference_model !== status.model) {
    return "configured";
  }
  if (status.last_inference_status === "success") return "verified";
  const failures = ["provider_error", "timeout", "authentication_error", "rate_limited",
    "malformed_response", "missing_api_key", "disabled"];
  return failures.includes(status.last_inference_status) ? "degraded" : "configured";
}

export function slmHealth(status) {
  if (status?.enabled === false || status?.artifact_present === false) return "unavailable";
  if (status?.enabled !== true || status.artifact_present !== true) return "unknown";
  if (["error", "timeout"].includes(status.last_inference_status)) return "degraded";
  if (status.persisted_success === true) return "verified";
  if (status.loaded && status.artifact_checksum_verified && status.last_inference_status === "success") {
    return "verified";
  }
  return "configured";
}
