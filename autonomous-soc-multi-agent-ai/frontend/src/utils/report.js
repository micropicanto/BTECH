import { formatDuration } from "./duration";
function providerName(provider) {
  return ({ groq: "GroqCloud", ollama: "Ollama", none: "AI disabled" })[provider] ?? provider ?? "AI";
}

function formatInferenceStatus(status) {
  return ({
    success: "inference succeeded",
    not_run: "no inference run yet",
    disabled: "disabled; rule-based mode",
    missing_api_key: "API key missing; rule-based fallback",
    timeout: "timed out; rule-based fallback",
    rate_limited: "rate limited; rule-based fallback",
    authentication_error: "authentication failed; rule-based fallback",
    malformed_response: "invalid model response; rule-based fallback",
    provider_error: "provider unavailable; rule-based fallback",
  })[status] ?? status ?? "unknown";
}

export function downloadInvestigation(result) {
  const alert = result.alert ?? {};
  const trace = result.execution_trace ?? [];
  const candidates = alert.triage_candidates ?? [];
  const analysis = result.ai_analysis;
  const content = [
    "AUTONOMOUS SOC — INVESTIGATION REPORT",
    "",
    `Alert: #${alert.id ?? "not recorded"}`,
    `Source: ${alert.source ?? "unknown"}`,
    ...(alert.source_event_id ? ["Source event ID: " + alert.source_event_id] : []),
    ...(alert.wazuh ? ["Wazuh rule: " + alert.wazuh.rule_id + " · Level: " + alert.wazuh.level,
      "Occurred: " + (alert.wazuh.timestamp || "not recorded")] : []),
    `Created: ${alert.created_at ?? "not recorded"}`,
    `Classification: ${alert.alert_type ?? "not recorded"}`,
    `Initial priority: ${alert.priority ?? "not recorded"}`,
    `Final risk: ${result.risk_level ?? alert.latest_risk_level ?? "not recorded"}`,
    `Verdict: ${(result.verdict ?? alert.latest_verdict ?? "not recorded").replaceAll("_", " ")}`,
    `Human review required: ${result.human_review_required == null ? "not recorded" : result.human_review_required ? "yes" : "no"}`,
    `Investigation ID: ${result.investigation_id ?? "not recorded"}`,
    `Orchestration engine: ${result.orchestration_engine ?? "not recorded"}`,
    `AI provider: ${providerName(result.ai_provider)}`,
    `AI model: ${result.ai_model ?? "none"}`,
    `Inference mode: ${result.investigation_mode ?? "not recorded"}`,
    `LLM inference status: ${result.inference_status ?? "not recorded"} · ${formatInferenceStatus(result.inference_status)}`,
    "",
    "Investigation time: " + (result.created_at || "not recorded"),
    ...(result.cti?.length ? ["Historical provider observations. Zero detections do not establish benign activity.",
      ...result.cti.map(r => [r.provider,r.indicator,r.status,r.detail,r.cached ? "cached" : "recorded",r.checked_at || "time unavailable"].join(" · "))] : []),
    "Workflow path:",
    ...((result.graph_path ?? []).map((name, index) => `${index + 1}. ${name}`)),
    "",
    "Agent execution trace:",
    ...trace.map((entry) =>
      `- ${entry.order}. ${entry.node_name}: ${entry.status}; ${formatDuration(entry.elapsed_ms)}` +
      `${entry.selected_branch ? `; branch=${entry.selected_branch}` : ""}` +
      `${entry.details ? `; ${entry.details}` : ""}` +
      `${entry.error_type ? `; sanitized error type=${entry.error_type}` : ""}`,
    ),
    "",
    "Initial SLM / rule triage:",
    `Classifier: ${alert.triage_classifier ?? "not recorded"}`,
    `Model: ${alert.triage_model_id ?? "not recorded"}`,
    `Revision: ${alert.triage_model_revision ?? "not recorded"}`,
    `Inference mode: ${alert.triage_inference_mode ?? "not recorded"}`,
    `Triage inference status: ${alert.triage_inference_status ?? "not recorded"}`,
    `Semantic score: ${alert.triage_score == null ? "not recorded" : `${Number(alert.triage_score).toFixed(3)} (not a calibrated probability)`}`,
    `Inference latency: ${alert.triage_latency_ms == null ? "not recorded" : `${Number(alert.triage_latency_ms).toFixed(1)} ms`}`,
    `Routing reason: ${alert.routing_reason ?? "not recorded"}`,
    "Alternative candidates (uncalibrated):",
    ...candidates.map((candidate) => `- ${candidate.category}: ${Number(candidate.score).toFixed(3)}`),
    "",
    `Summary: ${result.summary ?? "Not recorded"}`,
    `Investigation assessment: ${result.assessment?.summary ?? "Not recorded"}`,
    `Assessment basis: ${result.assessment?.basis ?? "Not recorded"}`,
    `Recommendation: ${result.correlation?.case_id ? result.recommendation : result.assessment?.recommendation || result.recommendation || "Not recorded"}`,
    `Risk rationale: ${result.risk_rationale ?? "Not recorded"}`,
    "",
    "Observed evidence and coverage limitations (not independently verified):",
    ...(result.evidence ?? [])
      .filter((item) => !item.startsWith("AI evidence:") && !item.startsWith("AI summary:"))
      .map((item) => `- ${item}`),
    "",
    `Submitted alert text (untrusted, not independently verified): ${alert.raw_message ?? "Unavailable"}`,
  ];

  if (analysis) {
    content.push(
      "",
      "Structured AI assessment (advisory; not independently verified):",
      analysis.summary,
      "Model-reported evidence:",
      ...analysis.evidence.map((item) => `- ${item}`),
      "Hypotheses (model estimates; not calibrated probabilities):",
      ...analysis.hypotheses.map(
        (item) => `- ${item.hypothesis} (${Math.round(item.confidence * 100)}% model-reported estimate)`,
      ),
      "Missing information:",
      ...analysis.missing_information.map((item) => `- ${item}`),
      `Uncertainty: ${analysis.uncertainty}`,
      "Recommendations (analyst validation required):",
      ...analysis.recommendations.map((item) => `- ${item}`),
    );
  }

  const correlation = result.correlation;
  if (correlation) {
    content.push("", "Event correlation · " + correlation.status, correlation.reason,
      "Potential incident " + (correlation.case_id || "unassigned"),
      "Reported events · occurrence and ingestion times");
    for (const event of correlation.timeline) {
      content.push("#" + event.alert_id + " " + (event.stage || event.category),
        "Occurred " + (event.occurred_at || "unknown") + " · ingested " + event.ingested_at,
        Object.entries(event.entities).map(([key,value]) => key+"="+value).join(" · "),
        "Shared attributes " + (event.shared?.join(", ") || "reference alert"));
    }
    if (correlation.truncated) content.push("Candidate review limited to 200 events.");
    if (correlation.case_id) content.push("Consolidated recommendation", result.recommendation);
  }
  const r = result.retrieval;
  content.push("", "Knowledge retrieval", r ? r.status + " · " + (r.reason || r.backend) : "Historical investigation · retrieval was not performed.");
  if (r) {
    content.push("Corpus " + (r.corpus_revision ?? "unavailable"), "Encoder " + (r.embedding_model ?? "unavailable") + " · " + (r.embedding_revision ?? ""));
    for (const claim of r.claims ?? []) content.push(claim.origin + ": " + claim.text + " [" + claim.citation_id + "]");
    for (const m of r.mappings ?? []) content.push(m.status + ": " + m.technique + " " + m.name + " [" + m.citation_id + "]", m.observation, m.rationale);
    for (const p of r.passages ?? []) content.push("[" + p.citation_id + "] " + p.title + " · " + p.revision + " · " + p.section, p.text, p.url || "Project-owned playbook", "SHA-256 " + p.content_hash);
  }
  const reportText = content.join("\n")
    .replace(/(https?:\/\/)[^\s/@]+@/gi, "$1[redacted]@")
    .replace(/(https?:\/\/[^\s?#]+)[?#][^\s]+/gi, "$1?[redacted]")
    .replace(/(\b(?:password|passwd|authorization|secret|token|(?:api|client)[_-]?(?:key|secret))\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|(?:Bearer\s+)?[^\s,;}]+)/gi, "$1[redacted]")
    .replace(/\b(?:Bearer\s+[\w.~/+-]+=*|gsk_[\w-]+|github_pat_[\w-]+|gh[pousr]_[\w-]+)\b/gi, "[redacted]");
  const blob = new Blob([reportText], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `autonomous-soc-investigation-${alert.id ?? "report"}-${result.investigation_id ?? "legacy"}.txt`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
