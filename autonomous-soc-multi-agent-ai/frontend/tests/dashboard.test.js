import assert from "node:assert/strict";
import test from "node:test";
import { initialMetrics as loading, metricCaption, nextMetrics } from "../src/utils/dashboard.js";
import { formatDuration } from "../src/utils/duration.js";
import { aiHealth, slmHealth } from "../src/utils/providerStatus.js";

test("the initial display has no counts and labels each freshness state", () => {
  assert.deepEqual(loading, { state: "loading", values: null });
  const captions = ["loading", "unavailable", "stale", "current"].map(state => metricCaption(state, "All records"));
  assert.deepEqual(captions, ["Loading", "Unavailable", "Stale · All records", "All records"]);
});

test("initial request failure leaves all metrics unavailable", () => {
  assert.deepEqual(nextMetrics(loading), { state: "unavailable", values: null });
});

test("a successful empty list confirms zero for every metric", () => {
  const empty = nextMetrics(loading, null, []);
  assert.equal(empty.state, "current");
  assert.deepEqual(Object.values(empty.values), [0, 0, 0, 0, 0, 0]);
  assert.deepEqual(nextMetrics(empty), { state: "stale", values: empty.values });
});

test("partial refresh uses current evidence and a full outage retains the last counts", () => {
  const previous = nextMetrics(loading, { total_alerts: 5 });
  const fresh = nextMetrics(previous, null, [
    { priority: "HIGH", status: "investigated", latest_human_review_required: true },
    { priority: "MEDIUM", status: "triaged" },
  ]);
  assert.deepEqual(fresh.values, {
    total_alerts: 2, critical: 0, high: 1, medium: 1, investigated: 1, alerts_requiring_review: 1,
  });
  assert.equal(fresh.state, "current");
  const stale = nextMetrics(fresh);
  assert.deepEqual(stale, { values: fresh.values, state: "stale" });
  assert.deepEqual(nextMetrics(stale, previous.values), previous);
});

test("timing distinguishes missing, recorded zero and sub-display-resolution values", () => {
  for (const value of [null, undefined, NaN, -1]) assert.equal(formatDuration(value), "Timing not recorded");
  assert.equal(formatDuration(0), "0 ms");
  assert.equal(formatDuration(0.001), "<0.1 ms");
  assert.equal(formatDuration(0.1), "0.1 ms");
  assert.equal(formatDuration(53.24), "53.2 ms");
});

test("only a matching provider and model can verify or degrade LLM status", () => {
  const status = { configured: true, provider: "groq", model: "a", last_inference_provider: "groq", last_inference_model: "a" };
  for (const [outcome, expected] of [["success", "verified"], ["timeout", "degraded"], ["provider_error", "degraded"]]) {
    const observed = { ...status, last_inference_status: outcome };
    assert.equal(aiHealth(observed), expected);
    assert.equal(aiHealth({ ...observed, model: "b" }), "configured");
    assert.equal(aiHealth({ ...observed, provider: "ollama" }), "configured");
  }
  assert.equal(aiHealth(null), "unknown");
  assert.equal(aiHealth({ configured: false }), "unavailable");
  assert.equal(aiHealth(status), "configured");
});

test("local model verification requires loaded, checked artifacts and successful inference", () => {
  const local = { enabled: true, artifact_present: true, last_inference_status: "success" };
  assert.equal(slmHealth(null), "unknown");
  assert.equal(slmHealth({ enabled: false }), "unavailable");
  assert.equal(slmHealth(local), "configured");
  assert.equal(slmHealth({ ...local, last_inference_status: "error" }), "degraded");
  assert.equal(slmHealth({ ...local, loaded: true, artifact_checksum_verified: true }), "verified");
});
