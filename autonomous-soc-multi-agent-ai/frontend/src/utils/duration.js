export function formatDuration(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) return "Timing not recorded";
  if (milliseconds === 0) return "0 ms";
  if (milliseconds < 0.1) return "<0.1 ms";
  return `${milliseconds.toFixed(1)} ms`;
}
