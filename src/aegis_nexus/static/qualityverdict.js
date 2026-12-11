"use strict";

// Pure helper (no DOM): turns the dashboard data-quality counters into a verdict.
// "Redacted credentials" is a protective action, not a loss, so it is excluded.
export const LOSS_KEYS = [
  "events_with_lossy_normalization",
  "events_with_truncation",
  "events_with_sensor_truncation",
  "events_with_sensor_rejection",
  "dropped_keys",
];

export function qualityVerdict(quality) {
  const q = quality || {};
  const problems = LOSS_KEYS.filter((key) => Number(q[key]) > 0);
  return {level: problems.length ? "warn" : "ok", problems: problems.length, keys: problems};
}
