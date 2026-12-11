import test from "node:test";
import assert from "node:assert/strict";
import { buildTimeline, niceCeil } from "../../src/aegis_nexus/static/timelinemodel.js";

test("niceCeil rounds up to 1/2/5 x 10^n", () => {
  assert.deepEqual([0, 1, 3, 7, 12, 46, 101, 396].map(niceCeil), [1, 1, 5, 10, 20, 50, 200, 500]);
});

test("empty or missing series yields no model", () => {
  assert.equal(buildTimeline([]), null);
  assert.equal(buildTimeline(undefined), null);
});

test("axes: integer y ticks from 0 to a nice max, baseline at the bottom, peak found", () => {
  const items = [3, 9, 4, 46, 12].map((value, i) => ({label: "2026-12-01T0" + i + ":00:00Z", value}));
  const m = buildTimeline(items);
  assert.equal(m.max, 50);
  assert.deepEqual(m.yTicks.map((t) => t.value), [0, 10, 20, 30, 40, 50]);
  assert.equal(m.yTicks[0].value, 0);
  assert.equal(m.yTicks[0].y, m.baseline);
  assert.equal(m.peakIndex, 3);
  assert.ok(m.points.every((p) => p.x >= m.left && p.x <= m.W - m.right));
  assert.ok(m.points.every((p) => p.y >= m.top && p.y <= m.baseline));
  assert.ok(m.areaPath.endsWith("Z"));
});

test("x ticks are capped, include the first point and stay inside the plot", () => {
  const items = Array.from({length: 24}, (_, i) => ({label: String(i), value: i}));
  const m = buildTimeline(items);
  assert.ok(m.xTicks.length <= 7);
  assert.equal(m.xTicks[0].index, 0);
  assert.ok(m.xTicks.every((t) => t.x >= m.left && t.x <= m.W - m.right));
});

test("a single point is centred and an all-zero series does not divide by zero", () => {
  const one = buildTimeline([{label: "a", value: 5}]);
  assert.equal(one.points.length, 1);
  const zero = buildTimeline([{label: "a", value: 0}, {label: "b", value: 0}]);
  assert.ok(Number.isFinite(zero.points[0].y));
  assert.equal(zero.max, 1);
});

test("y ticks stay integers for small and large integer series", () => {
  for (const top of [1, 2, 3, 5, 7, 12, 46, 117, 396, 5000]) {
    const m = buildTimeline([{label: "a", value: 0}, {label: "b", value: top}]);
    assert.ok(m.yTicks.every((t) => Number.isInteger(t.value)), "top=" + top + " ticks=" + m.yTicks.map((t) => t.value));
  }
});
