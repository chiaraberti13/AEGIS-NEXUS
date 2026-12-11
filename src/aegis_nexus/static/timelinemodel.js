"use strict";

// Pure geometry for the line charts (no DOM), so axes, ticks and the peak are
// unit-testable in Node. app.js turns the returned model into SVG.

/** Smallest "nice" number (1, 2, 5 x 10^n) that is >= value. */
export function niceCeil(value) {
  const v = Math.max(Number(value) || 0, 1);
  const exp = Math.floor(Math.log10(v));
  const base = 10 ** exp;
  for (const step of [1, 2, 5, 10]) {
    if (v <= step * base) return step * base;
  }
  return 10 * base;
}

/** Number of y intervals (4, 5, 2, 3 or 1) that makes every tick an integer when possible. */
export function tickIntervals(max) {
  for (const n of [4, 5, 2, 3, 1]) {
    if (max % n === 0) return n;
  }
  return 4;
}

export function buildTimeline(items, {W = 900, H = 260, left = 46, right = 16, top = 18, bottom = 32, yIntervals = null, maxXTicks = 6} = {}) {
  const list = Array.isArray(items) ? items : [];
  if (!list.length) return null;
  const values = list.map((item) => Math.max(Number(item.value) || 0, 0));
  const max = niceCeil(Math.max(...values));
  const intervals = yIntervals || tickIntervals(max);
  const innerW = W - left - right;
  const innerH = H - top - bottom;
  const xAt = (index) => left + (list.length === 1 ? innerW / 2 : (index * innerW) / (list.length - 1));
  const yAt = (value) => top + innerH - (value / max) * innerH;
  const points = list.map((item, index) => ({x: xAt(index), y: yAt(values[index]), value: values[index], label: item.label}));
  const yTicks = Array.from({length: intervals + 1}, (_, i) => {
    const value = (max / intervals) * i;
    return {value, y: yAt(value)};
  });
  const step = Math.max(1, Math.ceil((list.length - 1) / (maxXTicks - 1)));
  const indexes = [];
  for (let i = 0; i < list.length; i += step) indexes.push(i);
  if (indexes[indexes.length - 1] !== list.length - 1 && list.length - 1 - indexes[indexes.length - 1] >= step / 2) indexes.push(list.length - 1);
  const xTicks = indexes.map((index) => ({index, x: xAt(index), label: list[index].label}));
  const peakIndex = values.indexOf(Math.max(...values));
  const baseline = yAt(0);
  const linePath = points.map((p, i) => (i ? "L" : "M") + p.x.toFixed(1) + " " + p.y.toFixed(1)).join(" ");
  const areaPath = linePath + " L" + points[points.length - 1].x.toFixed(1) + " " + baseline.toFixed(1) + " L" + points[0].x.toFixed(1) + " " + baseline.toFixed(1) + " Z";
  return {W, H, left, right, top, bottom, max, points, yTicks, xTicks, peakIndex, linePath, areaPath, baseline};
}
