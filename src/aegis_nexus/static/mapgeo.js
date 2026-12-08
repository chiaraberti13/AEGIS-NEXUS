"use strict";

// Pure geometry helpers for the Attack Map (no DOM, no imports: a leaf library that
// can be unit-tested with `node --test`). The projection constants MUST match
// scripts/build_world_map.py (equirectangular, lon -180..180, lat 84..-58).

export const MAP_WIDTH = 1000;
export const LAT_MAX = 84;
export const LAT_MIN = -58;
export const MAP_HEIGHT = Math.round((LAT_MAX - LAT_MIN) * (MAP_WIDTH / 360) * 10) / 10; // 394.4
export const MAX_ZOOM_WIDTH = 40;

export function project(lon, lat) {
  const clampedLat = Math.max(LAT_MIN, Math.min(LAT_MAX, lat));
  return [((lon + 180) / 360) * MAP_WIDTH, ((LAT_MAX - clampedLat) / 360) * MAP_WIDTH];
}

export function isValidCoordinate(lon, lat) {
  return Number.isFinite(lon) && Number.isFinite(lat) && lon >= -180 && lon <= 180 && lat >= -90 && lat <= 90;
}

export function fullBox() {
  return [0, 0, MAP_WIDTH, MAP_HEIGHT];
}

// Keep the view box inside the world and preserve its aspect ratio.
export function clampBox([x, y, width, height]) {
  const w = Math.max(MAX_ZOOM_WIDTH, Math.min(MAP_WIDTH, width));
  const h = w * (MAP_HEIGHT / MAP_WIDTH);
  return [Math.max(0, Math.min(MAP_WIDTH - w, x)), Math.max(0, Math.min(MAP_HEIGHT - h, y)), w, h];
}

// Zoom by `factor` (<1 zooms in) keeping the map point (ax, ay) fixed on screen.
export function zoomBox(box, factor, ax, ay) {
  const [x, y, width, height] = box;
  const w = Math.max(MAX_ZOOM_WIDTH, Math.min(MAP_WIDTH, width * factor));
  const h = w * (MAP_HEIGHT / MAP_WIDTH);
  const fx = width ? (ax - x) / width : 0.5;
  const fy = height ? (ay - y) / height : 0.5;
  return clampBox([ax - fx * w, ay - fy * h, w, h]);
}

export function panBox(box, dx, dy) {
  return clampBox([box[0] + dx, box[1] + dy, box[2], box[3]]);
}

// Smallest box (with padding) that contains the given [x, y] map points.
export function boxFor(points, padding = 0.25) {
  if (!points.length) return fullBox();
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const [px, py] of points) {
    minX = Math.min(minX, px); maxX = Math.max(maxX, px);
    minY = Math.min(minY, py); maxY = Math.max(maxY, py);
  }
  const ratio = MAP_HEIGHT / MAP_WIDTH;
  let w = Math.max((maxX - minX) * (1 + 2 * padding), ((maxY - minY) * (1 + 2 * padding)) / ratio, MAX_ZOOM_WIDTH * 1.5);
  w = Math.min(w, MAP_WIDTH);
  const h = w * ratio;
  return clampBox([(minX + maxX) / 2 - w / 2, (minY + maxY) / 2 - h / 2, w, h]);
}

// Marker radius in screen pixels: logarithmic so one noisy origin does not flatten the rest.
export function radiusPx(count, max) {
  const top = Math.log1p(Math.max(1, max));
  return 4 + 11 * (Math.log1p(Math.max(1, count)) / (top || 1));
}

// Greedy grid clustering in screen space. `points` carry {x, y, count, ...}; `cellPx` is the
// cell size in screen pixels and `unitsPerPx` converts it to map units. Pure and deterministic.
export function clusterPoints(points, cellPx, unitsPerPx) {
  const cell = Math.max(1e-6, cellPx * unitsPerPx);
  const groups = new Map();
  for (const point of points) {
    const key = Math.floor(point.x / cell) + ":" + Math.floor(point.y / cell);
    const group = groups.get(key);
    if (group) group.push(point); else groups.set(key, [point]);
  }
  const clusters = [];
  for (const members of groups.values()) {
    if (members.length === 1) { clusters.push({members, single: members[0], x: members[0].x, y: members[0].y,
      count: members[0].count, severity: members[0].severity }); continue; }
    let count = 0, sx = 0, sy = 0, severity = 0;
    for (const m of members) {
      count += m.count; sx += m.x * m.count; sy += m.y * m.count; severity = Math.max(severity, m.severity);
    }
    clusters.push({members, single: null, x: sx / count, y: sy / count, count, severity});
  }
  clusters.sort((a, b) => b.count - a.count || a.x - b.x || a.y - b.y);
  return clusters;
}

// Replay: per-bucket counts -> point views. `replay.buckets[i].counts` is [[pointIndex, n], ...].
export function replayViews(points, replay, bucketIndex) {
  const bucket = replay && replay.buckets ? replay.buckets[bucketIndex] : null;
  if (!bucket) return [];
  const views = [];
  for (const [index, n] of bucket.counts) {
    const base = points[index];
    if (base && n > 0) views.push({...base, count: n});
  }
  return views;
}

export function bucketRange(replay, bucketIndex) {
  const start = Date.parse(replay.start) + bucketIndex * replay.bucket_seconds * 1000;
  return [new Date(start), new Date(start + replay.bucket_seconds * 1000)];
}
