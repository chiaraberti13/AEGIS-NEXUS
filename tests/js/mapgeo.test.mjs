import test from "node:test";
import assert from "node:assert/strict";
import {
  project, clampBox, zoomBox, boxFor, clusterPoints, radiusPx, replayViews, fullBox, MAP_WIDTH, MAP_HEIGHT,
  MAX_ZOOM_WIDTH, isValidCoordinate, panBox,
} from "../../src/aegis_nexus/static/mapgeo.js";

test("projection maps the world corners and well-known cities", () => {
  assert.deepEqual(project(-180, 84), [0, 0]);
  const [x, y] = project(180, -58);
  assert.equal(x, MAP_WIDTH);
  assert.ok(Math.abs(y - MAP_HEIGHT) < 0.5);
  const [lx, ly] = project(-0.1276, 51.5072); // London
  assert.ok(Math.abs(lx - 499.65) < 0.5 && Math.abs(ly - 90.4) < 1);
  const [tx] = project(139.69, 35.69); // Tokyo is east of London
  assert.ok(tx > lx);
});

test("coordinates outside the valid range are rejected (never drawn)", () => {
  assert.equal(isValidCoordinate(200, 0), false);
  assert.equal(isValidCoordinate(0, NaN), false);
  assert.equal(isValidCoordinate(10, 10), true);
});

test("zoom keeps the anchor fixed and stays inside the world", () => {
  const box = fullBox();
  const zoomed = zoomBox(box, 0.5, 500, 200);
  assert.ok(Math.abs(zoomed[2] - 500) < 1e-9);
  assert.ok(zoomed[0] >= 0 && zoomed[0] + zoomed[2] <= MAP_WIDTH);
  const anchorFraction = (500 - box[0]) / box[2];
  assert.ok(Math.abs((500 - zoomed[0]) / zoomed[2] - anchorFraction) < 1e-9);
  const deep = zoomBox(zoomed, 0.0001, 500, 200);
  assert.equal(deep[2], MAX_ZOOM_WIDTH);
  const out = zoomBox(deep, 1e6, 500, 200);
  assert.deepEqual(out.map((v) => Math.round(v * 10) / 10), [0, 0, MAP_WIDTH, MAP_HEIGHT]);
});

test("pan is clamped to the world", () => {
  const box = zoomBox(fullBox(), 0.5, 0, 0);
  const panned = panBox(box, -9999, 9999);
  assert.equal(panned[0], 0);
  assert.ok(panned[1] + panned[3] <= MAP_HEIGHT + 1e-9);
});

test("boxFor frames points with padding and a minimum size", () => {
  const single = boxFor([[500, 200]]);
  assert.ok(single[2] >= MAX_ZOOM_WIDTH);
  const pair = boxFor([[400, 150], [600, 250]]);
  assert.ok(pair[0] < 400 && pair[0] + pair[2] > 600);
  assert.deepEqual(boxFor([]), fullBox());
});

test("clustering merges nearby points, preserves totals and is deterministic", () => {
  const pts = [
    {x: 100, y: 100, count: 5, severity: 1}, {x: 101, y: 100.5, count: 3, severity: 4},
    {x: 600, y: 300, count: 2, severity: 0},
  ];
  const clusters = clusterPoints(pts, 30, 1); // 30 map units per cell
  assert.equal(clusters.length, 2);
  assert.equal(clusters.reduce((n, c) => n + c.count, 0), 10);
  assert.equal(clusters[0].count, 8);
  assert.equal(clusters[0].severity, 4);
  assert.equal(clusters[0].single, null);
  assert.equal(clusters[1].single, pts[2]);
  // Zoomed in (smaller map units per px) the same points separate.
  assert.equal(clusterPoints(pts, 30, 0.01).length, 3);
  assert.deepEqual(clusterPoints(pts, 30, 1).map((c) => c.count), clusterPoints([...pts].reverse(), 30, 1).map((c) => c.count));
});

test("radius grows monotonically and stays bounded", () => {
  let last = 0;
  for (const n of [1, 2, 10, 100, 1000]) {
    const r = radiusPx(n, 1000);
    assert.ok(r > last && r <= 15.0001);
    last = r;
  }
  assert.ok(Number.isFinite(radiusPx(1, 1)));
});

test("replay builds views only from supported bucket counts", () => {
  const points = [{lat: 1, lon: 2, count: 9, severity: 3}, {lat: 3, lon: 4, count: 4, severity: 0}];
  const replay = {buckets: [{counts: [[0, 2]]}, {counts: [[1, 1], [0, 0], [7, 5]]}]};
  assert.deepEqual(replayViews(points, replay, 0).map((v) => v.count), [2]);
  assert.deepEqual(replayViews(points, replay, 1).map((v) => v.count), [1]); // zero and unknown index ignored
  assert.deepEqual(replayViews(points, replay, 5), []);
});
