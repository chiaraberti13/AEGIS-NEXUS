"use strict";

// Attack Map (Cycle L, redesigned in cycle IN-05) as its own ES module (ADR 0003).
// Imports only the leaf modules core.js (state/network), mapgeo.js (pure geometry) and
// worldmap.js (Natural Earth 1:110m paths), so it carries no import cycle. The one
// orchestration dependency (re-running the global refresh when a point sets the country
// filter) is inverted via a hook that app.js registers at bootstrap.
//
// Everything is drawn locally: no tile server, no external request, no IP leaves the
// browser/collector. Coordinates are GeoIP *enrichment*; nothing here invents origins,
// destinations, trajectories or attribution.
import { state, $, t, getJSON, currentParams, updateFilterCount } from "./core.js";
import {
  MAP_WIDTH, MAP_HEIGHT, project, isValidCoordinate, fullBox, zoomBox, panBox, boxFor, radiusPx,
  clusterPoints, replayViews, bucketRange, MAX_ZOOM_WIDTH,
} from "./mapgeo.js";
import { WORLD_LAND, WORLD_BORDERS, WORLD_GRATICULE } from "./worldmap.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const CELL_PX = 30;
const MAX_FOCUSABLE = 80;

let onFilterRefresh = null;
let activeMapRequest = null;
let geo = null;            // last /api/v1/geo/attacks payload
let loadState = "loading"; // loading | ready | error
let selected = null;       // {key, view}
let heatOn = false;
let replayOn = false;
let replayIndex = 0;
let replayTimer = null;
let built = false;
let dragging = null;
const prevStats = new Map();   // stable point key -> last seen event count (live diff)
const flashes = new Map();     // stable point key -> events added in the latest refresh (floating +N label)
const pulses = new Map();      // stable point key -> expiry timestamp (ripple on new activity)
let lastSignature = "";
let ticker = [];               // newest-first live activity list
const PULSE_MS = 3500;
const TICKER_MAX = 8;
const pointers = new Map();

export function setMapRefresh(fn) {
  onFilterRefresh = fn;
}

function svgEl(name, attrs = {}) {
  const node = document.createElementNS(SVG_NS, name);
  Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value)));
  return node;
}

function svg() { return $("attack-map"); }

function scale() {
  const rect = svg().getBoundingClientRect();
  const [, , w, h] = state.mapBox;
  const s = Math.min(rect.width / w, rect.height / h);
  return {rect, s: s > 0 && Number.isFinite(s) ? s : 1};
}

// Map coordinates under a client (screen) position, honouring the "meet" letterboxing.
function toMap(clientX, clientY) {
  const {rect, s} = scale();
  const [x, y, w, h] = state.mapBox;
  return [x + (clientX - rect.left - (rect.width - w * s) / 2) / s, y + (clientY - rect.top - (rect.height - h * s) / 2) / s];
}

function regionName(code) {
  if (!code) return t("map.country.unknown");
  try {
    return new Intl.DisplayNames([state.lang], {type: "region"}).of(String(code).toUpperCase()) || code;
  } catch { return code; }
}

// Operator-declared lab locations (AEGIS_LAB_GEO) have a label but no country: show the label, not "unknown country".
function placeName(point) {
  if (point && point.place) return point.place + " · " + t("map.lab");
  return regionName(point && point.country);
}

function fmtTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(state.lang === "it" ? "it-IT" : "en-GB", {
    dateStyle: "short", timeStyle: "short", timeZone: "UTC",
  }).format(date) + " UTC";
}

function fmtInt(value) {
  return new Intl.NumberFormat(state.lang === "it" ? "it-IT" : "en-GB").format(Number(value) || 0);
}

// ── Base map ────────────────────────────────────────────────────────────────

function buildBase() {
  if (built) return;
  const root = svg();
  const defs = svgEl("defs");
  const ocean = svgEl("linearGradient", {id: "map-ocean", gradientUnits: "userSpaceOnUse", x1: 0, y1: 0, x2: 0, y2: MAP_HEIGHT});
  ocean.append(svgEl("stop", {offset: "0%", class: "map-stop-a"}), svgEl("stop", {offset: "100%", class: "map-stop-b"}));
  const heat = svgEl("radialGradient", {id: "map-heat-grad"});
  heat.append(svgEl("stop", {offset: "0%", class: "map-heat-a"}), svgEl("stop", {offset: "100%", class: "map-heat-b"}));
  defs.append(ocean, heat);
  const base = svgEl("g", {id: "map-base", "aria-hidden": "true"});
  base.append(
    svgEl("rect", {x: -2000, y: -2000, width: 5000, height: 5000, class: "map-ocean", fill: "url(#map-ocean)"}),
    svgEl("path", {d: WORLD_GRATICULE, class: "map-graticule", "vector-effect": "non-scaling-stroke"}),
    svgEl("path", {d: WORLD_LAND, class: "map-land", "vector-effect": "non-scaling-stroke"}),
    svgEl("path", {d: WORLD_BORDERS, class: "map-borders", "vector-effect": "non-scaling-stroke"}),
  );
  root.replaceChildren(defs, base, svgEl("g", {id: "map-heat", "aria-hidden": "true"}), svgEl("g", {id: "map-points"}));
  built = true;
}

export function applyMapBox() {
  buildBase();
  svg().setAttribute("viewBox", state.mapBox.map((v) => Math.round(v * 100) / 100).join(" "));
  svg().classList.toggle("is-zoomed", state.mapBox[2] < MAP_WIDTH - 1);
  renderLayers();
}

export function zoomMap(factor, anchor) {
  const [x, y, w, h] = state.mapBox;
  const [ax, ay] = anchor || [x + w / 2, y + h / 2];
  state.mapBox = zoomBox(state.mapBox, factor, ax, ay);
  applyMapBox();
}

export function resetMap() {
  state.mapBox = fullBox();
  applyMapBox();
}

// ── Data → views ────────────────────────────────────────────────────────────

function pointViews() {
  const points = (geo && geo.points) || [];
  if (replayOn && geo && geo.replay) {
    return replayViews(points, geo.replay, replayIndex).map((p, i) => decorate(p, "r" + i, true));
  }
  return points.map((p, i) => decorate(p, "p" + i, false));
}

function decorate(point, key, replay) {
  const lon = Number(point.lon), lat = Number(point.lat);
  if (!isValidCoordinate(lon, lat)) return null;
  const [x, y] = project(lon, lat);
  // Live (non-replay) points get a coordinate-based key so selection/pulses survive re-fetches.
  if (!replay) key = "p" + lat.toFixed(3) + "," + lon.toFixed(3);
  return {
    key, x, y, lon, lat, replay,
    count: Math.max(1, Number(point.count) || 1),
    severity: Math.max(0, Math.min(4, Number(point.severity_level) || 0)),
    point,
  };
}

// ── Rendering ───────────────────────────────────────────────────────────────

function renderLayers() {
  if (!built) return;
  const views = pointViews().filter(Boolean);
  const {s} = scale();
  const k = 1 / s;
  const clusters = clusterPoints(views, CELL_PX, k);
  const max = clusters.reduce((m, c) => Math.max(m, c.count), 1);
  if (selected) {
    // Keep the open detail card across live refreshes when the same origin/cluster still exists.
    const again = clusters.find((c) => clusterKey(c) === selected.key);
    selected = again ? {key: selected.key, cluster: again, view: again.single || undefined} : null;
  }

  const heatLayer = $("map-heat");
  heatLayer.replaceChildren();
  if (heatOn) {
    const topCount = views.reduce((m, v) => Math.max(m, v.count), 1);
    views.forEach((v) => {
      const weight = Math.sqrt(v.count / topCount);
      const circle = svgEl("circle", {cx: v.x, cy: v.y, r: (18 + 26 * weight) * k, fill: "url(#map-heat-grad)", class: "map-heat-blob"});
      circle.setAttribute("opacity", String(0.18 + 0.6 * weight));
      heatLayer.append(circle);
    });
  }

  const layer = $("map-points");
  layer.replaceChildren();
  clusters.forEach((cluster, index) => {
    const r = Math.max(radiusPx(cluster.count, max), cluster.single ? 0 : 9) * k;
    const isSelected = selected && selected.key === (cluster.single ? cluster.single.key : "c" + cluster.members.map((m) => m.key).join(","));
    const sev = cluster.members[0].replay ? "replay" : String(cluster.severity);
    const group = svgEl("g", {
      class: "map-marker sev-" + sev + (cluster.single ? "" : " is-cluster") + (isSelected ? " is-selected" : ""),
      transform: `translate(${cluster.x.toFixed(2)} ${cluster.y.toFixed(2)})`,
      role: "button", tabindex: index < MAX_FOCUSABLE ? "0" : "-1",
    });
    const label = cluster.single ? pointLabel(cluster.single) : t("map.cluster.aria")
      .replace("{n}", fmtInt(cluster.members.length)).replace("{events}", fmtInt(cluster.count));
    group.setAttribute("aria-label", label);
    const pulseUntil = cluster.members.reduce((m, v) => Math.max(m, pulses.get(v.key) || 0), 0);
    if (pulseUntil > Date.now()) {
      group.classList.add("is-pulse");
      group.append(svgEl("circle", {r: r.toFixed(2), class: "map-pulse", "vector-effect": "non-scaling-stroke"}));
      const added = cluster.members.reduce((n, v) => n + (flashes.get(v.key) || 0), 0);
      if (added > 0) {
        const flash = svgEl("text", {class: "map-flash-text", "text-anchor": "middle", y: (-(r + 6 * k)).toFixed(2)});
        flash.setAttribute("font-size", (12 * k).toFixed(2));
        flash.textContent = "+" + fmtInt(added);
        group.append(flash);
      }
    }
    group.append(svgEl("circle", {r: r.toFixed(2), class: "map-marker-dot", "vector-effect": "non-scaling-stroke"}));
    if (!cluster.single) {
      const text = svgEl("text", {class: "map-marker-text", "text-anchor": "middle", dy: "0.35em"});
      text.setAttribute("font-size", (11 * k).toFixed(2));
      text.textContent = cluster.members.length > 99 ? "99+" : String(cluster.members.length);
      group.append(text);
    }
    group.addEventListener("pointerdown", (event) => event.stopPropagation());
    group.addEventListener("click", (event) => { event.stopPropagation(); activate(cluster); });
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); activate(cluster); }
    });
    group.addEventListener("pointerenter", () => showTip(cluster, group));
    group.addEventListener("pointerleave", hideTip);
    group.addEventListener("focus", () => showTip(cluster, group));
    group.addEventListener("blur", hideTip);
    layer.append(group);
  });
  renderStates(views);
}

function pointLabel(view) {
  const p = view.point;
  return [placeName(p), t("common.count") + " " + fmtInt(view.count), t("map.ips") + " " + (p.unique_source_ips ?? "—")].join(", ");
}

function clusterKey(cluster) {
  return cluster.single ? cluster.single.key : "c" + cluster.members.map((m) => m.key).join(",");
}

// ── Tooltip ─────────────────────────────────────────────────────────────────

function showTip(cluster, anchor) {
  const tip = $("map-tooltip");
  tip.replaceChildren();
  const add = (cls, text) => { const row = document.createElement("div"); row.className = cls; row.textContent = text; tip.append(row); };
  if (cluster.single) {
    const p = cluster.single.point;
    add("tip-title", placeName(p));
    add("tip-row", cluster.single.lat.toFixed(2) + ", " + cluster.single.lon.toFixed(2) + (p.asn ? " · " + p.asn : ""));
    add("tip-row", t("common.count") + ": " + fmtInt(cluster.count) + " · " + t("map.ips") + ": " + (p.unique_source_ips ?? "—"));
    add("tip-row", t("map.sessions") + ": " + (p.session_count ?? "—") + " · " + t("map.accuracy") + ": " + (p.accuracy_radius_km == null ? "—" : "±" + p.accuracy_radius_km + " km"));
    if (p.last_seen) add("tip-muted", t("map.detail.lastSeen") + ": " + fmtTime(p.last_seen));
  } else {
    add("tip-title", t("map.detail.cluster").replace("{n}", fmtInt(cluster.members.length)));
    add("tip-row", t("common.count") + ": " + fmtInt(cluster.count));
    const names = [...new Set(cluster.members.map((m) => placeName(m.point)))].slice(0, 4).join(", ");
    add("tip-muted", names);
  }
  tip.hidden = false;
  const stage = $("map-stage").getBoundingClientRect();
  const box = anchor.getBoundingClientRect();
  const left = Math.max(4, Math.min(stage.width - tip.offsetWidth - 4, box.left - stage.left + box.width / 2 - tip.offsetWidth / 2));
  const above = box.top - stage.top - tip.offsetHeight - 8;
  tip.style.left = left + "px";
  tip.style.top = (above < 4 ? box.bottom - stage.top + 8 : above) + "px";
}

function hideTip() {
  const tip = $("map-tooltip");
  if (tip) tip.hidden = true;
}

// ── Selection / detail card ─────────────────────────────────────────────────

function activate(cluster) {
  hideTip();
  if (!cluster.single) {
    if (state.mapBox[2] > MAX_ZOOM_WIDTH * 1.6) {
      state.mapBox = boxFor(cluster.members.map((m) => [m.x, m.y]));
      selected = null;
      renderDetail();
      applyMapBox();
      return;
    }
    selected = {key: clusterKey(cluster), cluster};
  } else {
    selected = {key: cluster.single.key, view: cluster.single};
  }
  renderDetail();
  renderLayers();
}

function closeDetail() {
  selected = null;
  renderDetail();
  renderLayers();
}

function detailButton(label, handler, cls = "compact") {
  const button = document.createElement("button");
  button.type = "button";
  button.className = cls;
  button.textContent = label;
  button.addEventListener("click", handler);
  return button;
}

function applyCountryFilter(code) {
  if (!code) return;
  state.filters.country = code;
  const select = $("filter-country");
  if (select) select.value = code;
  updateFilterCount();
  if (onFilterRefresh) onFilterRefresh();
}

function searchIp(ip) {
  const input = $("global-search");
  input.value = ip;
  input.dispatchEvent(new Event("input", {bubbles: true}));
  $("console-main").focus({preventScroll: true});
}

function renderDetail() {
  const card = $("map-detail");
  card.replaceChildren();
  if (!selected) { card.hidden = true; return; }
  card.hidden = false;
  const head = document.createElement("div");
  head.className = "map-detail-head";
  const title = document.createElement("strong");
  const body = document.createElement("div");
  body.className = "map-detail-body";
  const fact = (label, value) => {
    const row = document.createElement("div");
    const dt = document.createElement("span"); dt.textContent = label;
    const dd = document.createElement("b"); dd.textContent = value;
    row.append(dt, dd); body.append(row);
  };
  const actions = document.createElement("div");
  actions.className = "map-detail-actions";

  if (selected.view) {
    const v = selected.view, p = v.point;
    title.textContent = placeName(p) + (p.asn ? " · " + p.asn : "");
    fact(t("map.location"), v.lat.toFixed(2) + ", " + v.lon.toFixed(2));
    fact(t("common.count"), fmtInt(v.count));
    fact(t("map.ips"), String(p.unique_source_ips ?? "—"));
    fact(t("map.sessions"), String(p.session_count ?? "—"));
    fact(t("map.accuracy"), p.accuracy_radius_km == null ? "—" : "±" + p.accuracy_radius_km + " km");
    if (p.first_seen) fact(t("map.detail.firstSeen"), fmtTime(p.first_seen));
    if (p.last_seen) fact(t("map.detail.lastSeen"), fmtTime(p.last_seen));
    if (p.country) actions.append(detailButton(t("map.detail.filterCountry").replace("{c}", placeName(p)), () => applyCountryFilter(p.country)));
    actions.append(detailButton(t("map.detail.zoomHere"), () => { state.mapBox = boxFor([[v.x, v.y]], 0.5); applyMapBox(); }));
    const ips = Array.isArray(p.top_source_ips) ? p.top_source_ips : [];
    if (ips.length) {
      const list = document.createElement("div");
      list.className = "map-detail-ips";
      const caption = document.createElement("span");
      caption.textContent = t("map.detail.topIps");
      list.append(caption);
      ips.forEach((entry) => {
        list.append(detailButton(entry.ip + " · " + fmtInt(entry.count), () => searchIp(entry.ip), "compact ip-chip"));
      });
      body.append(list);
    }
  } else {
    const members = selected.cluster.members;
    title.textContent = t("map.detail.cluster").replace("{n}", fmtInt(members.length));
    fact(t("common.count"), fmtInt(selected.cluster.count));
    const list = document.createElement("div");
    list.className = "map-detail-ips";
    members.slice().sort((a, b) => b.count - a.count).slice(0, 8).forEach((m) => {
      list.append(detailButton(placeName(m.point) + " · " + fmtInt(m.count), () => {
        selected = {key: m.key, view: m}; renderDetail(); renderLayers();
      }, "compact ip-chip"));
    });
    body.append(list);
  }
  actions.append(detailButton(t("map.detail.close"), closeDetail, "compact ghost"));
  head.append(title);
  card.append(head, body, actions);
}

// ── Empty / loading / error states ──────────────────────────────────────────

function renderStates(views) {
  const overlay = $("map-overlay");
  overlay.replaceChildren();
  const text = (msg, cls = "") => { const p = document.createElement("p"); p.className = cls; p.textContent = msg; return p; };
  let shown = true;
  if (loadState === "loading" && !geo) {
    overlay.append(text(t("map.loading")));
  } else if (loadState === "error" && !geo) {
    overlay.append(text(t("map.error")), detailButton(t("map.retry"), () => loadGeoMap(undefined, {})));
  } else if (geo && !views.length && !replayOn) {
    const unmapped = (geo.unmapped && geo.unmapped.events) || 0;
    const enrichment = state.enrichmentStatus;
    const geoReady = Boolean(enrichment && enrichment.city && enrichment.city.ready);
    if (!geo.events_considered) overlay.append(text(t("map.empty.none")));
    else if (!geoReady) {
      overlay.append(text(t("map.empty.nogeo").replace("{n}", fmtInt(unmapped))), text(t("map.empty.nogeoHow"), "map-overlay-how"));
    } else {
      const go = document.createElement("button");
      go.type = "button";
      go.className = "compact";
      go.textContent = t("nav.settings");
      go.addEventListener("click", () => document.querySelector('.nav-item[data-view-target="settings"]')?.click());
      overlay.append(text(t("map.empty.private").replace("{n}", fmtInt(unmapped))), text(t("map.empty.privateHow"), "map-overlay-how"), go);
    }
  } else if (loadState === "error") {
    overlay.append(text(t("map.staleError")));
  } else {
    shown = false;
  }
  overlay.hidden = !shown;
  const hint = $("map-geoip-hint");
  if (hint) {
    const st = state.enrichmentStatus;
    const ready = Boolean(st && st.city && st.city.ready);
    hint.hidden = ready || !st;
    if (!hint.hidden) hint.textContent = t(st.configured ? "map.geoip.partial" : "map.geoip.off");
  }
  svg().setAttribute("aria-busy", loadState === "loading" ? "true" : "false");
}

function trackLiveChanges(payload) {
  const now = Date.now();
  const first = prevStats.size === 0 && !geo;
  const seen = new Set();
  ((payload && payload.points) || []).forEach((point) => {
    const view = decorate(point, "", false);
    if (!view) return;
    seen.add(view.key);
    const before = prevStats.get(view.key);
    const delta = before === undefined ? view.count : view.count - before;
    if (!first && delta > 0) {
      pulses.set(view.key, now + PULSE_MS);
      flashes.set(view.key, delta);
      ticker = [{key: view.key, country: point.country, place: point.place, asn: point.asn, delta, isNew: before === undefined, at: now,
                 x: view.x, y: view.y}, ...ticker.filter((i) => i.key !== view.key)].slice(0, TICKER_MAX);
    }
    prevStats.set(view.key, view.count);
  });
  [...prevStats.keys()].forEach((key) => { if (!seen.has(key)) prevStats.delete(key); });
  [...pulses.keys()].forEach((key) => { if ((pulses.get(key) || 0) < now) { pulses.delete(key); flashes.delete(key); } });
}

function focusKey(key) {
  const view = pointViews().filter(Boolean).find((v) => v.key === key);
  if (!view) return;
  state.mapBox = boxFor([[view.x, view.y]]);
  selected = {key: view.key, view};
  applyMapBox();
  renderDetail();
  renderLayers();
}

function renderTicker() {
  const list = $("map-ticker");
  if (!list) return;
  list.replaceChildren();
  $("map-ticker-empty").hidden = ticker.length > 0;
  ticker.forEach((item) => {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "map-ticker-item" + (item.isNew ? " is-new" : "");
    btn.textContent = (item.isNew ? "● " : "") + placeName(item) + " · " +
      t("map.ticker.delta").replace("{n}", fmtInt(item.delta)) + " · " + fmtTime(new Date(item.at).toISOString());
    btn.addEventListener("click", () => focusKey(item.key));
    li.append(btn);
    list.append(li);
  });
}

export function renderGeoMap(payload) {
  trackLiveChanges(payload);
  geo = payload || {points: [], unmapped: {events: 0}};
  loadState = "ready";
  buildBase();
  const points = geo.points || [];
  $("map-count").textContent = String(points.length);
  const unmapped = geo.unmapped || {};
  $("map-unmapped").textContent = t("map.unmapped") + ": " + String(unmapped.events || 0);

  const hasReplay = Boolean(geo.replay && geo.replay.buckets && points.length);
  $("map-replay").disabled = !hasReplay;
  if (!hasReplay && replayOn) toggleReplay(false);
  // Skip the redraw when nothing changed so hover tooltips and focus are not disturbed by the poll.
  const signature = points.map((pt) => [pt.lat, pt.lon, pt.count, pt.severity_level].join(":")).join("|") + "|" + replayOn + "|" + (unmapped.events || 0) + "|" + (geo.events_considered || 0);
  if (signature !== lastSignature || pulses.size > 0) { lastSignature = signature; renderLayers(); }
  renderDetail();
  renderTicker();

  // Screen-reader / keyboard data-table equivalent of the top origins.
  const body = $("map-table-body");
  body.replaceChildren();
  points.slice(0, 50).forEach((point) => {
    const tr = document.createElement("tr");
    [placeName(point), String(point.count ?? "—"), String(point.session_count ?? "—"),
     point.accuracy_radius_km == null ? "—" : point.accuracy_radius_km + " km"].forEach((value) => {
      const td = document.createElement("td");
      td.textContent = value;
      tr.append(td);
    });
    body.append(tr);
  });
}

export function rerenderMapText() {
  if (!built) return;
  renderLayers();
  renderDetail();
  updateReplayLabel();
  syncControls();
}

// ── Data loading ────────────────────────────────────────────────────────────

export async function loadGeoMap(params, {poll = false} = {}) {
  if (!$("operator-gate").hidden) return;
  if (poll && (
    activeMapRequest || document.hidden || !document.querySelector('[data-view="dashboard"].active')
  )) return;
  const query = params ? params.toString() : currentParams().toString();
  activeMapRequest?.abort();
  const request = new AbortController();
  activeMapRequest = request;
  if (!geo) { loadState = "loading"; renderStates([]); }
  try {
    const payload = await getJSON("/api/v1/geo/attacks?" + query, {signal: request.signal});
    if (!request.signal.aborted && $("operator-gate").hidden && query === currentParams().toString()) {
      renderGeoMap(payload);
    }
  } catch (error) {
    if (!request.signal.aborted) {
      console.error("AEGIS map refresh failed", error);
      loadState = "error";
      renderStates(pointViews().filter(Boolean));
    }
  } finally {
    if (activeMapRequest === request) activeMapRequest = null;
  }
}

export function toggleMapLive() {
  state.mapLive = !state.mapLive;
  syncControls();
  if (state.mapLive) loadGeoMap(undefined, {poll: true}); // resume: catch up immediately
}

// ── Replay and controls ─────────────────────────────────────────────────────

function updateReplayLabel() {
  const label = $("map-replay-label");
  if (!replayOn || !geo || !geo.replay) { label.textContent = ""; return; }
  const [from, to] = bucketRange(geo.replay, replayIndex);
  const fmt = (d) => new Intl.DateTimeFormat(state.lang === "it" ? "it-IT" : "en-GB", {
    month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZone: "UTC",
  }).format(d);
  label.textContent = fmt(from) + " – " + fmt(to) + " UTC";
}

function toggleReplay(force) {
  replayOn = typeof force === "boolean" ? force : !replayOn;
  if (replayTimer) { window.clearInterval(replayTimer); replayTimer = null; }
  const range = $("map-replay-range");
  $("map-replay-controls").hidden = !replayOn;
  if (replayOn && geo && geo.replay) {
    range.max = String(geo.replay.buckets.length - 1);
    replayIndex = 0;
    range.value = "0";
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reduce) {
      replayTimer = window.setInterval(() => {
        replayIndex = (replayIndex + 1) % geo.replay.buckets.length;
        range.value = String(replayIndex);
        updateReplayLabel();
        renderLayers();
      }, 900);
    }
  }
  selected = null;
  renderDetail();
  updateReplayLabel();
  syncControls();
  renderLayers();
}

function syncControls() {
  const badge = $("map-badge");
  if (badge) {
    const mode = replayOn ? "history" : (state.mapLive ? "live" : "paused");
    badge.textContent = t("map.badge." + mode);
    badge.className = "map-badge" + (mode === "live" ? "" : " is-" + mode);
  }
  const live = $("map-live");
  live.setAttribute("aria-pressed", state.mapLive ? "true" : "false");
  live.textContent = state.mapLive ? "⏸" : "▶";
  live.title = state.mapLive ? t("map.pause") : t("map.live");
  live.setAttribute("aria-label", live.title);
  const heat = $("map-heat-toggle");
  heat.setAttribute("aria-pressed", heatOn ? "true" : "false");
  const replay = $("map-replay");
  replay.setAttribute("aria-pressed", replayOn ? "true" : "false");
  replay.textContent = replayOn ? t("map.replayStop") : t("map.replay");
  const fs = $("map-fullscreen");
  fs.hidden = !document.fullscreenEnabled;
}

export function initMap() {
  buildBase();
  const root = svg();
  $("map-live").addEventListener("click", toggleMapLive);
  $("map-zoom-in").addEventListener("click", () => zoomMap(0.6));
  $("map-zoom-out").addEventListener("click", () => zoomMap(1.6));
  $("map-reset").addEventListener("click", resetMap);
  $("map-heat-toggle").addEventListener("click", () => { heatOn = !heatOn; syncControls(); renderLayers(); });
  $("map-replay").addEventListener("click", () => toggleReplay());
  $("map-fullscreen").addEventListener("click", () => {
    const stage = $("map-stage");
    if (document.fullscreenElement) document.exitFullscreen(); else stage.requestFullscreen?.().catch(() => {});
  });
  $("map-replay-range").addEventListener("input", (event) => {
    if (replayTimer) { window.clearInterval(replayTimer); replayTimer = null; }
    replayIndex = Number(event.target.value) || 0;
    updateReplayLabel();
    renderLayers();
  });
  document.addEventListener("fullscreenchange", () => window.requestAnimationFrame(renderLayers));

  // Pan (pointer drag), pinch (two pointers), Ctrl/⌘+wheel zoom, keyboard.
  root.addEventListener("pointerdown", (event) => {
    pointers.set(event.pointerId, [event.clientX, event.clientY]);
    root.setPointerCapture?.(event.pointerId);
    dragging = {moved: false, x: event.clientX, y: event.clientY, pinch: pointers.size === 2 ? pinchDistance() : null};
  });
  root.addEventListener("pointermove", (event) => {
    if (!pointers.has(event.pointerId) || !dragging) return;
    pointers.set(event.pointerId, [event.clientX, event.clientY]);
    if (pointers.size === 2) {
      const distance = pinchDistance();
      if (dragging.pinch) {
        const [a, b] = [...pointers.values()];
        const center = toMap((a[0] + b[0]) / 2, (a[1] + b[1]) / 2);
        state.mapBox = zoomBox(state.mapBox, dragging.pinch / distance, center[0], center[1]);
        applyMapBox();
      }
      dragging.pinch = distance;
      dragging.moved = true;
      return;
    }
    const dx = event.clientX - dragging.x, dy = event.clientY - dragging.y;
    if (!dragging.moved && Math.hypot(dx, dy) < 4) return;
    dragging.moved = true;
    const {s} = scale();
    state.mapBox = panBox(state.mapBox, -dx / s, -dy / s);
    dragging.x = event.clientX; dragging.y = event.clientY;
    hideTip();
    applyMapBox();
  });
  const end = (event) => {
    pointers.delete(event.pointerId);
    if (dragging && !dragging.moved && pointers.size === 0 && event.type === "pointerup") closeDetail();
    if (pointers.size === 0) dragging = null;
  };
  root.addEventListener("pointerup", end);
  root.addEventListener("pointercancel", end);
  root.addEventListener("wheel", (event) => {
    if (!event.ctrlKey && !event.metaKey) return; // plain wheel keeps scrolling the page
    event.preventDefault();
    zoomMap(event.deltaY < 0 ? 0.8 : 1.25, toMap(event.clientX, event.clientY));
  }, {passive: false});
  root.addEventListener("keydown", (event) => {
    if (event.target !== root) return;
    const [, , w, h] = state.mapBox;
    const step = {ArrowLeft: [-w / 8, 0], ArrowRight: [w / 8, 0], ArrowUp: [0, -h / 8], ArrowDown: [0, h / 8]}[event.key];
    if (step) { event.preventDefault(); state.mapBox = panBox(state.mapBox, step[0], step[1]); applyMapBox(); }
    else if (event.key === "+" || event.key === "=") { event.preventDefault(); zoomMap(0.7); }
    else if (event.key === "-") { event.preventDefault(); zoomMap(1.4); }
    else if (event.key === "0" || event.key === "Home") { event.preventDefault(); resetMap(); }
    else if (event.key === "Escape") { hideTip(); if (selected) closeDetail(); }
  });
  if (typeof ResizeObserver === "function") new ResizeObserver(() => renderLayers()).observe($("map-stage"));
  state.mapBox = fullBox();
  syncControls();
  applyMapBox();
}

function pinchDistance() {
  const [a, b] = [...pointers.values()];
  return Math.max(1, Math.hypot(a[0] - b[0], a[1] - b[1]));
}

