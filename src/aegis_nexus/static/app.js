"use strict";

// AEGIS-NEXUS console entry module (ES module, no build step — ADR 0003).
// Shared state and base helpers live in core.js; this module imports them as
// live bindings and holds the view logic. Per-view modules are not split out
// yet (they call back into these helpers — see core.js / ADR 0003).
import { buildTimeline } from "./timelinemodel.js";
import { qualityVerdict } from "./qualityverdict.js";
import {
  state, $, t, pretty, apiHeaders, dataScope,
  getJSON, safeGet, requestJSON, currentParams, feedParams, updateFilterCount,
  formatDate, fact, sevLabel,
  setUnauthorizedHandler,
} from "./core.js";
import { initMap, loadGeoMap, setMapRefresh, rerenderMapText } from "./map.js";
import { loadHealth } from "./health.js";
import { loadIocs, renderIocDetail, renderIocList, setIocEventOpener } from "./iocs.js";
import {
  loadAlerts, renderAlertDetail, renderAlertList, saveAlert, addAlertNote, seedCaseFromAlert,
  setAlertEventOpener, setCaseSeeder,
} from "./alerts.js";
import { loadAudit, renderAuditList } from "./audit.js";
import { initData, loadData, setDataChanged } from "./data.js";
import { initLive, loadLive } from "./live.js";
import { initLab, loadLab } from "./lab.js";
import { initSettings, loadSettings } from "./settings.js";
import { initGuide, loadGuide } from "./guide.js";

// The network layer lives in core.js; wire its 401 handling back to the
// operator-gate UI that stays here (function declarations are hoisted).
setUnauthorizedHandler(() => showOperatorGate(true));
// The map view lives in map.js; wire a map-point filter selection back to the
// global refresh orchestrator (which stays here).
setMapRefresh(() => refresh());
// Data & control: after an import/reset/simulation change, re-run the global refresh and the map.
setDataChanged(() => { refresh(); loadGeoMap(); });
// The iocs/alerts views live in their own modules; wire their cross-view
// callbacks back to the flows that stay here (function declarations hoisted).
async function openEventInInvestigate(eventId) {
  const event = await safeGet("/api/v1/events/" + encodeURIComponent(eventId));
  if (!event) return;
  showView("investigate");
  await selectEvent(event, true);
}
setIocEventOpener(openEventInInvestigate);
setAlertEventOpener(openEventInInvestigate);
setCaseSeeder((payload) => {
  showView("cases");
  resetCaseEditor(payload.seed);
  $("case-title").value = payload.title;
  $("case-severity").value = payload.severity;
  $("case-tags").value = payload.tags;
  loadCases();
});

  let lastOperatorStatus = null;
  let focusBeforeOperatorGate = null;
  let activeRefresh = null;
  let olderPageRequest = null;
  let showingOlderEvents = false;
  let latestEvents = [];

  function renderOperatorIdentity(status) {
    lastOperatorStatus = status;
    const badge = $("operator-identity");
    if (!badge) return;
    const name = status && status.authenticated ? status.operator : "";
    if (!name) {
      badge.hidden = true;
      badge.textContent = "";
      badge.removeAttribute("title");
      return;
    }
    // Operator names come from trusted deployment config, but render via
    // textContent so the badge can never execute injected markup.
    badge.textContent = t("auth.signedInAs").replace("{name}", String(name));
    const mode = status.operator_auth_mode;
    badge.title = mode ? t(`auth.mode.${mode}`) : "";
    badge.hidden = false;
  }

  function showOperatorGate(invalid = false) {
    activeRefresh?.abort();
    olderPageRequest?.abort();
    const gate = $("operator-gate");
    const opening = gate.hidden;
    if (opening) focusBeforeOperatorGate = document.activeElement;
    gate.hidden = false;
    $("console-shell").inert = true;
    $("operator-error").hidden = !invalid;
    const key = $("operator-key");
    if (invalid) {
      key.setAttribute("aria-invalid", "true");
      key.setAttribute("aria-describedby", "operator-error");
    } else {
      key.removeAttribute("aria-invalid");
      key.removeAttribute("aria-describedby");
    }
    renderOperatorIdentity(null);
    if (opening || invalid) key.focus();
  }

  function hideOperatorGate() {
    const wasOpen = !$("operator-gate").hidden;
    $("operator-gate").hidden = true;
    window.dispatchEvent(new Event("aegis:unlocked"));
    $("console-shell").inert = false;
    $("operator-error").hidden = true;
    const key = $("operator-key");
    key.value = "";
    key.removeAttribute("aria-invalid");
    key.removeAttribute("aria-describedby");
    if (wasOpen) {
      const shell = $("console-shell");
      const target = focusBeforeOperatorGate;
      if (shell.contains(target)) target.focus();
      if (!shell.contains(document.activeElement)) $("console-main").focus();
      focusBeforeOperatorGate = null;
    }
  }

  function i18n() {
    document.documentElement.lang = state.lang;
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      node.textContent = t(node.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      node.placeholder = t(node.dataset.i18nPlaceholder);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((node) => {
      node.title = t(node.dataset.i18nTitle);
    });
    document.querySelectorAll("[data-i18n-aria]").forEach((node) => {
      node.setAttribute("aria-label", t(node.dataset.i18nAria));
    });
    document.querySelectorAll("[data-lang-toggle]").forEach((button) => {
      button.textContent = state.lang === "it" ? "EN" : "IT";
      button.setAttribute("aria-label", t("language.switch"));
    });
    refreshFilterLabels();
    if (state.dashboard?.analysis?.truncated) {
      $("analytics-warning").textContent = t("analytics.truncated").replace("{limit}", String(state.dashboard.analysis.event_limit));
    }
    renderEnrichmentStatus();
    renderOperationsStatus();
    renderEventPagination();
    rerenderMapText();
    if (document.querySelector('[data-view="data"].active')) loadData();
    if (document.querySelector('[data-view="lab"].active')) loadLab();
    if (document.querySelector('[data-view="settings"].active')) loadSettings();
    if (document.querySelector('[data-view="guide"].active')) loadGuide();
    if (state.relationGraph) {
      populateGraphKindFilter(state.relationGraph.nodes || []);
      renderRelations(state.relationGraph);
    }
  }

  function renderOperationsStatus() {
    const label = $("collector-status");
    const dot = $("collector-status-dot");
    const telemetryNode = $("sensor-telemetry-status");
    if (!label || !dot || !telemetryNode) return;

    const status = state.operationsStatus;
    dot.classList.remove("degraded", "unknown");
    if (!status) {
      label.textContent = t("status.collectorUnknown");
      dot.classList.add("unknown");
      telemetryNode.textContent = "";
      return;
    }

    const ready = status.collector?.ready === true;
    label.textContent = t(ready ? "status.collectorReady" : "status.collectorDegraded");
    if (!ready) dot.classList.add("degraded");

    const telemetry = status.telemetry || {};
    const hours = String(telemetry.recent_hours || 24);
    if ((telemetry.configured_sensors || 0) > 0) {
      telemetryNode.textContent = t("status.telemetryConfigured")
        .replace("{hours}", hours)
        .replace("{recent}", String(telemetry.configured_with_recent_telemetry || 0))
        .replace("{configured}", String(telemetry.configured_sensors || 0));
    } else {
      telemetryNode.textContent = t("status.telemetryObserved")
        .replace("{hours}", hours)
        .replace("{observed}", String(telemetry.observed_sensor_ids || 0));
    }
    telemetryNode.title = t("status.telemetryHint");
    const gapSensors = Number(telemetry.sensors_with_sequence_gaps || 0);
    if (gapSensors > 0) {
      telemetryNode.textContent += " · " + t("status.telemetryGaps")
        .replace("{missing}", String(Number(telemetry.missing_sequenced_events || 0)))
        .replace("{sensors}", String(gapSensors));
      telemetryNode.title += " " + t("status.telemetryGapsHint");
    }
  }

  async function loadOperationsStatus() {
    const data = await safeGet("/api/v1/operations/status?hours=24");
    state.operationsStatus = data;
    renderOperationsStatus();
  }

  function renderEnrichmentStatus() {
    const node = $("enrichment-status");
    if (!node) return;
    const status = state.enrichmentStatus;
    let key = "status.enrichmentDisabled";
    let level = "disabled";
    if (status?.configured) {
      const configured = [status.city, status.asn].filter((item) => item?.configured);
      const ready = configured.filter((item) => item?.ready);
      if (configured.length && ready.length === configured.length) {
        key = "status.enrichmentReady";
        level = "ready";
      } else {
        key = "status.enrichmentPartial";
        level = "partial";
      }
    }
    node.className = "sidebar-substatus " + level;
    node.textContent = t(key);
  }

  async function loadEnrichmentStatus() {
    const data = await safeGet("/api/v1/enrichment/status");
    if (!data) return;
    state.enrichmentStatus = data;
    renderEnrichmentStatus();
    rerenderMapText();
  }

  function renderThreatContextStatus() {
    const node = $("threat-context-status");
    if (!node) return;
    const status = state.threatContextStatus;
    let key = "status.threatContextDisabled";
    let level = "disabled";
    if (status?.configured) {
      if (status.ready) {
        key = "status.threatContextReady";
        level = "ready";
      } else {
        key = "status.threatContextError";
        level = "partial";
      }
    }
    node.className = "sidebar-substatus " + level;
    node.textContent = t(key);
  }

  async function loadThreatContextStatus() {
    const data = await safeGet("/api/v1/threat-context/status");
    if (!data) return;
    state.threatContextStatus = data;
    renderThreatContextStatus();
  }

  document.querySelectorAll("[data-goto]").forEach((link) => {
    link.addEventListener("click", () => document.querySelector('.nav-item[data-view-target="' + link.dataset.goto + '"]')?.click());
  });

  // Small screens: the menu is a collapsible drawer so the page content starts
  // right under the header instead of below 13 navigation buttons.
  const navToggle = $("nav-toggle");
  const sidebar = document.querySelector(".sidebar");
  function setNavOpen(open) {
    sidebar.classList.toggle("nav-open", open);
    navToggle.setAttribute("aria-expanded", String(open));
  }
  navToggle.addEventListener("click", () => setNavOpen(navToggle.getAttribute("aria-expanded") !== "true"));
  sidebar.addEventListener("click", (event) => {
    if (event.target.closest(".nav-item")) setNavOpen(false);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && navToggle.getAttribute("aria-expanded") === "true") {
      setNavOpen(false);
      navToggle.focus();
    }
  });

  function renderQualityVerdict(quality) {
    const verdict = qualityVerdict(quality);
    const warn = verdict.level === "warn";
    const box = $("quality-verdict");
    box.className = "quality-verdict " + verdict.level;
    $("quality-verdict-title").textContent = warn ? t("quality.warn").replace("{n}", String(verdict.problems)) : t("quality.ok");
    $("quality-verdict-sub").textContent = warn ? t("quality.warnSub") : t("quality.okSub");
    const chip = $("quality-summary");
    chip.className = "quality-chip " + verdict.level;
    chip.textContent = warn ? t("quality.summary.warn").replace("{n}", String(verdict.problems)) : t("quality.summary.ok");
    document.querySelectorAll(".quality-card").forEach((card) => {
      const isLoss = card.dataset.loss === "true";
      const value = Number(card.querySelector("strong").textContent) || 0;
      const flagged = isLoss && value > 0;
      card.classList.toggle("flagged", flagged);
      const todo = card.querySelector(".quality-do");
      if (todo) todo.hidden = !flagged;
    });
  }

  function showView(name) {
    document.querySelectorAll("[data-view]").forEach((node) => {
      node.classList.toggle("active", node.dataset.view === name);
    });
    // The page header names the current view (title + one-line purpose), so the
    // user always knows where they are and what the page is for.
    [["view-title", "title"], ["view-subtitle", "sub"]].forEach(([id, part]) => {
      const node = $(id);
      if (!node) return;
      node.dataset.i18n = "view." + name + "." + part;
      node.textContent = t(node.dataset.i18n);
    });
    document.querySelectorAll("[data-view-target]").forEach((node) => {
      const current = node.dataset.viewTarget === name;
      node.classList.toggle("active", current);
      if (current) node.setAttribute("aria-current", "page");
      else node.removeAttribute("aria-current");
    });
  }

  function option(value, label) {
    const node = document.createElement("option");
    node.value = value;
    node.textContent = label;
    return node;
  }

  function populateFilter(key, values) {
    const id = key === "event_type" ? "filter-event-type" : "filter-" + key;
    const select = $(id);
    if (!select) return;
    const current = state.filters[key] || "";
    select.replaceChildren(option("", t("filters.all." + key)));
    (values || []).forEach((value) => select.append(option(value, value)));
    if ([...select.options].some((item) => item.value === current)) select.value = current;
  }

  function refreshFilterLabels() {
    ["country", "asn", "destination_port", "protocol", "service", "honeypot", "severity", "event_type"].forEach((key) => {
      const id = key === "event_type" ? "filter-event-type" : "filter-" + key;
      const select = $(id);
      if (select && select.options.length) select.options[0].textContent = t("filters.all." + key);
    });
  }

  async function loadFilterOptions() {
    const data = await safeGet("/api/v1/meta/filters?hours=" + encodeURIComponent($("window").value));
    if (!data) return;
    ["country", "asn", "destination_port", "protocol", "service", "honeypot", "severity", "event_type"].forEach((key) => {
      populateFilter(key, data[key]);
    });
  }

  function setFilter(key, value) {
    state.filters[key] = value || "";
    const id = key === "event_type" ? "filter-event-type" : "filter-" + key;
    if ($(id)) $(id).value = state.filters[key];
    updateFilterCount();
    return refresh();
  }

  async function chartDrilldown(behavior, label) {
    if (behavior.filterKey) {
      await setFilter(behavior.filterKey, label);
    } else if (behavior.search) {
      $("global-search").value = label;
      await refresh();
    } else {
      return;
    }
    const event = state.events?.[0];
    if (event) await selectEvent(event, true);
  }

  function bars(id, items, behavior = {}) {
    const root = $(id);
    root.replaceChildren();
    if (!items?.length) {
      const empty = document.createElement("div");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    const max = Math.max(...items.map((item) => Number(item.value) || 0), 1);
    items.slice(0, 9).forEach((item) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "bar-row";
      const label = document.createElement("span");
      label.className = "bar-label";
      label.textContent = String(item.label);
      const track = document.createElement("span");
      track.className = "bar-track";
      const fill = document.createElement("span");
      fill.className = "bar-fill";
      fill.style.width = Math.max(2, (Number(item.value) / max) * 100) + "%";
      const value = document.createElement("strong");
      value.textContent = String(item.value);
      track.append(fill);
      row.append(label, track, value);
      if (behavior.filterKey || behavior.search) {
        row.title = t("behavioral.chartDrilldown");
        row.addEventListener("click", () => {
          chartDrilldown(behavior, String(item.label)).catch((error) => {
            console.error("AEGIS analytics chart drill-down failed", error);
          });
        });
      } else {
        row.disabled = true;
      }
      root.append(row);
    });
  }

  function timeline(id, items) {
    const svg = $(id);
    svg.replaceChildren();
    // Size the chart to its real box so axis text keeps a readable size in narrow panels.
    const measured = Math.round(svg.getBoundingClientRect().width);
    const W = measured >= 240 ? measured : 600;
    const H = Math.min(Math.round(W * (W < 520 ? 0.58 : 0.4)), 300);
    svg.setAttribute("viewBox", "0 0 " + W + " " + H);
    const model = buildTimeline(items, {W, H, maxXTicks: W < 460 ? 4 : 6});
    if (!model) return;
    const NS = "http://www.w3.org/2000/svg";
    const el = (name, attrs = {}, text) => {
      const node = document.createElementNS(NS, name);
      Object.entries(attrs).forEach(([key, value]) => node.setAttribute(key, String(value)));
      if (text !== undefined) node.textContent = text;
      return node;
    };
    const locale = state.lang === "it" ? "it-IT" : "en-GB";
    const spanMs = new Date(items[items.length - 1].label) - new Date(items[0].label);
    const xFormat = new Intl.DateTimeFormat(locale, spanMs <= 48 * 3600e3
      ? {hour: "2-digit", minute: "2-digit", timeZone: "UTC"}
      : {day: "numeric", month: "short", timeZone: "UTC"});
    const number = new Intl.NumberFormat(locale);
    const axis = el("g", {class: "timeline-axis"});
    model.yTicks.forEach((tick) => {
      axis.append(
        el("line", {x1: model.left, x2: model.W - model.right, y1: tick.y, y2: tick.y, class: "timeline-gridline"}),
        el("text", {x: model.left - 8, y: tick.y + 4, "text-anchor": "end"}, number.format(Math.round(tick.value * 10) / 10)),
      );
    });
    model.xTicks.forEach((tick) => {
      axis.append(el("text", {x: tick.x, y: model.H - 10, "text-anchor": "middle"}, xFormat.format(new Date(tick.label))));
    });
    svg.append(axis, el("path", {d: model.areaPath, class: "timeline-area"}), el("path", {d: model.linePath, class: "timeline-line"}));
    model.points.forEach((point, index) => {
      const peak = index === model.peakIndex && point.value > 0;
      const dot = el("circle", {cx: point.x, cy: point.y, r: peak ? 5 : 3.5, class: "timeline-dot" + (peak ? " peak" : "")});
      dot.append(el("title", {}, xFormat.format(new Date(point.label)) + ": " + number.format(point.value)));
      svg.append(dot);
      if (peak) {
        const anchor = point.x > model.W * 0.8 ? "end" : "middle";
        svg.append(el("text", {x: point.x, y: Math.max(point.y - 10, 12), "text-anchor": anchor, class: "timeline-peak"},
          t("chart.peak").replace("{n}", number.format(point.value))));
      }
    });
  }


  function heat(matrix) {
    const root = $("heatmap");
    root.replaceChildren();
    const values = (matrix || []).flat();
    const max = Math.max(...values, 1);
    (matrix || []).forEach((row, day) => row.forEach((value, hour) => {
      const cell = document.createElement("div");
      cell.className = "heat-cell";
      cell.style.opacity = String(.14 + .86 * (Number(value) / max));
      cell.title = String(day + 1) + " · " + hour + ":00 · " + value;
      root.append(cell);
    }));
  }

  function renderChartTables() {
    const dashboard = state.dashboard;
    if (!dashboard || !chartTables.some((details) => details.open)) return;
    const locale = state.lang === "it" ? "it-IT" : "en-GB";
    const dateTime = new Intl.DateTimeFormat(locale, {
      dateStyle: "medium", timeStyle: "short", timeZone: "UTC",
    });
    const weekday = new Intl.DateTimeFormat(locale, {weekday: "long", timeZone: "UTC"});
    const count = new Intl.NumberFormat(locale);
    const [timelineTable, ipTable, heatmapTable] = chartTables;
    for (const [details, series] of [
      [timelineTable, dashboard.timeline],
      [ipTable, dashboard.unique_source_ip_timeline],
    ]) {
      if (!details.open) continue;
      fillChartTable(details, (series || []).map(({label, value}) => [
        dateTime.format(new Date(label)), count.format(value),
      ]));
    }
    if (heatmapTable.open) {
      const rows = (dashboard.heatmap || []).flatMap((values, day) => {
        // January 1, 2024 is Monday, the first row in the backend matrix.
        const label = weekday.format(Date.UTC(2024, 0, day + 1));
        return values.flatMap((value, hour) => value > 0
          ? [[label + " " + String(hour).padStart(2, "0") + ":00", count.format(value)]]
          : []);
      });
      fillChartTable(heatmapTable, rows);
    }
  }

  function fillChartTable(details, items) {
    const body = details.querySelector("tbody");
    body.replaceChildren();
    for (const [interval, value] of items) {
      const row = body.insertRow();
      row.insertCell().textContent = interval;
      row.insertCell().textContent = value;
    }
    if (!items.length) {
      const cell = body.insertRow().insertCell();
      cell.colSpan = 2;
      cell.textContent = t("empty.noData");
    }
  }

  const chartTables = ["timeline-data", "unique-ip-timeline-data", "heatmap-data"].map($);
  chartTables.forEach((details) => details.addEventListener("toggle", renderChartTables));

  function severityBadge(value) {
    const node = document.createElement("span");
    node.className = "severity " + (value || "info");
    node.textContent = sevLabel(value);
    return node;
  }

  function formatTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleTimeString(state.lang === "it" ? "it-IT" : "en-GB", {hour: "2-digit", minute: "2-digit", second: "2-digit"});
  }

  function renderEventPagination() {
    const button = $("event-load-older");
    if (!button) return;
    button.hidden = !state.eventsHasMore && !state.eventsLoadingOlder;
    button.disabled = state.eventsLoadingOlder;
    button.textContent = t(state.eventsLoadingOlder ? "feed.loadingOlder" : "feed.loadOlder");
  }

  async function loadOlderEvents() {
    if (state.eventsLoadingOlder || !state.eventsHasMore || !state.eventsCursor) return;
    const request = new AbortController();
    olderPageRequest = request;
    const requestCursor = state.eventsCursor;
    state.eventsLoadingOlder = true;
    renderEventPagination();
    const params = feedParams();
    params.set("cursor", requestCursor);
    try {
      const page = await getJSON("/api/v1/events?" + params.toString(), {signal: request.signal});
      if (request.signal.aborted) return;
      const known = new Set(state.events.map((item) => item.id));
      (page.items || []).forEach((item) => {
        if (!known.has(item.id)) {
          known.add(item.id);
          state.events.push(item);
        }
      });
      state.eventsCursor = page.next_cursor || null;
      state.eventsHasMore = page.has_more === true;
      showingOlderEvents = true;
      renderFeed("event-feed", state.events, state.events.length || 120);
    } catch (error) {
      if (request.signal.aborted) return;
      console.error("AEGIS historical feed pagination failed", error);
      await refresh();
    } finally {
      olderPageRequest = null;
      state.eventsLoadingOlder = false;
      renderEventPagination();
    }
  }

  function renderFeed(rootId, events, limit = 120) {
    const body = $(rootId);
    body.replaceChildren();
    const selected = (events || []).slice(0, limit);
    if (!selected.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "mini-empty";
      cell.textContent = t("empty.noData");
      row.append(cell);
      body.append(row);
      return;
    }
    selected.forEach((event) => {
      const row = document.createElement("tr");
      row.tabIndex = 0;
      if (state.selected?.id === event.id) row.classList.add("selected");
      const cells = [
        formatTime(event.timestamp),
        event.source_ip || "—",
        event.event_type,
        event.service || event.observed?.service || "—",
      ];
      cells.forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = String(value);
        row.append(cell);
      });
      const severityCell = document.createElement("td");
      severityCell.append(severityBadge(event.severity));
      row.append(severityCell);
      const activate = () => selectEvent(event, true);
      row.addEventListener("click", activate);
      row.addEventListener("keydown", (keyboardEvent) => {
        if (keyboardEvent.key === "Enter") activate();
      });
      body.append(row);
    });
  }

  function rankedLabels(items) {
    return (items || []).map((item) => String(item.label) + " (" + String(item.value) + ")");
  }

  function renderIp(profile) {
    const root = $("ip-profile");
    root.replaceChildren();
    if (!profile) {
      fact(root, t("empty.noData"), "—");
      return;
    }
    fact(root, t("ip.events"), profile.event_count);
    fact(root, t("ip.sessions"), profile.sessions?.length || 0);
    fact(root, t("ip.firstSeen"), formatDate(profile.first_seen));
    fact(root, t("ip.lastSeen"), formatDate(profile.last_seen));
    fact(root, t("ip.services"), profile.services || []);
    fact(root, t("ip.ports"), profile.destination_ports || []);
    fact(root, t("ip.asn"), profile.asns || []);
    fact(root, t("ip.country"), profile.countries || []);
    const activity = profile.activity || {};
    fact(root, t("ip.eventTypes"), rankedLabels(activity.event_types));
    fact(root, t("ip.honeypots"), rankedLabels(activity.honeypots));
    fact(root, t("ip.usernames"), rankedLabels(activity.usernames));
    fact(root, t("ip.passwordFingerprints"), rankedLabels(activity.credential_secret_fingerprints));
    fact(root, t("ip.commands"), rankedLabels(activity.commands));
    fact(root, t("ip.payloads"), rankedLabels(activity.payloads));
    fact(root, t("ip.ids"), rankedLabels(activity.ids_alerts));
    fact(root, t("ip.mitre"), rankedLabels(activity.mitre));
    fact(root, t("ip.cve"), rankedLabels(activity.cves));
    fact(root, t("ip.ioc"), rankedLabels(activity.iocs));
  }

  function renderSession(bundle) {
    const root = $("session-summary");
    root.replaceChildren();
    if (!bundle) {
      fact(root, t("empty.noSession"), "—");
      return;
    }
    const summary = bundle.summary || {};
    const correlation = summary.correlation || {};
    fact(root, t("session.correlation"), t("session.correlation." + (summary.correlation_method || "temporal_fallback")));
    fact(root, t("session.correlationStrength"), t("session.correlationStrength." + (correlation.strength || "heuristic")));
    if (Array.isArray(correlation.basis) && correlation.basis.length) {
      fact(root, t("session.correlationBasis"), correlation.basis);
    }
    fact(root, t("session.events"), summary.event_count || 0);
    fact(root, t("session.credentials"), summary.credentials || 0);
    fact(root, t("session.commands"), summary.commands || 0);
    fact(root, t("session.payloads"), summary.payloads || 0);
    fact(root, t("session.ids"), summary.ids_alerts || 0);
    fact(root, t("session.mitre"), summary.mitre || []);
    fact(root, t("session.ioc"), summary.iocs || 0);
    if (summary.truncated) {
      fact(
        root,
        t("session.analysisScope"),
        t("session.latestEventsOnly").replace("{limit}", String(bundle.analysis?.event_limit || summary.events_returned || "—")),
      );
    }
  }

  async function downloadPcap(item) {
    const response = await fetch("/api/v1/pcap/" + encodeURIComponent(item.id) + "/download", {
      headers: apiHeaders({Accept: "application/octet-stream"}),
    });
    if (response.status === 401) {
      showOperatorGate(true);
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = item.id + "." + (item.format === "pcapng" ? "pcapng" : "pcap");
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function renderNetworkEvidence(bundle, pcapData) {
    const root = $("network-evidence-list");
    root.replaceChildren();
    const items = (bundle?.events || [])
      .filter((event) => event?.observed?.network && typeof event.observed.network === "object")
      .slice(-20)
      .reverse();
    const pcaps = pcapData?.items || [];
    if (!items.length && !pcaps.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    pcaps.slice(0, 20).forEach((item) => {
      const card = document.createElement("article");
      card.className = "network-evidence-item";
      const head = document.createElement("div");
      head.className = "network-evidence-head";
      const title = document.createElement("strong");
      title.textContent = t("network.pcap") + " · " + item.format;
      const action = document.createElement("button");
      action.type = "button";
      action.className = "compact";
      action.textContent = t("network.downloadPcap");
      action.addEventListener("click", () => downloadPcap(item).catch((error) => console.error("PCAP download failed", error)));
      head.append(title, action);
      const meta = document.createElement("div");
      meta.className = "network-evidence-meta";
      meta.textContent = formatDate(item.created_at) + " · " + item.size_bytes + " B · SHA-256 " + item.sha256;
      const note = document.createElement("div");
      note.className = "muted";
      note.textContent = t("network.pcapIntegrity");
      card.append(head, meta, note);
      root.append(card);
    });
    items.forEach((event) => {
      const network = event.observed.network;
      const card = document.createElement("article");
      card.className = "network-evidence-item";
      const head = document.createElement("div");
      head.className = "network-evidence-head";
      const title = document.createElement("strong");
      title.textContent = event.event_type || t("common.event");
      const badge = document.createElement("span");
      badge.className = "provenance observed";
      badge.textContent = t("provenance.observed");
      head.append(title, badge);
      const meta = document.createElement("div");
      meta.className = "network-evidence-meta";
      meta.textContent = [
        formatDate(event.timestamp),
        t("network.source") + ": " + (network.source || "—"),
        t("network.layer") + ": " + (network.capture_layer || "—"),
        t("network.schema") + ": " + (network.schema_version || "—"),
      ].join(" · ");
      const pre = document.createElement("pre");
      pre.textContent = pretty(network);
      card.append(head, meta, pre);
      root.append(card);
    });
  }

  function renderBehavioralAnalytics(data) {
    state.behavioralAnalytics = data || null;
    const baselineRoot = $("behavioral-baselines");
    const findingsRoot = $("behavioral-findings");
    baselineRoot.replaceChildren();
    findingsRoot.replaceChildren();
    if (!data) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("behavioral.unavailable");
      findingsRoot.append(empty);
      return;
    }

    ["24h", "7d", "30d"].forEach((windowName) => {
      const baseline = data.baseline_windows?.[windowName];
      if (!baseline) return;
      const item = document.createElement("div");
      const label = document.createElement("span");
      label.textContent = t("behavioral.baseline") + " " + windowName;
      const value = document.createElement("strong");
      value.textContent = String(baseline.sample_count ?? 0) + " · " +
        (baseline.ready ? t("behavioral.ready") : t("behavioral.coldStart"));
      item.append(label, value);
      baselineRoot.append(item);
    });

    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (!findings.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("behavioral.noFindings");
      findingsRoot.append(empty);
      return;
    }
    findings.forEach((finding) => {
      const card = document.createElement("article");
      card.className = "analytics-finding";
      const head = document.createElement("div");
      head.className = "analytics-finding-head";
      const title = document.createElement("strong");
      title.textContent = String(finding.title || finding.analytic_id || "—");
      const classification = document.createElement("span");
      classification.className = "badge";
      classification.textContent = String(finding.classification || "derived_analytic");
      head.append(title, classification);

      const explanation = document.createElement("p");
      explanation.textContent = String(finding.explanation || "");
      const baseline = document.createElement("pre");
      baseline.textContent = pretty({
        measurement: finding.measurement || {},
        baseline: finding.baseline || {},
      });
      const evidenceTitle = document.createElement("span");
      evidenceTitle.className = "eyebrow";
      evidenceTitle.textContent = t("behavioral.evidence");
      const evidence = document.createElement("div");
      evidence.className = "analytics-evidence";
      (finding.evidence || []).forEach((ref) => {
        const button = document.createElement("button");
        button.type = "button";
        button.className = "compact";
        button.textContent = String(ref.id || "—");
        if (ref.type === "event" && ref.id) {
          button.addEventListener("click", async () => {
            const event = await safeGet("/api/v1/events/" + encodeURIComponent(ref.id));
            if (event) await selectEvent(event, true);
          });
        } else {
          button.disabled = true;
        }
        evidence.append(button);
      });
      card.append(head, explanation, baseline, evidenceTitle, evidence);
      findingsRoot.append(card);
    });
  }

  function renderThreatIntelligence(data) {
    const root = $("ti-list");
    root.replaceChildren();
    const items = data?.items || [];
    if (!items.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noTI");
      root.append(empty);
      return;
    }
    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "ti-item";
      const head = document.createElement("div");
      head.className = "ti-head";
      const kind = document.createElement("strong");
      kind.textContent = item.kind || "enrichment";
      const badge = document.createElement("span");
      badge.className = "provenance enrichment";
      badge.textContent = item.classification === "threat_intelligence"
        ? t("ti.threatIntelligence")
        : t("ti.contextEnrichment");
      head.append(kind, badge);
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = t("common.source") + ": " + (item.source || "—") + " · " + t("common.observedAt") + ": " + formatDate(item.observed_at);
      const pre = document.createElement("pre");
      pre.textContent = pretty(item.data);
      card.append(head, meta, pre);
      root.append(card);
    });
  }

  function eventArtifact(event) {
    const observed = event.observed || {};
    const credential = observed.credential;
    if (credential && typeof credential === "object" && credential.username) return "user=" + credential.username;
    if (observed.command) return String(observed.command).slice(0, 120);
    if (observed.payload) return String(observed.payload).slice(0, 120);
    const alert = observed.alert;
    if (alert && typeof alert === "object" && alert.signature) return String(alert.signature).slice(0, 120);
    return "";
  }

  function renderSessionTimeline(bundle) {
    const root = $("session-timeline");
    root.replaceChildren();
    const events = bundle?.events || [];
    if (!events.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    events.forEach((event) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "session-event";
      const marker = document.createElement("span");
      marker.className = "timeline-marker " + (event.severity || "info");
      const body = document.createElement("span");
      body.className = "session-event-body";
      const top = document.createElement("span");
      top.className = "session-event-top";
      const time = document.createElement("time");
      time.textContent = formatTime(event.timestamp);
      const type = document.createElement("strong");
      type.textContent = event.event_type;
      top.append(time, type);
      const artifact = document.createElement("span");
      artifact.className = "muted";
      artifact.textContent = eventArtifact(event) || (event.service || "—") + " · " + (event.destination_port || "—");
      body.append(top, artifact);
      row.append(marker, body);
      row.addEventListener("click", () => selectEvent(event, false));
      root.append(row);
    });
  }

  function graphKindLabel(kind) {
    const key = "relations.kind." + String(kind || "unknown");
    const label = t(key);
    return label === key ? String(kind || t("common.unknown")) : label;
  }

  function graphRelationLabel(relation) {
    const key = "relations.edge." + String(relation || "unknown");
    const label = t(key);
    return label === key ? String(relation || t("common.unknown")) : label;
  }

  function graphPosition(nodes) {
    const positions = new Map();
    const session = nodes.find((node) => node.kind === "session");
    if (session) positions.set(session.id, {x: 500, y: 310});
    const events = nodes.filter((node) => node.kind === "event");
    const others = nodes.filter((node) => node.kind !== "event" && (!session || node.id !== session.id));
    events.forEach((node, index) => {
      const angle = (Math.PI * 2 * index / Math.max(events.length, 1)) - Math.PI / 2;
      positions.set(node.id, {x: 500 + Math.cos(angle) * 150, y: 310 + Math.sin(angle) * 150});
    });
    others.forEach((node, index) => {
      const angle = (Math.PI * 2 * index / Math.max(others.length, 1)) - Math.PI / 2;
      positions.set(node.id, {x: 500 + Math.cos(angle) * 270, y: 310 + Math.sin(angle) * 250});
    });
    return positions;
  }

  function graphLegend(nodes) {
    const root = $("graph-legend");
    root.replaceChildren();
    const kinds = [...new Set((nodes || []).map((node) => node.kind))].sort();
    kinds.forEach((kind) => {
      const item = document.createElement("span");
      item.className = "legend-item";
      const dot = document.createElement("i");
      dot.className = "legend-dot kind-" + kind;
      const label = document.createElement("span");
      label.textContent = graphKindLabel(kind);
      item.append(dot, label);
      root.append(item);
    });
  }

  function graphEdgeKey(edge) {
    const endpoints = [String(edge.source), String(edge.target)].sort();
    return endpoints.join("|") + "|" + String(edge.relation || "");
  }

  function populateGraphPathSelectors(nodes) {
    const options = (nodes || []).map((node) => ({
      value: node.id,
      label: graphKindLabel(node.kind) + " · " + String(node.label).slice(0, 72),
    }));
    [["graph-path-from", "relations.pathFrom"], ["graph-path-to", "relations.pathTo"]].forEach(([id, placeholder]) => {
      const select = $(id);
      const previous = select.value;
      select.replaceChildren();
      const empty = document.createElement("option");
      empty.value = "";
      empty.textContent = t(placeholder);
      select.append(empty);
      options.forEach((item) => {
        const option = document.createElement("option");
        option.value = item.value;
        option.textContent = item.label;
        select.append(option);
      });
      if (options.some((item) => item.value === previous)) select.value = previous;
    });
  }

  function clearGraphPath() {
    state.relationPathNodes = [];
    state.relationPathEdges = [];
  }

  function findGraphPath() {
    if (!state.relationGraph) return;
    const scoped = graphScope(state.relationGraph);
    const source = $("graph-path-from").value;
    const target = $("graph-path-to").value;
    if (!source || !target) return;

    const warning = $("relation-warning");
    const adjacency = new Map(scoped.nodes.map((node) => [node.id, []]));
    scoped.edges.forEach((edge) => {
      const key = graphEdgeKey(edge);
      adjacency.get(edge.source)?.push({next: edge.target, key});
      adjacency.get(edge.target)?.push({next: edge.source, key});
    });

    const parent = new Map([[source, null]]);
    const queue = [source];
    while (queue.length && !parent.has(target)) {
      const current = queue.shift();
      (adjacency.get(current) || []).forEach((step) => {
        if (parent.has(step.next)) return;
        parent.set(step.next, {node: current, edge: step.key});
        queue.push(step.next);
      });
    }

    if (!parent.has(target)) {
      clearGraphPath();
      warning.hidden = false;
      warning.textContent = t("relations.noPath");
      return;
    }

    const nodes = [target];
    const edges = [];
    let current = target;
    while (current !== source) {
      const step = parent.get(current);
      if (!step) break;
      edges.push(step.edge);
      current = step.node;
      nodes.push(current);
    }
    state.relationPathNodes = nodes;
    state.relationPathEdges = edges;
    renderRelations(state.relationGraph);
  }

  function populateGraphKindFilter(nodes) {
    const select = $("graph-kind-filter");
    const previous = select.value;
    const kinds = [...new Set((nodes || []).map((node) => node.kind))].sort();
    select.replaceChildren();
    const all = document.createElement("option");
    all.value = "";
    all.textContent = t("relations.allKinds");
    select.append(all);
    kinds.forEach((kind) => {
      const option = document.createElement("option");
      option.value = kind;
      option.textContent = graphKindLabel(kind);
      select.append(option);
    });
    if (kinds.includes(previous)) select.value = previous;
  }

  function graphScope(graph) {
    let nodes = [...(graph?.nodes || [])];
    let edges = [...(graph?.edges || [])];

    if ($("graph-evidence-only")?.checked) {
      const allowed = new Set(nodes.filter((node) => node.provenance !== "enrichment").map((node) => node.id));
      nodes = nodes.filter((node) => allowed.has(node.id));
      edges = edges.filter((edge) => allowed.has(edge.source) && allowed.has(edge.target));
    }

    const depthValue = $("graph-depth")?.value || "all";
    if (depthValue !== "all") {
      const maxDepth = Number(depthValue);
      const root = nodes.find((node) => node.kind === "session");
      if (root && Number.isFinite(maxDepth)) {
        const adjacency = new Map(nodes.map((node) => [node.id, new Set()]));
        edges.forEach((edge) => {
          adjacency.get(edge.source)?.add(edge.target);
          adjacency.get(edge.target)?.add(edge.source);
        });
        const distance = new Map([[root.id, 0]]);
        const queue = [root.id];
        while (queue.length) {
          const current = queue.shift();
          const currentDepth = distance.get(current) || 0;
          if (currentDepth >= maxDepth) continue;
          (adjacency.get(current) || []).forEach((next) => {
            if (distance.has(next)) return;
            distance.set(next, currentDepth + 1);
            queue.push(next);
          });
        }
        const allowed = new Set([...distance.entries()].filter(([, value]) => value <= maxDepth).map(([id]) => id));
        nodes = nodes.filter((node) => allowed.has(node.id));
        edges = edges.filter((edge) => allowed.has(edge.source) && allowed.has(edge.target));
      }
    }

    const kind = $("graph-kind-filter")?.value || "";
    if (kind) {
      const allowed = new Set(
        nodes
          .filter((node) => node.kind === kind || node.kind === "event" || node.kind === "session")
          .map((node) => node.id)
      );
      nodes = nodes.filter((node) => allowed.has(node.id));
      edges = edges.filter((edge) => allowed.has(edge.source) && allowed.has(edge.target));
    }
    return {nodes, edges};
  }

  function renderRelations(graph) {
    const svg = $("relation-graph");
    svg.replaceChildren();
    const warning = $("relation-warning");
    warning.hidden = true;
    warning.textContent = "";

    const scoped = graphScope(graph);
    const nodes = scoped.nodes;
    const allowedIds = new Set(nodes.map((node) => node.id));
    const edges = scoped.edges.filter((edge) => allowedIds.has(edge.source) && allowedIds.has(edge.target));
    const graphAnalysis = graph?.analysis || {};
    if (graphAnalysis.graph_truncated) {
      warning.hidden = false;
      warning.textContent = t("relations.truncated")
        .replace("{limit}", String(graphAnalysis.graph_node_limit || nodes.length))
        .replace("{nodes}", String(graphAnalysis.graph_nodes_returned || nodes.length));
    }
    $("relation-count").textContent = String(nodes.length);
    graphLegend(nodes);
    populateGraphPathSelectors(nodes);
    if (!nodes.length) return;
    const positions = graphPosition(nodes);
    const highlightedNodes = new Set(state.relationPathNodes || []);
    const highlightedEdges = new Set(state.relationPathEdges || []);

    edges.forEach((edge) => {
      const source = positions.get(edge.source), target = positions.get(edge.target);
      if (!source || !target) return;
      const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
      [["x1", source.x], ["y1", source.y], ["x2", target.x], ["y2", target.y]].forEach(([key, value]) => line.setAttribute(key, String(value)));
      const provenance = edge.provenance || "observed";
      const highlighted = highlightedEdges.has(graphEdgeKey(edge)) ? " path-highlight" : "";
      line.setAttribute("class", "relation-edge provenance-" + provenance + highlighted);
      const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
      title.textContent = graphRelationLabel(edge.relation) + " · " + t("provenance." + provenance);
      line.append(title);
      svg.append(line);
    });

    nodes.forEach((node) => {
      const position = positions.get(node.id);
      if (!position) return;
      const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
      const highlighted = highlightedNodes.has(node.id) ? " path-highlight" : "";
      group.setAttribute("class", "relation-node kind-" + node.kind + " provenance-" + (node.provenance || "observed") + highlighted);
      group.setAttribute("tabindex", "0");
      const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      circle.setAttribute("cx", String(position.x));
      circle.setAttribute("cy", String(position.y));
      circle.setAttribute("r", node.kind === "session" ? "16" : node.kind === "event" ? "10" : "12");
      const label = document.createElementNS("http://www.w3.org/2000/svg", "text");
      label.setAttribute("x", String(position.x + 15));
      label.setAttribute("y", String(position.y + 4));
      label.textContent = String(node.label).slice(0, 22);
      const inspect = () => {
        $("graph-node-kind").textContent = graphKindLabel(node.kind);
        $("graph-node-label").textContent = node.label;
        const provenance = node.provenance || "observed";
        const provenanceNode = $("graph-node-provenance");
        provenanceNode.className = "provenance " + provenance;
        provenanceNode.textContent = t("provenance." + provenance);
        $("graph-node-metadata").textContent = node.metadata ? pretty(node.metadata) : "";
      };
      group.addEventListener("click", inspect);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter") inspect();
      });
      group.append(circle, label);
      svg.append(group);
    });
  }

  async function expandGraphCorrelations() {
    const graph = state.relationGraph;
    if (!graph) return;
    const root = (graph.nodes || []).find((node) => node.kind === "session" && !node.metadata?.cross_session_correlation);
    if (!root) return;
    const params = new URLSearchParams({
      session_id: String(root.label),
      hours: String($("window").value),
      limit: "20",
      min_score: "0.5",
    });
    const data = await safeGet("/api/v1/correlations?" + params.toString());
    if (!data) return;

    const nodes = [...(graph.nodes || [])];
    const edges = [...(graph.edges || [])];
    const nodeIds = new Set(nodes.map((node) => node.id));
    const edgeIds = new Set(edges.map((edge) => [edge.source, edge.target, edge.relation].join("|")));
    (data.items || []).forEach((item) => {
      const nodeId = "related-session:" + String(item.session_id);
      if (!nodeIds.has(nodeId)) {
        nodes.push({
          id: nodeId,
          kind: "session",
          label: String(item.session_id),
          provenance: "derived",
          metadata: {
            cross_session_correlation: {
              method: item.method,
              score: item.score,
              strength: item.strength,
              evidence_basis: item.evidence_basis,
              attribution: false,
            },
          },
        });
        nodeIds.add(nodeId);
      }
      const edgeKey = [root.id, nodeId, "cross_session_correlation"].join("|");
      if (!edgeIds.has(edgeKey)) {
        edges.push({
          source: root.id,
          target: nodeId,
          relation: "cross_session_correlation",
          provenance: "derived",
        });
        edgeIds.add(edgeKey);
      }
    });
    state.relationGraph = {...graph, nodes, edges};
    clearGraphPath();
    populateGraphKindFilter(nodes);
    renderRelations(state.relationGraph);
  }

  async function relations(sessionId) {
    const svg = $("relation-graph");
    svg.replaceChildren();
    if (!sessionId) {
      state.relationGraph = null;
      $("relation-count").textContent = "0";
      graphLegend([]);
      return;
    }
    const graph = await safeGet("/api/v1/relations?session_id=" + encodeURIComponent(sessionId));
    if (!graph) return;
    state.relationGraph = graph;
    clearGraphPath();
    populateGraphKindFilter(graph.nodes || []);
    renderRelations(graph);
  }

  async function selectEvent(event, switchView) {
    state.selected = event;
    if (switchView) showView("investigate");
    $("event-empty").hidden = true;
    $("event-details").hidden = false;
    $("investigation-context").hidden = false;
    $("detail-title").textContent = event.event_type || "—";
    $("detail-meta").textContent =
      t("details.sensorTime") + ": " + formatDate(event.timestamp) +
      " · " + t("details.collectorReceived") + ": " + formatDate(event.collector_received_at) +
      " · " + (event.source_ip || "—") + " · " + (event.service || "—") + " · " + (event.honeypot || "—");
    $("detail-observed").textContent = pretty(event.observed);
    $("detail-enrichment").textContent = pretty(event.enrichment);
    $("detail-derived").textContent = pretty(event.derived);
    $("detail-hypotheses").textContent = pretty(event.hypotheses);
    $("detail-collector").textContent = pretty(event.collector);
    renderFeed("event-feed", state.events, state.events.length || 120);
    renderFeed("dashboard-feed", latestEvents, 12);

    const ip = event.source_ip;
    const sessionId = event.session_id;
    const [session, profile, ti, pcapData, behavioral] = await Promise.all([
      sessionId ? safeGet("/api/v1/sessions/" + encodeURIComponent(sessionId)) : Promise.resolve(null),
      ip ? safeGet("/api/v1/ips/" + encodeURIComponent(ip)) : Promise.resolve(null),
      ip ? safeGet("/api/v1/ips/" + encodeURIComponent(ip) + "/threat-intelligence") : Promise.resolve(null),
      sessionId ? safeGet("/api/v1/pcap?session_id=" + encodeURIComponent(sessionId)) : Promise.resolve(null),
      safeGet("/api/v1/analytics/events/" + encodeURIComponent(event.id)),
    ]);

    state.session = session;
    state.ipProfile = profile;
    renderIp(profile);
    renderSession(session);
    renderNetworkEvidence(session, pcapData);
    renderThreatIntelligence(ti);
    renderBehavioralAnalytics(behavioral);
    renderSessionTimeline(session);
    await relations(sessionId);
  }

  function caseStatusLabel(status) {
    return t("cases.status." + status);
  }

  function renderCaseList() {
    const root = $("case-list");
    root.replaceChildren();
    if (!state.cases.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("cases.empty");
      root.append(empty);
      return;
    }
    state.cases.forEach((item) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "case-list-item";
      if (state.selectedCase?.id === item.id) button.classList.add("selected");

      const head = document.createElement("span");
      head.className = "case-list-head";
      const title = document.createElement("strong");
      title.textContent = item.title;
      const severity = severityBadge(item.severity);
      head.append(title, severity);

      const meta = document.createElement("span");
      meta.className = "case-list-meta";
      meta.textContent = caseStatusLabel(item.status) + " · " + formatDate(item.updated_at);

      const tags = document.createElement("span");
      tags.className = "case-list-tags";
      tags.textContent = (item.tags || []).join(" · ");

      button.append(head, meta, tags);
      button.addEventListener("click", () => selectCase(item.id));
      root.append(button);
    });
  }

  function setCaseActionState() {
    const hasCase = Boolean(state.selectedCase?.id);
    $("case-add-event").disabled = !hasCase || !state.selected?.id;
    $("case-add-session").disabled = !hasCase || !state.selected?.session_id;
    $("case-report-json").disabled = !hasCase;
    $("case-report-csv").disabled = !hasCase;
    $("case-report-markdown").disabled = !hasCase;
    $("case-report-shareable").disabled = !hasCase;
    $("case-delete").disabled = !hasCase || state.selectedCase?.status !== "closed";
    $("case-note").disabled = !hasCase;
    $("case-note-form").querySelector("button").disabled = !hasCase;
  }

  function resetCaseEditor(seed = []) {
    state.selectedCase = null;
    state.caseSeed = seed;
    $("case-editor-title").textContent = t("cases.newTitle");
    $("case-title").value = "";
    $("case-status").value = "open";
    $("case-severity").value = "info";
    $("case-priority").value = "normal";
    $("case-owner").value = "";
    $("case-summary").value = "";
    $("case-conclusion").value = "";
    $("case-hypotheses").value = "";
    $("case-tags").value = "";
    if (state.selected && seed.length) {
      $("case-title").value = t("cases.seedTitle")
        .replace("{ip}", state.selected.source_ip || t("common.unknown"))
        .replace("{type}", state.selected.event_type || t("common.event"));
    }
    $("case-evidence").replaceChildren();
    $("case-notes").replaceChildren();
    $("case-history").replaceChildren();
    $("case-timeline").replaceChildren();
    $("case-evidence-count").textContent = "0";
    setCaseActionState();
    renderCaseList();
  }

  function renderCaseEvidence(items) {
    const root = $("case-evidence");
    root.replaceChildren();
    $("case-evidence-count").textContent = String(items?.length || 0);
    if (!items?.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "case-evidence-item";
      const head = document.createElement("div");
      head.className = "case-evidence-head";
      const label = document.createElement("strong");
      label.textContent = item.evidence_type + " · " + item.evidence_id;
      const availability = document.createElement("span");
      availability.className = "badge " + (item.available ? "available" : "unavailable");
      availability.textContent = item.available ? t("cases.available") : t("cases.unavailable");
      head.append(label, availability);
      card.append(head);
      if (item.summary) {
        const pre = document.createElement("pre");
        pre.textContent = pretty(item.summary);
        card.append(pre);
      }
      const meta = document.createElement("p");
      meta.className = "muted";
      meta.textContent = formatDate(item.added_at);
      card.append(meta);
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "compact danger-quiet";
      remove.textContent = t("cases.removeEvidence");
      remove.addEventListener("click", async () => {
        if (!state.selectedCase) return;
        try {
          const updated = await requestJSON(
            "/api/v1/cases/" + encodeURIComponent(state.selectedCase.id) + "/evidence/" + encodeURIComponent(item.id),
            "DELETE"
          );
          renderCaseDetail(updated);
          await loadCases();
        } catch (error) {
          console.error("AEGIS case evidence removal failed", error);
        }
      });
      card.append(remove);
      root.append(card);
    });
  }

  function renderCaseNotes(items) {
    const root = $("case-notes");
    root.replaceChildren();
    if (!items?.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    items.forEach((item) => {
      const card = document.createElement("article");
      card.className = "case-note";
      const time = document.createElement("time");
      time.textContent = formatDate(item.created_at);
      const body = document.createElement("p");
      body.textContent = item.body;
      card.append(time, body);
      root.append(card);
    });
  }

  function renderCaseHistory(items) {
    const root = $("case-history");
    root.replaceChildren();
    if (!items?.length) {
      const empty = document.createElement("p");
      empty.className = "mini-empty";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    const actionKeys = {
      created: "cases.created",
      updated: "cases.updated",
      note_added: "cases.noteAdded",
      evidence_added: "cases.evidenceAdded",
      evidence_removed: "cases.evidenceRemoved",
    };
    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "case-history-item";
      const head = document.createElement("div");
      const action = document.createElement("strong");
      action.textContent = t(actionKeys[item.action] || item.action);
      const time = document.createElement("time");
      time.textContent = formatDate(item.timestamp);
      head.append(action, time);
      const pre = document.createElement("pre");
      pre.textContent = pretty(item.detail);
      row.append(head, pre);
      root.append(row);
    });
  }

  function renderCaseDetail(item) {
    state.selectedCase = item;
    state.caseSeed = [];
    $("case-editor-title").textContent = item.title;
    $("case-title").value = item.title || "";
    $("case-status").value = item.status || "open";
    $("case-severity").value = item.severity || "info";
    $("case-priority").value = item.priority || "normal";
    $("case-owner").value = item.owner || "";
    $("case-summary").value = item.summary || "";
    $("case-conclusion").value = item.conclusion || "";
    $("case-hypotheses").value = item.hypotheses || "";
    $("case-tags").value = (item.tags || []).join(", ");
    renderCaseEvidence(item.evidence || []);
    renderCaseNotes(item.notes || []);
    renderCaseHistory(item.history || []);
    setCaseActionState();
    renderCaseList();
  }

  function renderCaseTimeline(entries) {
    const root = $("case-timeline");
    root.replaceChildren();
    if (!entries || !entries.length) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("empty.noData");
      root.append(empty);
      return;
    }
    entries.forEach((entry) => {
      const row = document.createElement("div");
      row.className = "case-history-item";
      const head = document.createElement("div");
      const kind = document.createElement("strong");
      kind.textContent = String(entry.kind || "");
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = t("cases.provenance." + String(entry.provenance || "")) || String(entry.provenance || "");
      const time = document.createElement("time");
      time.textContent = formatDate(entry.timestamp);
      head.append(kind, badge, time);
      const pre = document.createElement("pre");
      pre.textContent = pretty(entry.detail || {});
      row.append(head, pre);
      root.append(row);
    });
  }

  async function selectCase(caseId) {
    const item = await safeGet("/api/v1/cases/" + encodeURIComponent(caseId));
    if (item) renderCaseDetail(item);
    const timeline = await safeGet("/api/v1/cases/" + encodeURIComponent(caseId) + "/timeline");
    renderCaseTimeline(timeline?.entries || []);
  }



  async function exportIocs() {
    const params = new URLSearchParams();
    params.set("hours", $("window").value);
    const q = $("ioc-search")?.value.trim() || "";
    const type = $("ioc-type-filter")?.value || "";
    if (q) params.set("q", q);
    if (type) params.set("type", type);
    const response = await fetch("/api/v1/iocs/export.csv?" + params.toString(), {
      headers: apiHeaders({Accept: "text/csv"}),
    });
    if (response.status === 401) {
      showOperatorGate(true);
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "aegis-iocs.csv";
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }


  async function loadCases() {
    const params = new URLSearchParams();
    const q = $("case-search").value.trim();
    const status = $("case-status-filter").value;
    if (q) params.set("q", q);
    if (status) params.set("status", status);
    params.set("limit", "150");
    const data = await safeGet("/api/v1/cases?" + params.toString());
    if (!data) return;
    state.cases = data.items || [];
    renderCaseList();
  }

  async function saveCase(event) {
    event.preventDefault();
    const payload = {
      title: $("case-title").value,
      status: $("case-status").value,
      severity: $("case-severity").value,
      priority: $("case-priority").value,
      owner: $("case-owner").value,
      summary: $("case-summary").value,
      conclusion: $("case-conclusion").value,
      hypotheses: $("case-hypotheses").value,
      tags: $("case-tags").value,
    };
    try {
      let item;
      if (state.selectedCase?.id) {
        item = await requestJSON("/api/v1/cases/" + encodeURIComponent(state.selectedCase.id), "PATCH", payload);
      } else {
        item = await requestJSON("/api/v1/cases", "POST", payload);
        for (const evidence of state.caseSeed) {
          item = await requestJSON(
            "/api/v1/cases/" + encodeURIComponent(item.id) + "/evidence",
            "POST",
            evidence
          );
        }
      }
      renderCaseDetail(item);
      await loadCases();
    } catch (error) {
      console.error("AEGIS case save failed", error);
    }
  }

  async function addSelectedEvidence(type) {
    if (!state.selectedCase || !state.selected) return;
    const id = type === "event" ? state.selected.id : state.selected.session_id;
    if (!id) return;
    try {
      const item = await requestJSON(
        "/api/v1/cases/" + encodeURIComponent(state.selectedCase.id) + "/evidence",
        "POST",
        {type, id}
      );
      renderCaseDetail(item);
      await loadCases();
    } catch (error) {
      console.error("AEGIS case evidence link failed", error);
    }
  }

  async function addCaseNote(event) {
    event.preventDefault();
    if (!state.selectedCase) return;
    const body = $("case-note").value.trim();
    if (!body) return;
    try {
      const item = await requestJSON(
        "/api/v1/cases/" + encodeURIComponent(state.selectedCase.id) + "/notes",
        "POST",
        {body}
      );
      $("case-note").value = "";
      renderCaseDetail(item);
      await loadCases();
    } catch (error) {
      console.error("AEGIS case note failed", error);
    }
  }

  function seedCaseFromSelected() {
    if (!state.selected) return;
    const seed = [{type: "event", id: state.selected.id}];
    if (state.selected.session_id) seed.push({type: "session", id: state.selected.session_id});
    showView("cases");
    resetCaseEditor(seed);
    loadCases();
  }

  async function downloadMarkdownReport(url, filename) {
    const separator = url.includes("?") ? "&" : "?";
    const response = await fetch(
      url + separator + "lang=" + encodeURIComponent(state.lang),
      {headers: apiHeaders()}
    );
    if (response.status === 401) {
      showOperatorGate(true);
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    downloadBlob(await response.blob(), filename, "text/markdown");
  }

  async function downloadCaseReportJSON() {
    if (!state.selectedCase?.id) return;
    const report = await safeGet("/api/v1/reports/case/" + encodeURIComponent(state.selectedCase.id));
    if (report) downloadBlob(JSON.stringify(report, null, 2), "aegis-" + state.selectedCase.id + ".json", "application/json");
  }

  async function downloadCaseReportMarkdown(shareable = false) {
    if (!state.selectedCase?.id) return;
    const id = state.selectedCase.id;
    await downloadMarkdownReport(
      "/api/v1/reports/case/" + encodeURIComponent(id) + (shareable ? ".md?profile=shareable" : ".md"),
      "aegis-" + id + (shareable ? "-shareable.md" : ".md")
    );
  }

  async function downloadCaseReportCSV() {
    if (!state.selectedCase?.id) return;
    const response = await fetch(
      "/api/v1/reports/case/" + encodeURIComponent(state.selectedCase.id) + ".csv",
      {headers: apiHeaders()}
    );
    if (response.status === 401) {
      showOperatorGate(true);
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    downloadBlob(await response.blob(), "aegis-" + state.selectedCase.id + ".csv", "text/csv");
  }

  async function deleteSelectedCase() {
    if (!state.selectedCase?.id || state.selectedCase.status !== "closed") return;
    if (!window.confirm(t("cases.deleteConfirm"))) return;
    const caseId = state.selectedCase.id;
    try {
      await requestJSON("/api/v1/cases/" + encodeURIComponent(caseId), "DELETE");
      resetCaseEditor([]);
      await loadCases();
    } catch (error) {
      console.error("AEGIS case deletion failed", error);
    }
  }

  function downloadBlob(content, filename, type) {
    const blob = content instanceof Blob ? content : new Blob([content], {type});
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  async function downloadReportJSON() {
    if (!state.selected?.session_id) return;
    const report = await safeGet("/api/v1/reports/session/" + encodeURIComponent(state.selected.session_id));
    if (report) downloadBlob(JSON.stringify(report, null, 2), "aegis-" + state.selected.session_id + ".json", "application/json");
  }

  async function downloadReportMarkdown() {
    if (!state.selected?.session_id) return;
    const id = state.selected.session_id;
    await downloadMarkdownReport(
      "/api/v1/reports/session/" + encodeURIComponent(id) + ".md",
      "aegis-" + id + ".md"
    );
  }

  async function downloadReportCSV() {
    if (!state.selected?.session_id) return;
    const response = await fetch(
      "/api/v1/reports/session/" + encodeURIComponent(state.selected.session_id) + ".csv",
      {headers: apiHeaders()}
    );
    if (response.status === 401) {
      showOperatorGate(true);
      return;
    }
    if (!response.ok) throw new Error("HTTP " + response.status);
    downloadBlob(await response.blob(), "aegis-" + state.selected.session_id + ".csv", "text/csv");
  }

  function exportStats() {
    if (!state.dashboard) return;
    downloadBlob(JSON.stringify(state.dashboard, null, 2), "aegis-dashboard-stats.json", "application/json");
  }

  function showRefreshStatus(key) {
    const status = $("console-refresh-status");
    if (status.dataset.i18n === key) return;
    if (key) status.dataset.i18n = key;
    else delete status.dataset.i18n;
    status.textContent = key ? t(key) : "";
  }

  async function refresh({poll = false} = {}) {
    if (!$("operator-gate").hidden) return;
    const view = document.querySelector("[data-view].active")?.dataset.view;
    const loadDashboard = !poll || view === "dashboard" || view === "quality";
    const preserveHistory = showingOlderEvents || state.eventsLoadingOlder;
    if (poll && (activeRefresh || (!loadDashboard && (view !== "investigate" || preserveHistory)))) return;
    if (!poll) {
      activeRefresh?.abort();
      olderPageRequest?.abort();
      showRefreshStatus("refresh.loading");
    }
    const request = new AbortController();
    activeRefresh = request;
    const options = {signal: request.signal};
    const dashboardParams = currentParams();
    const eventsParams = feedParams();
    try {
      const [dashboard, events] = await Promise.all([
        loadDashboard ? getJSON("/api/v1/dashboard?" + dashboardParams.toString(), options) : null,
        getJSON("/api/v1/events?" + eventsParams.toString(), options),
      ]);
      if (request.signal.aborted || dashboardParams.toString() !== currentParams().toString()) return;
      latestEvents = events.items || [];
      const investigationHasFocus = $("event-feed").contains(document.activeElement);
      if (!poll || (!showingOlderEvents && !state.eventsLoadingOlder && !investigationHasFocus)) {
        state.events = latestEvents;
        state.eventsCursor = events.next_cursor || null;
        state.eventsHasMore = events.has_more === true;
        showingOlderEvents = false;
        renderEventPagination();
        renderFeed("event-feed", state.events);
      }
      if (!poll || !$("dashboard-feed").contains(document.activeElement)) {
        renderFeed("dashboard-feed", latestEvents, 12);
      }
      if (dashboard) renderDashboard(dashboard);
      showRefreshStatus("");
      // Initial/manual refresh always loads the map; the 5 s poll keeps it live unless paused.
      if (view === "dashboard" && (!poll || state.mapLive)) await loadGeoMap(dashboardParams, {poll});
    } catch (error) {
      if (!request.signal.aborted) {
        showRefreshStatus("refresh.failed");
        console.error("AEGIS refresh failed", error);
      }
    } finally {
      if (activeRefresh === request) activeRefresh = null;
    }
  }

  function renderDashboard(dashboard) {
    state.dashboard = dashboard;
    $("kpi-events").textContent = String(dashboard.totals.events);
    $("empty-guide").hidden = Number(dashboard.totals.events) > 0;
    $("kpi-ips").textContent = String(dashboard.totals.unique_source_ip);
    $("kpi-sessions").textContent = String(dashboard.totals.sessions);
    $("kpi-critical").textContent = String(dashboard.totals.critical);
    const quality = dashboard.data_quality || {};
    $("quality-lossy").textContent = String(quality.events_with_lossy_normalization || 0);
    $("quality-truncated").textContent = String(quality.events_with_truncation || 0);
    $("quality-sensor-truncated").textContent = String(quality.events_with_sensor_truncation || 0);
    $("quality-sensor-rejected").textContent = String(quality.events_with_sensor_rejection || 0);
    $("quality-redacted").textContent = String(quality.events_with_credential_redaction || 0);
    $("quality-dropped-keys").textContent = String(quality.dropped_keys || 0);
    renderQualityVerdict(quality);
    const analyticsWarning = $("analytics-warning");
    analyticsWarning.hidden = !dashboard.analysis?.truncated;
    if (dashboard.analysis?.truncated) {
      analyticsWarning.textContent = t("analytics.truncated").replace("{limit}", String(dashboard.analysis.event_limit));
    }
    timeline("timeline", dashboard.timeline);
    timeline("unique-ip-timeline", dashboard.unique_source_ip_timeline);
    heat(dashboard.heatmap);
    renderChartTables();
    bars("chart-source-ip", dashboard.source_ip, {search: true});
    bars("chart-event-type", dashboard.event_type, {filterKey: "event_type"});
    bars("chart-severity", dashboard.severity, {filterKey: "severity"});
    bars("chart-country", dashboard.country, {filterKey: "country"});
    bars("chart-asn", dashboard.asn, {filterKey: "asn"});
    bars("chart-port", dashboard.destination_port, {filterKey: "destination_port"});
    bars("chart-protocol", dashboard.protocol, {filterKey: "protocol"});
    bars("chart-honeypot", dashboard.honeypot, {filterKey: "honeypot"});
    bars("chart-service", dashboard.service, {filterKey: "service"});
    bars("chart-credentials", dashboard.credentials, {search: true});
    bars("chart-credential-secrets", dashboard.credential_secret_fingerprints, {search: true});
    bars("chart-commands", dashboard.commands, {search: true});
    bars("chart-payloads", dashboard.payloads, {search: true});
    bars("chart-ids", dashboard.ids_alerts, {search: true});
    bars("chart-ioc", dashboard.iocs, {search: true});
    bars("chart-mitre", dashboard.mitre, {search: true});
    bars("chart-cve", dashboard.cves, {search: true});
  }

  document.querySelectorAll("[data-view-target]").forEach((button) => {
    button.addEventListener("click", () => {
      showView(button.dataset.viewTarget);
      if (button.dataset.viewTarget === "dashboard") {
        refresh({poll: true});
        loadGeoMap();
      }
      if (button.dataset.viewTarget === "investigate" || button.dataset.viewTarget === "quality") refresh({poll: true});
      if (button.dataset.viewTarget === "cases") loadCases();
      if (button.dataset.viewTarget === "alerts") loadAlerts();
      if (button.dataset.viewTarget === "iocs") loadIocs();
      if (button.dataset.viewTarget === "audit") loadAudit();
      if (button.dataset.viewTarget === "health") loadHealth();
      if (button.dataset.viewTarget === "data") loadData();
      if (button.dataset.viewTarget === "lab") { simStatus(); loadLab(); }
      if (button.dataset.viewTarget === "settings") loadSettings();
      if (button.dataset.viewTarget === "guide") loadGuide();
    });
  });

  document.querySelectorAll("[data-filter]").forEach((select) => {
    select.addEventListener("change", () => {
      state.filters[select.dataset.filter] = select.value;
      updateFilterCount();
      refresh();
    });
  });

  $("reset-filters").addEventListener("click", () => {
    state.filters = {};
    document.querySelectorAll("[data-filter]").forEach((select) => { select.value = ""; });
    $("global-search").value = "";
    updateFilterCount();
    refresh();
  });

  $("operator-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const candidate = $("operator-key").value.trim();
    state.operatorKey = candidate;
    if (candidate) sessionStorage.setItem("aegis-operator-key", candidate);
    else sessionStorage.removeItem("aegis-operator-key");
    try {
      const status = await getJSON("/api/v1/operator/status");
      if (status.authenticated) {
        hideOperatorGate();
        renderOperatorIdentity(status);
        await loadFilterOptions();
        await loadEnrichmentStatus();
        await loadOperationsStatus();
        await refresh();
      } else {
        showOperatorGate(true);
      }
    } catch {
      showOperatorGate(true);
    }
  });

  $("operator-lock").addEventListener("click", () => {
    state.operatorKey = "";
    sessionStorage.removeItem("aegis-operator-key");
    showOperatorGate(false);
  });

  $("operator-gate").addEventListener("keydown", (event) => {
    if (event.key !== "Tab") return;
    const first = $("operator-key");
    const last = $("operator-gate").querySelector("[data-lang-toggle]");
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  async function toggleLanguage() {
    state.lang = state.lang === "it" ? "en" : "it";
    localStorage.setItem("aegis-lang", state.lang);
    i18n();
    window.dispatchEvent(new Event("aegis:language"));
    renderChartTables();
    if (!$("operator-gate").hidden) return;
    renderOperatorIdentity(lastOperatorStatus);
    renderCaseList();
    renderAlertList();
    renderIocList();
    renderAuditList();
    if (state.selectedIoc) renderIocDetail(state.selectedIoc);
    if (state.selectedAlert) renderAlertDetail(state.selectedAlert);
    if (state.selectedCase) renderCaseDetail(state.selectedCase);
    if (state.selected) await selectEvent(state.selected, false);
  }

  document.querySelectorAll("[data-lang-toggle]").forEach((button) => {
    button.addEventListener("click", toggleLanguage);
  });

  $("window").addEventListener("change", async () => {
    await loadFilterOptions();
    refresh();
    if (document.querySelector('[data-view="iocs"]')?.classList.contains("active")) loadIocs();
  });

  // Data scope selector (real / real + simulated / simulated only): restore the per-viewer choice.
  // Simulation rows carry derived.data_mode=simulation and are excluded from analytics by default.
  try {
    const stored = localStorage.getItem("aegis-data-scope");
    const legacy = localStorage.getItem("aegis-include-sim");
    const initial = stored || (legacy === "true" ? "all" : legacy === "false" ? "real" : null);
    if (initial) $("data-scope").value = initial;
    else {
      // First visit: if a simulation is loaded and no real telemetry exists yet, show it (still clearly
      // labelled). Never overrides an explicit choice.
      getJSON("/api/v1/simulation").then((st) => {
        if (st && st.loaded && st.real_events === 0) { $("data-scope").value = "all"; updateSimBanner(); refresh(); }
      }).catch(() => {});
    }
  } catch { /* storage unavailable */ }
  $("data-scope").addEventListener("change", (event) => {
    try { localStorage.setItem("aegis-data-scope", event.target.value); } catch { /* ignore */ }
    updateSimBanner();
    refresh();
  });
  // The global filters are collapsed by default; the badge on the button shows how many are active.
  $("filters-toggle").addEventListener("click", () => {
    const bar = $("filterbar");
    bar.hidden = !bar.hidden;
    $("filters-toggle").setAttribute("aria-expanded", String(!bar.hidden));
  });

  // Dashboard control bar: ingestion status + one consistent set of buttons (Start / Pause / Remove simulation).
  // Pause/Start act on sensor ingestion AND on the synthetic stream, so the same button names always apply.
  const ctlMsg = (text, bad) => { const n = $("ctl-msg"); n.textContent = text || ""; n.className = "ctl-msg" + (bad ? " is-error" : ""); };
  let ctlBusy = false;
  const updateSimBanner = async () => {
    try {
      const [data, sim] = await Promise.all([getJSON("/api/v1/data/status"), getJSON("/api/v1/simulation")]);
      if (!data) throw new Error("status");
      const paused = Boolean(data.ingest && data.ingest.paused);
      const loaded = Boolean(sim && sim.loaded);
      const pill = $("ctl-state");
      pill.className = "status-pill state-" + (paused ? "degraded" : "ok");
      pill.textContent = t(paused ? "ctl.paused" : "ctl.running");
      $("ctl-start").disabled = ctlBusy || !paused;
      $("ctl-pause").disabled = ctlBusy || paused;
      const info = $("ctl-sim");
      info.hidden = !loaded;
      if (loaded) info.textContent = t("ctl.simInfo").replace("{n}", sim.events);
      const sub = $("kpi-events-sim");
      const showSub = loaded && dataScope() !== "real";
      sub.hidden = !showSub;
      if (showSub) sub.textContent = t("sim.kpiSim").replace("{n}", sim.events);
    } catch { $("ctl-state").textContent = t("ctl.unavailable"); }
  };
  const ctlAct = async (work, okKey) => {
    if (ctlBusy) return;
    ctlBusy = true; ctlMsg(t("data.busy"));
    try { await work(); ctlMsg(t(okKey)); } catch (error) { ctlMsg(t("ctl.error").replace("{detail}", String((error && error.message) || error)), true); }
    ctlBusy = false;
    await updateSimBanner();
    refresh();
  };
  const setIngest = async (paused) => {
    await requestJSON("/api/v1/data/ingest", "POST", {paused});
    const sim = await getJSON("/api/v1/simulation");
    if (sim && sim.loaded && Boolean(sim.paused) !== paused) await requestJSON("/api/v1/simulation/" + (paused ? "pause" : "resume"), "POST", {});
  };
  $("ctl-start").addEventListener("click", () => ctlAct(() => setIngest(false), "ctl.running"));
  $("ctl-pause").addEventListener("click", () => ctlAct(() => setIngest(true), "ctl.paused"));
  window.setInterval(() => { if (!document.hidden && $("operator-gate").hidden) updateSimBanner(); }, 5000);
  updateSimBanner();
  window.addEventListener("aegis:unlocked", updateSimBanner);

  // Simulation manager: load/regenerate/remove ONLY simulation data (operator-gated server side).
  const simStatus = async () => {
    const box = $("sim-status");
    try {
      const st = await getJSON("/api/v1/simulation");
      box.textContent = st.loaded
        ? t("sim.status").replace("{events}", st.events).replace("{sessions}", st.sessions)
          .replace("{alerts}", st.alerts).replace("{cases}", st.cases).replace("{real}", st.real_events)
        : t("sim.empty");
    } catch { box.textContent = t("sim.error"); }
  };
  const simAct = async (method, payload) => {
    try {
      await requestJSON("/api/v1/simulation", method, payload);
      $("sim-status").textContent = t("sim.done");
      await simStatus();
      refresh();
    } catch { $("sim-status").textContent = t("sim.error"); }
  };
  $("sim-load").addEventListener("click", () => simAct("POST", {state: $("sim-state").value}));
  $("sim-remove").addEventListener("click", () => simAct("DELETE"));
  // Real-time simulation: a few fresh synthetic events every 5 s while enabled (browser-driven).
  let simLiveTimer = null;
  const setLive = (on) => {
    $("sim-live-start").disabled = on;
    $("sim-live-stop").disabled = !on;
    if (!on) { clearInterval(simLiveTimer); simLiveTimer = null; }
  };
  $("sim-live-stop").addEventListener("click", () => setLive(false));
  $("sim-live-start").addEventListener("click", () => {
    setLive(false);
    setLive(true);
    if (dataScope() === "real") { $("data-scope").value = "all"; updateSimBanner(); }
    const step = async () => {
      try {
        const res = await requestJSON("/api/v1/simulation/tick", "POST", {count: 8});
        if (res && res.capped) setLive(false);
        refresh();
      } catch { setLive(false); $("sim-status").textContent = t("sim.error"); }
    };
    step();
    simLiveTimer = setInterval(step, 5000);
  });

  let searchTimer;
  $("global-search").addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(refresh, 250);
  });

  $("graph-kind-filter").addEventListener("change", () => {
    clearGraphPath();
    if (state.relationGraph) renderRelations(state.relationGraph);
  });
  $("graph-depth").addEventListener("change", () => {
    clearGraphPath();
    if (state.relationGraph) renderRelations(state.relationGraph);
  });
  $("graph-evidence-only").addEventListener("change", () => {
    clearGraphPath();
    if (state.relationGraph) renderRelations(state.relationGraph);
  });
  $("graph-expand").addEventListener("click", () => expandGraphCorrelations().catch((error) => console.error("Graph expansion failed", error)));
  $("graph-find-path").addEventListener("click", findGraphPath);
  $("ioc-type-filter").addEventListener("change", loadIocs);
  $("ioc-export").addEventListener("click", () => exportIocs().catch((error) => console.error("IOC export failed", error)));
  let iocSearchTimer;
  $("ioc-search").addEventListener("input", () => {
    clearTimeout(iocSearchTimer);
    iocSearchTimer = setTimeout(loadIocs, 250);
  });
  $("event-load-older").addEventListener("click", loadOlderEvents);
  $("alert-status-filter").addEventListener("change", loadAlerts);
  $("alert-severity-filter").addEventListener("change", loadAlerts);
  $("alert-save").addEventListener("click", saveAlert);
  $("case-from-alert").addEventListener("click", seedCaseFromAlert);
  $("alert-note-form").addEventListener("submit", addAlertNote);
  $("case-from-event").addEventListener("click", seedCaseFromSelected);
  $("case-new").addEventListener("click", () => resetCaseEditor([]));
  $("case-form").addEventListener("submit", saveCase);
  $("case-add-event").addEventListener("click", () => addSelectedEvidence("event"));
  $("case-add-session").addEventListener("click", () => addSelectedEvidence("session"));
  $("case-note-form").addEventListener("submit", addCaseNote);
  $("case-report-json").addEventListener("click", downloadCaseReportJSON);
  $("case-report-csv").addEventListener("click", downloadCaseReportCSV);
  $("case-report-markdown").addEventListener("click", () => downloadCaseReportMarkdown());
  $("case-report-shareable").addEventListener("click", () => downloadCaseReportMarkdown(true));
  $("case-delete").addEventListener("click", deleteSelectedCase);
  $("case-status-filter").addEventListener("change", loadCases);
  let caseSearchTimer;
  $("case-search").addEventListener("input", () => {
    clearTimeout(caseSearchTimer);
    caseSearchTimer = setTimeout(loadCases, 250);
  });

  let auditSearchTimer;
  ["audit-filter-operator", "audit-filter-action", "audit-filter-target-type", "audit-filter-target-id"].forEach((id) => {
    $(id).addEventListener("input", () => {
      clearTimeout(auditSearchTimer);
      auditSearchTimer = setTimeout(loadAudit, 250);
    });
  });
  $("audit-reset").addEventListener("click", () => {
    ["audit-filter-operator", "audit-filter-action", "audit-filter-target-type", "audit-filter-target-id"].forEach((id) => { $(id).value = ""; });
    loadAudit();
  });

  $("open-relations").addEventListener("click", () => {
    showView("relations");
    if (state.selected?.session_id) relations(state.selected.session_id);
  });
  $("report-json").addEventListener("click", downloadReportJSON);
  $("report-csv").addEventListener("click", downloadReportCSV);
  $("report-markdown").addEventListener("click", downloadReportMarkdown);
  $("export-stats").addEventListener("click", exportStats);
  const redrawTimelines = () => {
    if (!state.dashboard) return;
    timeline("timeline", state.dashboard.timeline);
    timeline("unique-ip-timeline", state.dashboard.unique_source_ip_timeline);
  };
  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(redrawTimelines, 150);
  });
  $("analytics-fold")?.addEventListener("toggle", redrawTimelines);

  // First access opened by the installer: "#setup=<one-time token>" (a URL fragment is never sent to a server).
  // The token is removed from the address bar at once and exchanged for the operator key, which is then kept in
  // sessionStorage exactly like a typed key. A wrong/expired token simply falls back to the normal key prompt.
  async function redeemSetupToken() {
    const match = /(?:^|[#&])setup=([A-Za-z0-9_-]{20,128})/.exec(window.location.hash || "");
    if (!match) return;
    history.replaceState(null, "", window.location.pathname + window.location.search);
    try {
      const response = await fetch("/api/v1/operator/setup", {
        method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token: match[1]}),
      });
      if (!response.ok) return;
      const body = await response.json();
      if (body && body.operator_key) {
        state.operatorKey = body.operator_key;
        sessionStorage.setItem("aegis-operator-key", body.operator_key);
      }
    } catch { /* fall back to the key prompt */ }
  }

  async function bootstrap() {
    i18n();
    initMap();
    initData();
    initLive();
    initLab();
    initSettings();
    initGuide();
    updateFilterCount();
    resetCaseEditor([]);
    await redeemSetupToken();
    try {
      const status = await getJSON("/api/v1/operator/status");
      if (status.required && !status.authenticated) {
        showOperatorGate(Boolean(state.operatorKey));
        return;
      }
      hideOperatorGate();
      renderOperatorIdentity(status);
      await loadFilterOptions();
      await loadEnrichmentStatus();
      await loadOperationsStatus();
      await refresh();
    } catch (error) {
      console.error("AEGIS bootstrap failed", error);
      showOperatorGate(Boolean(state.operatorKey));
    }
  }

  bootstrap();
  window.setInterval(() => {
    if (!document.hidden) return refresh({poll: true});
  }, 5000);
  window.setInterval(() => {
    if (!document.hidden && $("operator-gate").hidden) loadOperationsStatus();
  }, 30000);
