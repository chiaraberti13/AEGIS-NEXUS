"use strict";

// "Tests & demo" page: real local test traffic, one-click demo and the list of who contacted the decoys.
// Leaf module (imports only core.js). Simulation controls stay in app.js (they share the dashboard refresh).
import { $, t, getJSON, requestJSON, formatDate } from "./core.js";

let repeatTimer = null;

const fmt = (template, values) => Object.entries(values).reduce((s, [k, v]) => s.replace("{" + k + "}", String(v)), template);

function message(id, text, kind = "") {
  const node = $(id);
  node.textContent = text;
  node.className = "data-message" + (kind ? " is-" + kind : "");
}

function errorText(error) {
  const raw = String((error && error.message) || error || "");
  const code = (raw.match(/·\s*([a-z_]+)/) || [])[1] || raw;
  const key = "lab.err." + code;
  const known = t(key);
  return fmt(t("data.error"), {detail: known === key ? raw : known});
}

function isPrivate(ip) {
  const v4 = ip.match(/^(\d+)\.(\d+)\./);
  if (v4) {
    const a = Number(v4[1]), b = Number(v4[2]);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  return ip === "::1" || /^f[cd]/i.test(ip) || /^fe80:/i.test(ip);
}

export async function loadSources() {
  const body = $("lab-sources-body");
  let data;
  try { data = await getJSON("/api/v1/events?limit=500"); } catch { data = null; }
  const items = (data && data.items) || [];
  const seen = new Map();
  for (const event of items) {
    const ip = String((event.observed || {}).source_ip || event.source_ip || "");
    if (!ip) continue;
    const row = seen.get(ip) || {n: 0, last: "", geo: false, services: new Set()};
    row.n += 1;
    row.last = String(event.timestamp || "") > row.last ? String(event.timestamp || "") : row.last;
    row.geo = row.geo || Boolean((((event.enrichment || {}).geo) || {}).data);
    row.services.add(String((event.observed || {}).service || "?"));
    seen.set(ip, row);
  }
  body.replaceChildren();
  $("lab-sources-empty").hidden = seen.size > 0;
  $("lab-sources-table").hidden = seen.size === 0;
  [...seen.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 50).forEach(([ip, row]) => {
    const tr = document.createElement("tr");
    const where = row.geo ? t("lab.src.placed") : (isPrivate(ip) ? t("lab.src.private") : t("lab.src.nopos"));
    [ip, String(row.n), formatDate(row.last), [...row.services].join(", "), where].forEach((text) => {
      const td = document.createElement("td");
      td.textContent = text;
      tr.append(td);
    });
    body.append(tr);
  });
}

async function runTest() {
  try {
    const status = await getJSON("/api/v1/data/status");
    if (status && status.ingest && status.ingest.paused) { message("lab-test-msg", t("lab.test.paused"), "error"); return; }
    const result = await requestJSON("/api/v1/lab/test", "POST", {});
    message("lab-test-msg", fmt(t("lab.test.ok"), {n: result.sent}), "ok");
  } catch (error) {
    message("lab-test-msg", errorText(error), "error");
    stopRepeat();
    return;
  }
  setTimeout(loadSources, 1500);
}

function stopRepeat() {
  clearInterval(repeatTimer);
  repeatTimer = null;
  $("lab-test-start").disabled = false;
  $("lab-test-stop").disabled = true;
}

export function loadLab() { return loadSources(); }

export function initLab() {
  $("lab-test-once").addEventListener("click", () => runTest());
  const startRepeat = () => {
    clearInterval(repeatTimer);
    $("lab-test-start").disabled = true;
    $("lab-test-stop").disabled = false;
    runTest();
    repeatTimer = setInterval(runTest, Math.max(2, Number($("lab-test-every").value) || 5) * 1000);
  };
  $("lab-test-start").addEventListener("click", startRepeat);
  $("lab-test-stop").addEventListener("click", () => { stopRepeat(); message("lab-test-msg", t("lab.test.stopped"), "ok"); });
  $("lab-test-every").addEventListener("change", () => {
    if (repeatTimer) startRepeat();
  });
  $("lab-sources-refresh").addEventListener("click", loadSources);
  $("lab-demo-stop").addEventListener("click", async () => {
    try {
      await requestJSON("/api/v1/simulation", "DELETE");
      message("lab-demo-msg", t("lab.demo.stopped"), "ok");
    } catch (error) { message("lab-demo-msg", errorText(error), "error"); }
  });
  $("lab-demo").addEventListener("click", async () => {
    try {
      await requestJSON("/api/v1/simulation", "POST", {state: "incident"});
      const scope = $("data-scope");
      scope.value = "all";
      try { localStorage.setItem("aegis-data-scope", "all"); } catch { /* ignore */ }
      scope.dispatchEvent(new Event("change"));
      message("lab-demo-msg", t("lab.demo.done"), "ok");
      document.querySelector('.nav-item[data-view-target="dashboard"]')?.click();
    } catch (error) { message("lab-demo-msg", errorText(error), "error"); }
  });
}
