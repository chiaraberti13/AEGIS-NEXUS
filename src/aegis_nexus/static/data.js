"use strict";

// "Data & control" view: ingestion start/stop, simulation start/stop, archive export/import and full reset.
// Leaf module (imports only core.js); the orchestration refresh is injected by app.js through setDataChanged().
import { $, t, state, apiHeaders, getJSON, requestJSON, fact } from "./core.js";

let onChanged = () => {};
let verified = null; // {name, size, lastModified} of the file that passed the dry-run check
let busy = false;

export function setDataChanged(fn) { onChanged = typeof fn === "function" ? fn : () => {}; }

const fmt = (template, values) => Object.entries(values).reduce((s, [k, v]) => s.replace("{" + k + "}", String(v)), template);
const bytes = (n) => {
  let v = Number(n) || 0, i = 0;
  const units = ["B", "KB", "MB", "GB"];
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return (i === 0 ? String(v) : v.toFixed(1)) + " " + units[i];
};

function message(text, kind = "") {
  const node = $("data-message");
  node.textContent = text;
  node.className = "data-message" + (kind ? " is-" + kind : "");
}

function errorText(error) {
  const raw = String((error && error.message) || error || "");
  const code = (raw.match(/·\s*([a-z_]+)/) || [])[1] || raw;
  const key = "data.err." + code;
  const known = t(key);
  return fmt(t("data.error"), {detail: known === key ? raw : known});
}

async function guarded(action) {
  if (busy) return;
  busy = true;
  message(t("data.busy"));
  document.querySelectorAll('[data-view="data"] button').forEach((b) => { b.disabled = true; });
  try { await action(); } catch (error) { message(errorText(error), "error"); } finally {
    busy = false;
    document.querySelectorAll('[data-view="data"] button').forEach((b) => { b.disabled = false; });
    syncConfirm();
  }
}

export async function loadData() {
  let status;
  try { status = await getJSON("/api/v1/data/status"); } catch (error) { message(errorText(error), "error"); return; }
  const paused = Boolean(status.ingest && status.ingest.paused);
  const pill = $("data-ingest-state");
  pill.className = "status-pill state-" + (paused ? "degraded" : "ok");
  pill.textContent = t(paused ? "data.ingest.paused" : "data.ingest.running");
  const sim = status.simulation || {};
  $("data-sim-status").textContent = sim.loaded
    ? fmt(t("data.sim.status"), {events: sim.events, alerts: sim.alerts, cases: sim.cases}) : t("data.sim.none");
  const db = status.database || {};
  const box = $("data-db");
  box.replaceChildren();
  fact(box, t("data.db.events"), db.events);
  fact(box, t("data.db.sessions"), db.sessions);
  fact(box, t("data.db.alerts"), db.alerts);
  fact(box, t("data.db.cases"), db.cases);
  fact(box, t("data.db.size"), bytes(db.size_bytes));
  state.dataImportMax = status.import_max_bytes;
  setLabels();
  syncConfirm();
}

function setLabels() {
  $("data-import-confirm-label").textContent = fmt(t("data.import.confirm"), {word: state.lang === "it" ? "RIPRISTINA" : "RESTORE"});
  $("data-reset-confirm-label").textContent = fmt(t("data.reset.confirm"), {word: state.lang === "it" ? "AZZERA" : "RESET"});
}

const importWord = () => (state.lang === "it" ? "RIPRISTINA" : "RESTORE");
const resetWord = () => (state.lang === "it" ? "AZZERA" : "RESET");

function syncConfirm() {
  if (busy) return;
  $("data-import-run").disabled = !(verified && $("data-import-confirm").value.trim().toUpperCase() === importWord());
  $("data-reset-run").disabled = $("data-reset-confirm").value.trim().toUpperCase() !== resetWord();
}

async function uploadFile(url, file) {
  const response = await fetch(url, {
    method: "POST", headers: apiHeaders({"Content-Type": "application/octet-stream"}), body: file,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    const report = body.report || {};
    throw new Error("HTTP " + response.status + " · " + (body.error || report.error || ""));
  }
  return body;
}

async function exportArchive() {
  const response = await fetch("/api/v1/data/export", {headers: apiHeaders()});
  if (!response.ok) throw new Error("HTTP " + response.status);
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") || "";
  const name = (disposition.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i) || [])[1] || "aegis-archive.db";
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  message(fmt(t("data.export.done"), {name, sha: (response.headers.get("X-Aegis-Archive-SHA256") || "").slice(0, 16) + "…"}), "ok");
}

export function initData() {
  $("data-ingest-start").addEventListener("click", () => guarded(async () => {
    await requestJSON("/api/v1/data/ingest", "POST", {paused: false});
    await loadData(); message(t("data.ingest.running"), "ok");
  }));
  $("data-ingest-stop").addEventListener("click", () => guarded(async () => {
    await requestJSON("/api/v1/data/ingest", "POST", {paused: true});
    await loadData(); message(t("data.ingest.paused"), "ok");
  }));
  $("data-sim-start").addEventListener("click", () => guarded(async () => {
    await requestJSON("/api/v1/simulation", "POST", {state: "normal"});
    $("include-simulation").checked = true;
    await loadData(); onChanged(); message(t("data.sim.start"), "ok");
  }));
  $("data-sim-stop").addEventListener("click", () => guarded(async () => {
    await requestJSON("/api/v1/simulation", "DELETE");
    await loadData(); onChanged(); message(t("data.sim.stop"), "ok");
  }));
  $("data-export").addEventListener("click", () => guarded(exportArchive));
  $("data-import-file").addEventListener("change", () => { verified = null; syncConfirm(); });
  $("data-import-confirm").addEventListener("input", syncConfirm);
  $("data-reset-confirm").addEventListener("input", syncConfirm);
  $("data-import-check").addEventListener("click", () => guarded(async () => {
    const file = $("data-import-file").files[0];
    if (!file) { message(t("data.import.pick"), "error"); return; }
    const result = await uploadFile("/api/v1/data/import?dry_run=1", file);
    verified = {name: file.name, size: file.size};
    const r = result.report || {};
    message(fmt(t("data.import.verified"), {events: r.events, schema: r.schema_version}), "ok");
  }));
  $("data-import-run").addEventListener("click", () => guarded(async () => {
    const file = $("data-import-file").files[0];
    if (!file || !verified) { message(t("data.import.pick"), "error"); return; }
    const result = await uploadFile("/api/v1/data/import?confirm=" + encodeURIComponent($("data-import-confirm").value.trim()), file);
    verified = null;
    $("data-import-confirm").value = "";
    message(fmt(t("data.import.done"), {events: result.restored_events, backup: result.safety_backup}), "ok");
    await loadData(); onChanged();
  }));
  $("data-reset-run").addEventListener("click", () => guarded(async () => {
    const result = await requestJSON("/api/v1/data/reset", "POST", {
      confirm: $("data-reset-confirm").value.trim(), backup_first: $("data-reset-backup").checked,
    });
    $("data-reset-confirm").value = "";
    message(fmt(t("data.reset.done"), {backup: result.safety_backup || "—"}), "ok");
    await loadData(); onChanged();
  }));
  setLabels();
}
