"use strict";

// Real capture, folded into the dashboard ingestion strip: asks the host agent to expose / hide the decoys. The console never touches
// Docker or the firewall itself; it only files a request for one of three fixed actions (see control_queue.py).
import { $, t, state, getJSON, requestJSON } from "./core.js";

let timer = null;
let agentOnline = false;
let lastShownResult = null;
let firstRender = true;
const SERVER_WORD = "EXPOSE";
const localWord = () => (state.lang === "it" ? "ESPONI" : "EXPOSE");

function message(text, kind = "") {
  const node = $("live-msg");
  node.textContent = text;
  node.className = "data-message" + (kind ? " is-" + kind : "");
  syncPanel();
}

// The details panel under the strip stays collapsed (one line) so it never pushes the dashboard down; it opens by itself
// only when the user must act or read something: typed confirmation, a failed request, or a missing host agent.
function openPanel() { $("live-panel").open = true; }
function syncPanel() {
  if (!$("live-confirm-field").hidden) openPanel();
}

function actionName(action) { return t("live.action." + action); }

function render(status) {
  const agent = status.agent || {};
  const exposure = status.exposure || {};
  const request = status.request;
  const wasOnline = agentOnline;
  agentOnline = Boolean(agent.online);
  if (!agentOnline && (firstRender || wasOnline)) openPanel();  // once per change, so closing it by hand sticks
  $("live-install").hidden = agentOnline;
  $("live-agent").textContent = agent.online ? t("live.agent.online") : (agent.seen ? t("live.agent.offline") : t("live.agent.missing"));
  const badge = $("live-badge");
  if (exposure.exposed === true) { badge.textContent = t("live.state.exposed"); badge.className = "badge live-exposed"; }
  else if (exposure.exposed === false) { badge.textContent = t("live.state.local"); badge.className = "badge"; }
  else { badge.textContent = t("live.state.unknown"); badge.className = "badge"; }
  // One control at a time in the strip: "Start real capture" while local, "Stop real capture" while exposed.
  $("live-enable").hidden = exposure.exposed === true;
  $("live-disable").hidden = exposure.exposed !== true;
  const busy = Boolean(request);
  const usable = agentOnline && !busy;
  ["live-check", "live-enable", "live-disable"].forEach((id) => { $(id).disabled = !usable; });
  if (busy) message(t("live.running").replace("{action}", actionName(request.action)), "");
  const result = status.last_result;
  const out = $("live-output");
  if (result && !busy && firstRender && result.ok) {
    lastShownResult = result.id;  // an old successful outcome from an earlier visit is not news: keep the panel closed
    out.hidden = true;
  } else if (result && !busy) {
    const key = result.id;
    const text = (result.output || "").replace(/^\s*\n/, "");  // the script prints a leading blank line
    out.hidden = !text;
    out.textContent = text;
    if (key !== lastShownResult) {
      lastShownResult = key;
      message(t(result.ok ? "live.result.ok" : "live.result.fail").replace("{action}", actionName(result.action)), result.ok ? "ok" : "error");
      if (!result.ok) openPanel();
    }
  } else if (!result) { out.hidden = true; }
  firstRender = false;
  syncPanel();
  clearTimeout(timer);
  timer = (busy || !document.hidden) ? setTimeout(loadLive, busy ? 3000 : 15000) : null;
}

export async function loadLive() {
  clearTimeout(timer);
  if (!document.querySelector('[data-view="dashboard"].active')) { timer = null; return; }
  try { render(await getJSON("/api/v1/live")); } catch { /* console restarting while the stack is recreated: retry */ timer = setTimeout(loadLive, 4000); }
}

async function request(action, confirm) {
  try {
    const body = {action};
    if (confirm) body.confirm = confirm;
    await requestJSON("/api/v1/live/request", "POST", body);
    message(t("live.queued").replace("{action}", actionName(action)));
    await loadLive();
  } catch (error) {
    const raw = String((error && error.message) || error || "");
    const code = (raw.match(/·\s*([a-z_]+)/) || [])[1] || raw;
    const key = "live.err." + code;
    message(t(key) === key ? raw : t(key), "error");
  }
}

function showConfirm(show) {
  $("live-confirm-field").hidden = !show;
  $("live-confirm-actions").hidden = !show;
  syncPanel();
  $("live-confirm").value = "";
  $("live-confirm-run").disabled = true;
  if (show) { $("live-confirm-label").textContent = t("live.confirm").replace("{word}", localWord()); $("live-confirm").focus(); }
}

export function initLive() {
  window.addEventListener("aegis:unlocked", loadLive);
  document.querySelector('.nav-item[data-view-target="dashboard"]')?.addEventListener("click", () => setTimeout(loadLive, 0));
  $("live-check").addEventListener("click", () => request("check"));
  $("live-disable").addEventListener("click", () => request("disable"));
  $("live-enable").addEventListener("click", () => showConfirm(true));
  $("live-confirm-cancel").addEventListener("click", () => showConfirm(false));
  $("live-confirm").addEventListener("input", () => { $("live-confirm-run").disabled = $("live-confirm").value.trim().toUpperCase() !== localWord(); });
  $("live-confirm-run").addEventListener("click", () => { showConfirm(false); request("enable", SERVER_WORD); });
}
