"use strict";

// Real capture lives in the ingestion strip. Only the host agent can execute
// the allow-listed operations; the console observes and requests them.
import { $, t, getJSON, requestJSON } from "./core.js";

let timer = null;
let generation = 0;
let submitting = false;
let agentOnline = false;
let lastShownResult = null;
let lastShownRequest = null;
let firstRender = true;
let lastStatus = null;
let statusUnavailable = false;
let messageKey = null;
let messageAction = null;
let messageKind = "";
const SERVER_WORD = "EXPOSE";
const actions = ["live-check", "live-enable", "live-disable"];

function setText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function message(key, action = null, kind = "") {
  messageKey = key;
  messageAction = action;
  messageKind = kind;
  renderMessage();
}

function renderMessage() {
  const node = $("live-msg");
  const text = messageKey ? t(messageKey) : "";
  setText(node, messageAction ? text.replace("{action}", t("live.action." + messageAction)) : text);
  node.className = "data-message" + (messageKind ? " is-" + messageKind : "");
}

function openPanel() { $("live-panel").open = true; }

function showOutput(text = "") {
  const out = $("live-output");
  const content = String(text).replace(/^\s*\n/, "");
  const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 12;
  out.hidden = !content;
  setText(out, content);
  if (atBottom) out.scrollTop = out.scrollHeight;
}

function disableActions() { actions.forEach((id) => { $(id).disabled = true; }); }

function render(status) {
  lastStatus = status;
  if (statusUnavailable) {
    statusUnavailable = false;
    if (messageKey === "live.poll.failed") message("live.poll.recovered");
  }
  const agent = status.agent || {};
  const exposure = status.exposure || {};
  const request = status.request;
  const wasOnline = agentOnline;
  agentOnline = Boolean(agent.online);
  if (!agentOnline && (firstRender || wasOnline)) openPanel();
  $("live-install").hidden = agentOnline;
  setText($("live-agent"), agentOnline ? t("live.agent.online") : (agent.seen ? t("live.agent.offline") : t("live.agent.missing")));

  const busy = Boolean(request) || submitting;
  const exposed = agentOnline ? exposure.exposed : null;
  const badge = $("live-badge");
  const label = busy ? "live.state.transition" : exposed === true ? "live.state.exposed" : exposed === false ? "live.state.local" : "live.state.unknown";
  setText(badge, t(label));
  badge.className = "badge" + (!busy && exposed === true ? " live-exposed" : "");
  // Unknown runtime state must never be treated as proof of a safe local deployment.
  // If the agent is reachable, offer the recovery action rather than enabling exposure.
  const offerStop = exposed === true || (agentOnline && exposed !== false);
  $("live-enable").hidden = offerStop;
  $("live-disable").hidden = !offerStop;
  $("live-check").disabled = !agentOnline || busy;
  $("live-enable").disabled = !agentOnline || busy || exposed !== false;
  $("live-disable").disabled = !agentOnline || busy;

  if (request) {
    if (request.id !== lastShownRequest) {
      lastShownRequest = request.id;
      openPanel();
    }
    message(request.state === "pending" ? "live.queued" : request.action === "enable" ? "live.running.enable" : "live.running", request.action);
    showOutput(request.output || "");
  } else if (!submitting) {
    const expectedResult = lastShownRequest;
    lastShownRequest = null;
    const result = status.last_result;
    if (expectedResult && result?.id !== expectedResult) {
      // A stale/expired request can disappear without a matching result. Never
      // present the preceding operation as the outcome of that request.
      lastShownResult = result?.id || null;
      message("live.result.missing", null, "error");
      showOutput();
      openPanel();
    } else if (result && result.id !== lastShownResult) {
      lastShownResult = result.id;
      if (firstRender && result.ok) {
        // Do not surface an old successful operation after a page reload.
        showOutput();
      } else {
        message(result.ok ? "live.result.ok" : "live.result.fail", result.action, result.ok ? "ok" : "error");
        showOutput(result.output || "");
        if (!result.ok) openPanel();
      }
    } else if (!result) {
      showOutput();
    }
  }
  firstRender = false;
}

function canPoll() {
  return document.querySelector('[data-view="dashboard"].active') && $("operator-gate").hidden;
}

export async function loadLive() {
  clearTimeout(timer);
  if (!canPoll() || submitting) { timer = null; return; }
  const seq = ++generation;
  try {
    const status = await getJSON("/api/v1/live");
    if (seq !== generation || !canPoll()) return;
    render(status);
    timer = setTimeout(loadLive, status.request ? 2000 : 15000);
  } catch {
    if (seq !== generation || !canPoll()) return;
    statusUnavailable = true;
    disableActions();
    const badge = $("live-badge");
    setText(badge, t("live.state.unknown"));
    badge.className = "badge";
    openPanel();
    message("live.poll.failed", null, "error");
    // The collector may be restarting while the host agent applies the request.
    timer = setTimeout(loadLive, 4000);
  }
}

async function request(action, confirm) {
  if (submitting) return;
  submitting = true;
  generation++;
  clearTimeout(timer);
  disableActions();
  openPanel();
  message("live.submitting", action);
  showOutput();
  const badge = $("live-badge");
  setText(badge, t("live.state.transition"));
  badge.className = "badge";
  try {
    const body = {action};
    if (confirm) body.confirm = confirm;
    const queued = await requestJSON("/api/v1/live/request", "POST", body);
    lastShownRequest = queued?.id || null;
    message("live.queued", action);
  } catch (error) {
    const raw = String((error && error.message) || error || "");
    const code = (raw.match(/·\s*([a-z_]+)/) || [])[1] || "";
    const key = "live.err." + code;
    message(t(key) === key ? "live.err.request" : key, null, "error");
  } finally {
    submitting = false;
    await loadLive();
  }
}

export function initLive() {
  disableActions();
  window.addEventListener("aegis:unlocked", loadLive);
  document.querySelector('.nav-item[data-view-target="dashboard"]')?.addEventListener("click", () => setTimeout(loadLive, 0));
  document.addEventListener("visibilitychange", () => { if (!document.hidden) loadLive(); });
  window.addEventListener("aegis:language", () => {
    if (lastStatus && !submitting && !statusUnavailable) render(lastStatus);
    else if (statusUnavailable) setText($("live-badge"), t("live.state.unknown"));
    renderMessage();
  });
  $("live-check").addEventListener("click", () => request("check"));
  $("live-disable").addEventListener("click", () => request("disable"));
  // One explicit click starts the guarded workflow; no second prompt.
  $("live-enable").addEventListener("click", () => request("enable", SERVER_WORD));
}
