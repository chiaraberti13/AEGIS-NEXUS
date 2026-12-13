"use strict";

// Shared frontend core for the AEGIS-NEXUS console (ADR 0003, Cycle I).
//
// First ES-module extracted from the app.js IIFE: the central mutable `state`
// and the shared helpers (`$`, `t`, `pretty`, `apiHeaders`) that every view
// uses. This is a leaf module — it imports nothing from app.js — so it carries
// no import cycle; app.js imports from it as live bindings (the exported
// `state` object is shared and mutated in place).
//
// Per-view modules (dashboard/alerts/cases/map/…) are NOT split out yet: they
// call back into app.js helpers (refresh/updateFilterCount/safeGet), so
// extracting them today would introduce import cycles rather than cleaner
// boundaries (see ADR 0003). They stay in app.js until that can be resolved.

export const state = {
  lang: localStorage.getItem("aegis-lang") === "en" ? "en" : "it",
  selected: null,
  session: null,
  ipProfile: null,
  behavioralAnalytics: null,
  dashboard: null,
  enrichmentStatus: null,
  operationsStatus: null,
  events: [],
  eventsCursor: null,
  eventsHasMore: false,
  eventsLoadingOlder: false,
  cases: [],
  selectedCase: null,
  alerts: [],
  selectedAlert: null,
  iocs: [],
  selectedIoc: null,
  mapLive: true, // map follows the 5 s console poll; the pause button stops it
  mapLiveTimer: null,
  auditItems: [],
  auditRetention: null,
  relationGraph: null,
  relationPathNodes: [],
  relationPathEdges: [],
  caseSeed: [],
  filters: {},
  mapBox: [0, 0, 1000, 394.4],
  operatorKey: sessionStorage.getItem("aegis-operator-key") || "",
};

export const $ = (id) => document.getElementById(id);
export const t = (key) => (window.AEGIS_I18N[state.lang] || {})[key] || key;
export const sevLabel = (value) => {
  const key = "sev." + String(value || "info").toLowerCase();
  const label = t(key);
  return label === key ? String(value || "info") : label;
};

// Detection rule texts are stored in English by the collector; the Italian UI shows a translation by rule id.
const RULES_IT = {
  download_attempt: ["Comando di download di payload osservato", "Un comando acquisito contiene un’utilità o primitiva di download file di uso comune."],
  command_staging_detected: ["Comportamento di preparazione comandi osservato", "Un comando acquisito contiene una primitiva di esecuzione o decodifica usata di solito nella fase di staging."],
  suricata_high_severity: ["Alert Suricata ad alta severità osservato", "La telemetria Suricata osservata riporta severità 1 o 2. Conserva l’evidenza IDS senza aggiungere attribuzione."],
  honeytoken_reuse: ["Credenziale honeytoken riutilizzata", "Una credenziale piantata di proposito nei contenuti esca è stata osservata nella telemetria normalizzata delle credenziali. È un’evidenza ad alta fedeltà di riuso di un honeytoken, non un’attribuzione all’attore."],
  honeyfile_access: ["File esca (honeyfile) consultato", "Un file esca piantato di proposito nei contenuti dei decoy è stato raggiunto (un comando di shell che lo nomina o una richiesta HTTP al suo URL). Il file non ha alcun uso legittimo: è evidenza di accesso, non un’attribuzione all’attore. Il contenuto del file non è mai salvato nel rilevamento."],
  multiple_auth_failures: ["Fallimenti di autenticazione ripetuti", "Sono stati osservati {0} o più tentativi di credenziali dalla stessa sorgente entro {1} secondi."],
  credential_bruteforce: ["Schema di brute force sulle credenziali osservato", "Sono stati osservati {0} o più tentativi di credenziali su almeno {1} nomi utente dalla stessa sorgente entro {2} secondi."],
  credential_reuse: ["Impronta del segreto delle credenziali riutilizzata tra sorgenti", "La stessa impronta completa del segreto è stata osservata in almeno {0} eventi da almeno {1} IP sorgente entro {2} secondi. È un’evidenza di riuso, non un’attribuzione all’attore."],
  web_scanning: ["Schema di scansione di percorsi web osservato", "Sono stati osservati {0} o più percorsi HTTP distinti dalla stessa sorgente entro {1} secondi."],
  path_traversal_sequence: ["Sequenza ripetuta di path traversal osservata", "Sono state osservate {0} o più richieste o payload con evidenza di path traversal dalla stessa sorgente entro {1} secondi."],
  rapid_port_sequence: ["Sequenza rapida su più porte osservata", "Sono state osservate {0} o più porte di destinazione distinte dalla stessa sorgente entro {1} secondi."],
  recon_burst: ["Raffica di ricognizione osservata", "Sono stati osservati almeno {0} eventi con almeno {1} servizi o {2} porte dalla stessa sorgente entro {3} secondi."],
};
export function ruleTitle(item) {
  const row = state.lang === "it" ? RULES_IT[item.rule_id] : null;
  return row ? row[0] : (item.title || item.rule_id);
}
export function ruleDescription(item) {
  const row = state.lang === "it" ? RULES_IT[item.rule_id] : null;
  if (!row) return item.description || "";
  const nums = String(item.description || "").match(/\d+/g) || [];
  const out = row[1].replace(/\{(\d)\}/g, (_, i) => nums[Number(i)] ?? "?");
  return out.includes("?") && nums.length === 0 && /\{\d\}/.test(row[1]) ? (item.description || "") : out;
}

export const pretty = (value) => JSON.stringify(value ?? {}, null, 2);

// Which data the console shows: "real" (default), "all" (real + simulated) or "sim" (simulated only).
export const dataScope = () => $("data-scope")?.value || "real";

export function apiHeaders(extra = {}) {
  const headers = {Accept: "application/json", ...extra};
  if (state.operatorKey) headers["X-Aegis-Operator-Key"] = state.operatorKey;
  return headers;
}

// Injected by app.js at bootstrap so the network layer can live here (leaf)
// while the operator-gate UI stays in app.js — no import cycle.
let unauthorizedHandler = null;
export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

// The "Simulation data" toggle scopes EVERY GET: views must never mix scopes.
export function scopedUrl(url) {
  const scope = dataScope();
  if (scope === "real" || !url.startsWith("/api/v1/") || url.startsWith("/api/v1/simulation")) return url;
  if (/[?&](include_simulation|data_mode)=/.test(url)) return url;
  return url + (url.includes("?") ? "&" : "?") + (scope === "sim" ? "data_mode=simulation" : "include_simulation=true");
}

export async function getJSON(url, {signal} = {}) {
  url = scopedUrl(url);
  const response = await fetch(url, {headers: apiHeaders(), signal});
  if (response.status === 401 && url !== "/api/v1/operator/status" && unauthorizedHandler) {
    unauthorizedHandler();
  }
  if (!response.ok) throw new Error("HTTP " + response.status);
  return response.json();
}

export async function safeGet(url) {
  try {
    return await getJSON(url);
  } catch (error) {
    console.error("AEGIS request failed", error);
    return null;
  }
}

export async function requestJSON(url, method, payload) {
  const response = await fetch(url, {
    method,
    headers: apiHeaders({"Content-Type": "application/json"}),
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  if (response.status === 401 && unauthorizedHandler) unauthorizedHandler();
  if (!response.ok) {
    let detail = "";
    try {
      const body = await response.json();
      detail = body.detail || body.error || "";
    } catch {}
    throw new Error("HTTP " + response.status + (detail ? " · " + detail : ""));
  }
  if (response.status === 204) return null;
  return response.json();
}

export function currentParams() {
  const params = new URLSearchParams();
  const q = $("global-search").value.trim();
  if (q) params.set("q", q);
  params.set("hours", $("window").value);
  Object.entries(state.filters).forEach(([key, value]) => {
    if (value) params.set(key, value);
  });
  // Opt-in: include synthetic/demo (data_mode=simulation) events in analytics.
  // Every read endpoint honours it (scopedUrl also applies it centrally).
  const scope = dataScope();
  if (scope === "all") params.set("include_simulation", "true");
  else if (scope === "sim") params.set("data_mode", "simulation");
  return params;
}

export function feedParams() {
  const params = currentParams();
  params.set("limit", "120");
  return params;
}

export function activeFilterCount() {
  return Object.values(state.filters).filter(Boolean).length;
}

export function updateFilterCount() {
  $("active-filter-count").textContent = String(activeFilterCount());
}

// Shared pure presentation helpers used across views.
export function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(state.lang === "it" ? "it-IT" : "en-GB");
}

export function fact(root, label, value) {
  const item = document.createElement("div");
  item.className = "fact";
  const key = document.createElement("span");
  key.textContent = label;
  const val = document.createElement("strong");
  val.textContent = Array.isArray(value) ? (value.join(", ") || "—") : String(value ?? "—");
  item.append(key, val);
  root.append(item);
}

// Copy text to the clipboard (falls back to a hidden textarea when the async API is unavailable, e.g. http://).
export async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
  } catch { /* fall through */ }
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { ok = false; }
  area.remove();
  return ok;
}
