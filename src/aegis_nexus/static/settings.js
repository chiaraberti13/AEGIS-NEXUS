"use strict";

// "Credentials & configuration" page: secret-free access summary, live-editable lab locations and read-only runtime settings.
import { $, t, getJSON, requestJSON, fact } from "./core.js";

const yesNo = (value) => t(value ? "settings.yes" : "settings.no");

function message(text, kind = "") {
  const node = $("settings-labgeo-msg");
  node.textContent = text;
  node.className = "data-message" + (kind ? " is-" + kind : "");
}

function render(data) {
  const access = data.access || {};
  const box = $("settings-access");
  box.replaceChildren();
  fact(box, t("settings.access.identity"), access.identity || "—");
  fact(box, t("settings.access.operatorKey"), yesNo(access.operator_key_configured));
  fact(box, t("settings.access.previousKey"), yesNo(access.previous_key_still_valid));
  fact(box, t("settings.access.namedKeys"), String(access.named_operator_keys || 0));
  fact(box, t("settings.access.sensorKey"), yesNo(access.sensor_key_configured));
  fact(box, t("settings.access.signature"), yesNo(access.sensor_signature_required));
  const geo = data.lab_geo || {};
  $("settings-labgeo").value = geo.spec || "";
  const pill = $("settings-labgeo-source");
  pill.className = "status-pill state-" + (geo.entries ? "ok" : "degraded");
  pill.textContent = t("settings.labgeo.source." + (geo.source || "none")).replace("{n}", String(geo.entries || 0));
  const body = $("settings-runtime");
  body.replaceChildren();
  (data.runtime || []).forEach((item) => {
    const tr = document.createElement("tr");
    const label = t("settings.rt." + item.id);
    const name = document.createElement("td");
    name.textContent = label === "settings.rt." + item.id ? item.id : label;
    const value = document.createElement("td");
    const raw = item.value;
    value.textContent = typeof raw === "boolean" ? yesNo(raw) : (raw === "" || raw === null ? "—" : String(raw));
    tr.append(name, value);
    body.append(tr);
  });
}

export async function loadSettings() {
  try { render(await getJSON("/api/v1/settings")); } catch { message(t("settings.error"), "error"); }
}

export function initSettings() {
  $("settings-labgeo-save").addEventListener("click", async () => {
    try {
      render(await requestJSON("/api/v1/settings/lab-geo", "PUT", {spec: $("settings-labgeo").value}));
      message(t("settings.labgeo.saved"), "ok");
    } catch (error) {
      const raw = String((error && error.message) || error);
      message(raw.includes("invalid_entries") ? t("settings.labgeo.invalid") : t("settings.error"), "error");
    }
  });
  $("settings-labgeo-reset").addEventListener("click", async () => {
    try {
      render(await requestJSON("/api/v1/settings/lab-geo", "DELETE"));
      message(t("settings.labgeo.cleared"), "ok");
    } catch { message(t("settings.error"), "error"); }
  });
}
