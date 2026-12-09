"use strict";

// "Command guide" page: one searchable list of every UI and terminal command, from the shared catalog commands.json.
import { $, t, state, copyText } from "./core.js";

let catalog = null;
const GROUPS = ["run", "configure", "test", "data", "diag", "live", "geoip", "update", "install", "dev"];
const VIEW_NAV = {dashboard: "nav.dashboard", lab: "nav.lab", data: "nav.data", health: "nav.health", audit: "nav.audit", settings: "nav.settings"};

const fold = (text) => String(text || "").toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");

async function ensureCatalog() {
  if (catalog) return catalog;
  try {
    const response = await fetch("/static/commands.json", {cache: "no-cache"});
    if (!response.ok) throw new Error("HTTP " + response.status);
    catalog = await response.json();
  } catch { catalog = null; return []; }
  return catalog;
}

function entryNode(entry, lang) {
  const [title, desc, when, warn] = entry[lang];
  const article = document.createElement("article");
  article.className = "cmd-entry";
  const head = document.createElement("div");
  head.className = "cmd-head";
  const h4 = document.createElement("h4");
  h4.textContent = title;
  const badge = document.createElement("span");
  badge.className = "badge cmd-where cmd-where-" + entry.where;
  badge.textContent = t("guide.where." + entry.where);
  head.append(h4, badge);
  article.append(head);
  if (entry.cmd) {
    const row = document.createElement("div");
    row.className = "cmd-code";
    const code = document.createElement("code");
    code.textContent = entry.cmd;
    const copy = document.createElement("button");
    copy.type = "button";
    copy.className = "compact";
    copy.textContent = t("guide.copy");
    copy.addEventListener("click", async () => {
      copy.textContent = (await copyText(entry.cmd)) ? t("guide.copied") : t("guide.copyFail");
      setTimeout(() => { copy.textContent = t("guide.copy"); }, 1500);
    });
    row.append(code, copy);
    article.append(row);
  }
  if (entry.ui) {
    const open = document.createElement("button");
    open.type = "button";
    open.className = "compact";
    open.textContent = t("guide.open") + " " + t(VIEW_NAV[entry.ui]);
    open.addEventListener("click", () => document.querySelector('.nav-item[data-view-target="' + entry.ui + '"]')?.click());
    article.append(open);
  }
  const p = document.createElement("p");
  p.textContent = desc;
  article.append(p);
  const w = document.createElement("p");
  w.className = "panel-note";
  w.textContent = t("guide.when") + " " + when;
  article.append(w);
  if (warn) {
    const caution = document.createElement("p");
    caution.className = "cmd-warn";
    caution.textContent = "⚠ " + warn;
    article.append(caution);
  }
  return article;
}

export async function loadGuide() {
  const entries = await ensureCatalog();
  const lang = state.lang === "en" ? "en" : "it";
  const needle = fold($("guide-search").value).trim();
  const where = $("guide-where").value;
  const list = $("guide-list");
  list.replaceChildren();
  let shown = 0;
  for (const group of GROUPS) {
    const rows = entries.filter((e) => e.group === group && (!where || e.where === "both" || e.where === where)).filter((e) => {
      if (!needle) return true;
      const hay = fold([...e[lang], e.cmd || "", t("guide.group." + group)].join(" "));
      return needle.split(/\s+/).every((word) => hay.includes(word));
    });
    if (!rows.length) continue;
    const section = document.createElement("section");
    section.className = "panel cmd-group";
    const h3 = document.createElement("h3");
    h3.textContent = t("guide.group." + group);
    section.append(h3);
    rows.forEach((entry) => { section.append(entryNode(entry, lang)); shown += 1; });
    list.append(section);
  }
  $("guide-empty").hidden = shown > 0;
  $("guide-count").textContent = t("guide.count").replace("{n}", String(shown));
}

export function initGuide() {
  $("guide-search").addEventListener("input", () => loadGuide());
  $("guide-where").addEventListener("change", () => loadGuide());
  document.addEventListener("click", async (event) => {
    const button = event.target.closest && event.target.closest("[data-copy]");
    if (!button) return;
    const original = button.textContent;
    button.textContent = (await copyText(button.dataset.copy)) ? t("guide.copied") : t("guide.copyFail");
    setTimeout(() => { button.textContent = original; }, 1500);
  });
}
