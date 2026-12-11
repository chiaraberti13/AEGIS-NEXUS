// Exhaustive text-contrast audit (Node Playwright, CommonJS) — ROADMAP UX-09.
// Usage: node contrast_smoke.cjs <baseURL>
//
// WCAG 2.2 AA 1.4.3: normal text needs >= 4.5:1, large text (>=24px, or
// >=18.66px bold) >= 3:1. Walks EVERY visible text element of EVERY navigation
// view, in Italian and English, with all <details> open. The effective
// background is composited from the semi-transparent layers up to the first
// opaque ancestor; element opacity is applied to the text colour. Disabled
// controls are skipped (inactive components are exempt from 1.4.3) and counted.
const { chromium } = require("playwright");

const baseURL = process.argv[2];

function fail(msg) {
  console.error("CONTRAST SMOKE FAIL: " + msg);
  process.exit(1);
}

function auditPage() {
  const parse = (s) => {
    const m = s.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const p = m[1].split(/[ ,/]+/).filter(Boolean).map(parseFloat);
    return { r: p[0], g: p[1], b: p[2], a: p[3] === undefined ? 1 : p[3] };
  };
  const lin = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
  const lum = (c) => 0.2126 * lin(c.r) + 0.7152 * lin(c.g) + 0.0722 * lin(c.b);
  const ratio = (f, b) => { const x = lum(f), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const over = (f, b) => ({ r: f.r * f.a + b.r * (1 - f.a), g: f.g * f.a + b.g * (1 - f.a), b: f.b * f.a + b.b * (1 - f.a), a: 1 });
  const bgOf = (el) => {
    const layers = [];
    for (let n = el; n; n = n.parentElement) {
      const c = parse(getComputedStyle(n).backgroundColor);
      if (c && c.a > 0) layers.push(c);
      if (c && c.a === 1) break;
    }
    let base = { r: 8, g: 16, b: 24, a: 1 }; // --bg
    for (const l of layers.reverse()) base = over(l, base);
    return base;
  };
  const fails = [];
  let checked = 0, exempt = 0;
  const scope = [document.querySelector("section.workspace.active") || document.body,
    ...document.querySelectorAll("header, aside, nav")];
  const seen = new Set();
  for (const root of scope) {
    for (const el of [root, ...root.querySelectorAll("*")]) {
      if (seen.has(el)) continue;
      seen.add(el);
      const s = getComputedStyle(el);
      if (s.visibility === "hidden" || s.display === "none") continue;
      const r = el.getBoundingClientRect();
      if (r.width < 2 || r.height < 2) continue;
      if (![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim().length > 0)) continue;
      const fg = parse(s.color);
      if (!fg) continue;
      if (el.disabled || el.closest("[disabled],[aria-disabled='true']")) { exempt++; continue; }
      let op = 1;
      for (let n = el; n; n = n.parentElement) op *= parseFloat(getComputedStyle(n).opacity);
      const B = bgOf(el);
      const F = over({ ...fg, a: fg.a * op }, B);
      const fs = parseFloat(s.fontSize), bold = parseInt(s.fontWeight) >= 700;
      const need = (fs >= 24 || (fs >= 18.66 && bold)) ? 3 : 4.5;
      const cr = ratio(F, B);
      checked++;
      if (cr < need) {
        fails.push(`${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}.${typeof el.className === "string" ? el.className : ""} ` +
          `${fs}px ${s.color} ${cr.toFixed(2)}:1 (need ${need}) "${el.textContent.trim().slice(0, 30)}"`);
      }
    }
  }
  return { fails, checked, exempt };
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const failures = new Set();
    let checked = 0, exempt = 0, pages = 0;
    for (const lang of ["it", "en"]) {
      const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
      await ctx.addInitScript((l) => localStorage.setItem("aegis-lang", l), lang);
      const page = await ctx.newPage();
      await page.goto(baseURL, { waitUntil: "domcontentloaded" });
      await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
      const views = await page.$$eval("[data-view-target]", (e) => [...new Set(e.map((x) => x.dataset.viewTarget))]);
      for (const v of views) {
        await page.click(`[data-view-target="${v}"]`);
        await page.waitForTimeout(250);
        await page.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));
        const res = await page.evaluate(auditPage);
        checked += res.checked; exempt += res.exempt; pages++;
        res.fails.forEach((f) => failures.add(`[${lang}/${v}] ${f}`));
      }
      await ctx.close();
    }
    await browser.close();
    if (pages < 20) fail(`audit covered only ${pages} view/language pages`);
    if (failures.size) fail("WCAG AA text-contrast failures:\n  " + [...failures].join("\n  "));
    console.log(`CONTRAST SMOKE OK: ${checked} text elements on ${pages} view/language pages meet WCAG AA (${exempt} disabled controls exempt)`);
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
