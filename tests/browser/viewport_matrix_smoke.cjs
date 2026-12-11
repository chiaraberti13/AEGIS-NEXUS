// Every view x 4 viewports x IT/EN layout audit (Node Playwright, CommonJS) — ROADMAP IN-22(f).
// Usage: node viewport_matrix_smoke.cjs <baseURL> [screenshotDir]
//
// For each navigation view, at 320 / 390 / 768 / 1280 px and in both languages, with all <details> open:
//   1. no page-level horizontal scroll (WCAG 2.2 1.4.10 Reflow);
//   2. no visible element pokes outside the viewport unless a scrolling ancestor contains it;
//   3. on <= 768 px every button / input / select / tab / summary is at least 24x24 CSS px (WCAG 2.2 2.5.8
//      Target Size Minimum, AA); inline text links are exempt as the criterion allows;
//   4. no text-bearing element is clipped by an ancestor with overflow:hidden (content cut off, no scroll).
// With a screenshot directory, one full-page PNG per combination is written for human review.
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const baseURL = process.argv[2];
const shotDir = process.argv[3];
const WIDTHS = [320, 390, 768, 1280];

function fail(msg) {
  console.error("VIEWPORT MATRIX FAIL: " + msg);
  process.exit(1);
}

function audit(width) {
  const problems = [];
  const vw = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > vw + 1) {
    problems.push(`page scrolls horizontally (scrollWidth ${document.documentElement.scrollWidth} > ${vw})`);
  }
  const label = (el) => `${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}${typeof el.className === "string" && el.className ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".") : ""}`;
  const hiddenByStyle = (el) => {
    for (let n = el; n && n !== document.documentElement; n = n.parentElement) {
      const s = getComputedStyle(n);
      if (s.display === "none" || s.visibility === "hidden" || parseFloat(s.opacity) === 0) return true;
      if (n.classList.contains("visually-hidden") || n.classList.contains("sr-only")) return true;
      if (n.closest && n.tagName === "DETAILS" && !n.open && el !== n && !n.querySelector("summary").contains(el)) return true;
    }
    return false;
  };
  const scrollAncestor = (el) => {
    for (let n = el.parentElement; n && n !== document.body; n = n.parentElement) {
      const s = getComputedStyle(n);
      if (/(auto|scroll)/.test(s.overflowX)) return n;
    }
    return null;
  };
  const clippedBy = (el, r) => {
    for (let n = el.parentElement; n && n !== document.body && n !== document.documentElement; n = n.parentElement) {
      const s = getComputedStyle(n);
      if (s.overflowX === "hidden" || s.overflowY === "hidden") {
        const p = n.getBoundingClientRect();
        if (p.width < 2 || p.height < 2) continue;
        if (r.right > p.right + 2 || r.left < p.left - 2) return n;
      }
    }
    return null;
  };
  const root = document.querySelector("section.workspace.active") || document.body;
  const seen = new Set();
  let checked = 0, targets = 0;
  for (const el of [...root.querySelectorAll("*"), ...document.querySelectorAll("header *, .topbar *")]) {
    if (seen.has(el)) continue;
    seen.add(el);
    if (hiddenByStyle(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) continue;
    checked++;
    const sa = scrollAncestor(el);
    // SVG drawing content (e.g. the world map) is clipped by its own viewBox on purpose.
    if (!sa && !el.closest("svg") && (r.right > vw + 1 || r.left < -1) && getComputedStyle(el).position !== "fixed") {
      problems.push(`outside viewport: ${label(el)} [${Math.round(r.left)}..${Math.round(r.right)}] vw=${vw}`);
    }
    const hasText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    if (hasText) {
      const c = clippedBy(el, r);
      if (c && getComputedStyle(el).textOverflow !== "ellipsis" && getComputedStyle(c).textOverflow !== "ellipsis") {
        problems.push(`text clipped by ${label(c)}: ${label(el)} "${el.textContent.trim().slice(0, 24)}"`);
      }
    }
    if (width <= 768 && el.matches("button, input:not([type=hidden]), select, textarea, [role=tab], [role=button], summary") && !el.disabled) {
      targets++;
      if (el.matches("input[type=checkbox], input[type=radio]")) {
        const host = el.closest("label") || el;
        const hr = host.getBoundingClientRect();
        if (hr.width < 24 || hr.height < 24) problems.push(`small target ${label(el)} ${Math.round(hr.width)}x${Math.round(hr.height)}`);
      } else if (r.width < 24 || r.height < 24) {
        problems.push(`small target ${label(el)} ${Math.round(r.width)}x${Math.round(r.height)} "${(el.textContent || el.getAttribute("aria-label") || "").trim().slice(0, 20)}"`);
      }
    }
  }
  return { problems, checked, targets };
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  const failures = [];
  let combos = 0, checked = 0, targets = 0;
  try {
    if (shotDir) fs.mkdirSync(shotDir, { recursive: true });
    for (const lang of ["it", "en"]) {
      for (const width of WIDTHS) {
        const ctx = await browser.newContext({ viewport: { width, height: 900 } });
        await ctx.addInitScript((l) => localStorage.setItem("aegis-lang", l), lang);
        const page = await ctx.newPage();
        await page.goto(baseURL, { waitUntil: "domcontentloaded" });
        await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
        const views = await page.$$eval("[data-view-target]", (e) => [...new Set(e.map((x) => x.dataset.viewTarget))]);
        for (const v of views) {
          const toggle = await page.$("#nav-toggle");
          if (toggle && (await toggle.isVisible()) && (await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
          await page.click(`[data-view-target="${v}"]`);
          await page.waitForTimeout(250);
          await page.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));
          const res = await page.evaluate(audit, width);
          combos++; checked += res.checked; targets += res.targets;
          for (const p of res.problems) failures.push(`${lang} ${width}px view=${v}: ${p}`);
          if (shotDir) await page.screenshot({ path: path.join(shotDir, `${lang}-${width}-${v}.png`), fullPage: true });
        }
        await ctx.close();
      }
    }
    await browser.close();
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
  const unique = [...new Set(failures)];
  if (unique.length) fail(`${unique.length} problem(s) in ${combos} combinations:\n  ` + unique.slice(0, 400).join("\n  "));
  console.log(`VIEWPORT MATRIX OK: ${combos} view/viewport/language combinations, ${checked} elements, ${targets} touch targets checked`);
})();
