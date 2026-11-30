// Text-contrast smoke test (Node Playwright, CommonJS).
// Usage: node contrast_smoke.cjs <baseURL>
//
// WCAG 2.2 AA 1.4.3: normal text needs >= 4.5:1 against its background, large
// text (>=24px, or >=18.66px bold) >= 3:1. This checks the console's
// design-system text tokens — the small secondary labels are the ones that sit
// closest to the threshold — computing each one's effective background by
// walking up to the first opaque ancestor. Fails list the offenders.
const { chromium } = require("playwright");

const baseURL = process.argv[2];
// Always-present design-system text tokens (data-driven cells are out of scope).
const SELECTORS = [
  ".eyebrow", ".muted", ".panel-note", ".nav-item", "h1",
  ".kpis span", ".integrity-grid span", ".sidebar-substatus", ".sidebar-note",
];

function fail(msg) {
  console.error("CONTRAST SMOKE FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });

    const failures = await page.evaluate((selectors) => {
      function parse(s) {
        const m = s.match(/rgba?\(([^)]+)\)/);
        if (!m) return null;
        const p = m[1].split(",").map((x) => parseFloat(x));
        return { r: p[0], g: p[1], b: p[2], a: p[3] === undefined ? 1 : p[3] };
      }
      function lum({ r, g, b }) {
        const a = [r, g, b].map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
        return 0.2126 * a[0] + 0.7152 * a[1] + 0.0722 * a[2];
      }
      function ratio(f, b) { const l1 = lum(f), l2 = lum(b); const hi = Math.max(l1, l2), lo = Math.min(l1, l2); return (hi + 0.05) / (lo + 0.05); }
      function effBg(el) { let n = el; while (n) { const c = parse(getComputedStyle(n).backgroundColor); if (c && c.a === 1) return c; n = n.parentElement; } return { r: 11, g: 18, b: 24 }; }
      const out = [];
      for (const sel of selectors) {
        for (const el of document.querySelectorAll(sel)) {
          const s = getComputedStyle(el);
          if (s.visibility === "hidden" || s.display === "none" || parseFloat(s.opacity) === 0) continue;
          const hasText = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim().length > 1);
          if (!hasText) continue;
          const fg = parse(s.color); if (!fg || fg.a === 0) continue;
          const fs = parseFloat(s.fontSize), bold = parseInt(s.fontWeight) >= 700;
          const need = (fs >= 24 || (fs >= 18.66 && bold)) ? 3.0 : 4.5;
          const cr = ratio(fg, effBg(el));
          if (cr < need) out.push({ sel, fs, color: s.color, ratio: +cr.toFixed(2), need });
        }
      }
      return out;
    }, SELECTORS);

    if (failures.length) {
      fail("WCAG AA text-contrast failures:\n  " +
        failures.map((f) => `${f.sel} ${f.fs}px ${f.color} ${f.ratio}:1 (need ${f.need})`).join("\n  "));
    }
    console.log("CONTRAST SMOKE OK: design-system text tokens meet WCAG AA");
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
