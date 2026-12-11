// Reflow / narrow-viewport smoke test (Node Playwright, CommonJS).
// Usage: node reflow_smoke.cjs <baseURL>
//
// WCAG 2.2 AA 1.4.10 (Reflow): content must not require horizontal scrolling at
// 320 CSS px — equivalently, a 1280 px desktop zoomed to 400%. Checking the
// 320 px viewport is the standard way to validate 400% reflow without a real
// zoom gesture. The map's screen-reader data-table is kept in the DOM for
// assistive technology; if it is marked visually-hidden on the <table> itself,
// table/caption layout keeps its intrinsic width and leaks horizontal page
// scroll. This guards that (a) no page-level horizontal overflow appears at
// narrow widths and (b) the map data-table is still present for screen readers.
const { chromium } = require("playwright");

const baseURL = process.argv[2];
const WIDTHS = [320, 360];

function fail(msg) {
  console.error("REFLOW SMOKE FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    for (const width of WIDTHS) {
      const page = await browser.newPage({ viewport: { width, height: 800 } });
      await page.goto(baseURL, { waitUntil: "domcontentloaded" });
      await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
      const m = await page.evaluate(() => ({
        scrollW: document.documentElement.scrollWidth,
        clientW: document.documentElement.clientWidth,
        // The map SR table must stay in the DOM, inside a visually-hidden wrapper.
        mapTable: !!document.getElementById("map-table"),
        mapTableHidden: !!document.querySelector(".visually-hidden #map-table"),
      }));
      // Allow 1px for sub-pixel rounding.
      if (m.scrollW > m.clientW + 1) {
        fail(`horizontal page overflow at ${width}px: scrollWidth ${m.scrollW} > ${m.clientW}`);
      }
      if (!m.mapTable) fail(`map screen-reader data-table missing at ${width}px`);
      if (!m.mapTableHidden) fail(`map data-table is not inside a visually-hidden wrapper at ${width}px`);
      await page.close();
    }
    // Mobile menu drawer: closed by default, opens from the Menu button, closes after choosing a view,
    // and the page header follows the chosen view.
    {
      const page = await browser.newPage({ viewport: { width: 360, height: 800 } });
      await page.goto(baseURL, { waitUntil: "domcontentloaded" });
      await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
      const navShown = () => page.evaluate(() => getComputedStyle(document.getElementById("main-nav")).display !== "none");
      if (await navShown()) fail("mobile menu should be collapsed by default");
      await page.click("#nav-toggle");
      if (!(await navShown())) fail("mobile menu did not open");
      if ((await page.getAttribute("#nav-toggle", "aria-expanded")) !== "true") fail("aria-expanded not true when open");
      await page.click('.nav-item[data-view-target="alerts"]');
      if (await navShown()) fail("mobile menu should close after choosing a view");
      const key = await page.getAttribute("#view-title", "data-i18n");
      if (key !== "view.alerts.title") fail("page header did not follow the view: " + key);
      await page.close();
    }
    console.log("REFLOW SMOKE OK: no horizontal overflow at 320/360px; map SR table preserved; mobile menu drawer works");
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
