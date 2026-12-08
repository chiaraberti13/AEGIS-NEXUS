// Screen-reader semantics smoke test (Node Playwright, CommonJS).
// Usage: node sr_semantics_smoke.cjs <baseURL>
//
// A real screen reader (NVDA/VoiceOver) still needs a human, but the semantics
// it consumes are checkable: every visible interactive control must expose an
// accessible name, charts must be role="img" with a name, the page must have
// nav / main / banner landmarks and a live region for dynamic status, and the
// viewport meta must not block zoom (WCAG 2.2 AA 1.4.4). This guards those
// invariants against regression.
const { chromium } = require("playwright");

const baseURL = process.argv[2];

function fail(msg) {
  console.error("SR SEMANTICS FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 1024 } });
    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });

    const r = await page.evaluate(() => {
      const accName = (el) =>
        (el.getAttribute("aria-label") ||
         (el.getAttribute("aria-labelledby") && el.getAttribute("aria-labelledby").split(/\s+/)
            .map((id) => (document.getElementById(id) || {}).textContent || "").join(" ").trim()) ||
         (el.labels && el.labels.length ? [...el.labels].map((l) => l.textContent).join(" ").trim() : "") ||
         (el.getAttribute("title") || "") ||
         (el.textContent || "").trim());
      const visible = (el) => {
        const s = getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        return s.display !== "none" && s.visibility !== "hidden" && (rect.width > 0 || rect.height > 0);
      };
      const controls = [...document.querySelectorAll(
        "button, select, input, a[href], [role=button], [role=tab]")].filter(visible);
      const unnamed = controls.filter((el) => !accName(el))
        .map((el) => (el.id ? "#" + el.id : el.tagName + "." + String(el.className).split(" ")[0]));
      const svgs = [...document.querySelectorAll("svg")].filter(visible);
      // The Attack Map is interactive (markers are role=button), so it is a named role=group
      // (role=img would hide the markers from assistive technology); charts stay role=img.
      const expectedRole = (el) => (el.id === "attack-map" ? "group" : "img");
      const svgBad = svgs.filter((el) => el.getAttribute("role") !== expectedRole(el) || !accName(el))
        .map((el) => el.id || "(anon-svg)");
      const vp = (document.querySelector('meta[name="viewport"]') || {}).content || "";
      const maxScale = (vp.match(/maximum-scale\s*=\s*([\d.]+)/) || [])[1];
      return {
        controlCount: controls.length,
        unnamed,
        svgCount: svgs.length,
        svgBad,
        nav: !!document.querySelector("nav, [role=navigation]"),
        main: !!document.querySelector("main, [role=main]"),
        banner: !!document.querySelector("header, [role=banner]"),
        liveRegions: document.querySelectorAll("[aria-live], [role=status], [role=alert]").length,
        zoomBlocked: /user-scalable\s*=\s*(no|0)/.test(vp) || (maxScale !== undefined && parseFloat(maxScale) < 2),
      };
    });

    if (r.unnamed.length) fail("interactive controls without an accessible name:\n  " + r.unnamed.join("\n  "));
    if (r.svgBad.length) fail("SVG graphics not exposed as named role=img:\n  " + r.svgBad.join("\n  "));
    if (!r.nav || !r.main || !r.banner) fail(`missing landmarks: ${JSON.stringify({ nav: r.nav, main: r.main, banner: r.banner })}`);
    if (r.liveRegions < 1) fail("no live region (aria-live / role=status|alert) for dynamic updates");
    if (r.zoomBlocked) fail("viewport meta blocks zoom (user-scalable=no or maximum-scale<2) — WCAG 1.4.4");

    console.log(`SR SEMANTICS OK: ${r.controlCount} controls named, ${r.svgCount} charts role=img, ` +
      `landmarks present, ${r.liveRegions} live region(s), zoom allowed`);
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
