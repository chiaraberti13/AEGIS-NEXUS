// Keyboard-accessibility smoke test (Node Playwright, CommonJS).
// Usage: node a11y_keyboard_smoke.cjs <baseURL>
//
// Verifies the AN-03 criteria that can be checked deterministically:
//   1. the primary controls (search, time window, language toggle, nav items)
//      are reachable in the keyboard tab order;
//   2. activating a nav item sets aria-current="page" on it and clears it from
//      the others, so the current view is exposed to assistive technology and
//      not by colour alone;
//   3. the operator gate is a modal dialog (role=dialog, aria-modal) that traps
//      keyboard focus: Tab / Shift+Tab cycle within it and never reach the
//      console behind the overlay.
const { chromium } = require("playwright");

const baseURL = process.argv[2];

function fail(msg) {
  console.error("A11Y KEYBOARD FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage();
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(String(err && err.message ? err.message : err)));

    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });

    // (1) Primary controls are keyboard-focusable (native controls / buttons).
    for (const sel of ["#global-search", "#window", "#lang-toggle",
                        'button[data-view-target="alerts"]']) {
      const focusable = await page.$eval(sel, (el) => {
        el.focus();
        return document.activeElement === el && el.tabIndex !== -1;
      });
      if (!focusable) fail(`control not keyboard-focusable: ${sel}`);
    }

    // (2) Nav activation exposes aria-current to assistive tech.
    await page.focus('button[data-view-target="alerts"]');
    await page.keyboard.press("Enter");
    await page.waitForSelector('section[data-view="alerts"].active', { timeout: 10000 });
    const navState = await page.evaluate(() => {
      const active = document.querySelector('button[data-view-target="alerts"]');
      const others = [...document.querySelectorAll("[data-view-target]")]
        .filter((n) => n.dataset.viewTarget !== "alerts");
      return {
        activeCurrent: active.getAttribute("aria-current"),
        othersCleared: others.every((n) => n.getAttribute("aria-current") === null),
      };
    });
    if (navState.activeCurrent !== "page") fail('active nav item missing aria-current="page"');
    if (!navState.othersCleared) fail("aria-current not cleared from inactive nav items");

    // (3) Operator gate is a focus-trapping modal dialog.
    const dialogAttrs = await page.evaluate(() => {
      const gate = document.getElementById("operator-gate");
      gate.hidden = false;                 // surface the modal as bootstrap would
      const key = document.getElementById("operator-key");
      key.focus();
      return {
        role: gate.getAttribute("role"),
        modal: gate.getAttribute("aria-modal"),
        labelledby: gate.getAttribute("aria-labelledby"),
        startsInside: gate.contains(document.activeElement),
      };
    });
    if (dialogAttrs.role !== "dialog") fail("operator gate missing role=dialog");
    if (dialogAttrs.modal !== "true") fail("operator gate missing aria-modal=true");
    if (!dialogAttrs.labelledby) fail("operator gate missing aria-labelledby");
    if (!dialogAttrs.startsInside) fail("focus did not start inside the gate");

    // Tab several times — focus must never leave the gate.
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Tab");
      const inside = await page.evaluate(
        () => document.getElementById("operator-gate").contains(document.activeElement),
      );
      if (!inside) fail(`Tab #${i + 1} escaped the modal gate`);
    }
    // Shift+Tab as well.
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Shift+Tab");
      const inside = await page.evaluate(
        () => document.getElementById("operator-gate").contains(document.activeElement),
      );
      if (!inside) fail(`Shift+Tab #${i + 1} escaped the modal gate`);
    }

    if (jsErrors.length) fail("uncaught JS error(s):\n  " + jsErrors.join("\n  "));

    console.log("A11Y KEYBOARD OK: controls focusable, nav aria-current set, gate traps focus");
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
