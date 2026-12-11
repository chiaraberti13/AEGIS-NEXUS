// Browser navigation smoke test (Node Playwright, CommonJS).
// Usage: node nav_smoke.cjs <baseURL>
// Loads the console and clicks through every nav view, asserting that each
// target section activates and that NO uncaught JS error fires along the way.
// This guards the app.js -> ES-module split (ADR 0003): a missing import or an
// undefined reference in any view surfaces as a pageerror and fails the test.
// console.error is intentionally ignored (safeGet logs it on legitimately
// failed fetches against an empty test DB).
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");

const baseURL = process.argv[2];
const VIEWS = [
  "dashboard", "alerts", "iocs", "investigate",
  "cases", "relations", "audit", "quality", "health", "data", "lab", "settings", "guide",
];

function fail(msg) {
  console.error("NAV SMOKE FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage();
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(String(err && err.message ? err.message : err)));
    // Drive the console timer directly so the regression checks need no 5-second sleeps.
    await page.addInitScript(() => {
      const schedule = window.setInterval.bind(window);
      window.setInterval = (callback, delay, ...args) => {
        if (delay === 5000) {
          window.runConsolePoll = callback;
          return 0;
        }
        return schedule(callback, delay, ...args);
      };
    });

    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    const key = page.locator("#operator-key");
    const shell = page.locator("#console-shell");
    const gate = page.getByRole("dialog", { name: "Accesso operatore" });
    await gate.waitFor();
    assert.equal(await shell.evaluate((node) => node.inert), true);
    assert.equal(await key.getAttribute("aria-label"), "Chiave operatore");
    assert.equal(await key.evaluate((node) => node === document.activeElement), true);

    // The console behind the lock is excluded from keyboard navigation.
    await page.keyboard.press("Shift+Tab");
    const gateLanguage = gate.getByRole("button", { name: "EN · Passa all’inglese" });
    assert.equal(await gateLanguage.evaluate((node) => node === document.activeElement), true);
    await page.keyboard.press("Enter");
    assert.equal(await page.locator("html").getAttribute("lang"), "en");
    await page.keyboard.press("Tab");
    assert.equal(await key.evaluate((node) => node === document.activeElement), true);
    assert.equal(await key.getAttribute("aria-label"), "Operator key");
    await key.fill("wrong-test-key");
    await key.press("Enter");
    await page.getByRole("alert").waitFor();
    assert.match(await page.getByRole("alert").textContent(), /^Invalid operator key\. Use AEGIS_OPERATOR_API_KEY/);
    assert.ok(await page.locator(".auth-help summary").isVisible(), "gate help is visible");
    assert.equal(await key.getAttribute("aria-invalid"), "true");
    await key.fill("operator-test-key");
    await key.press("Enter");
    await page.getByRole("dialog").waitFor({ state: "hidden" });
    assert.equal(await shell.evaluate((node) => node.inert), false);
    assert.equal(await page.locator("main").evaluate((node) => node === document.activeElement), true);

    const lock = page.getByRole("button", { name: "Lock operator session" });
    await lock.click();
    await page.getByRole("dialog", { name: "Operator access" }).waitFor();
    await key.fill("operator-test-key");
    await key.press("Enter");
    await page.getByRole("dialog").waitFor({ state: "hidden" });
    assert.equal(await lock.evaluate((node) => node === document.activeElement), true);

    const skip = page.getByRole("link", { name: "Skip to main content" });
    await skip.focus();
    await page.keyboard.press("Enter");
    assert.equal(await page.locator("main").evaluate((node) => node === document.activeElement), true);
    assert.equal(await page.getByRole("searchbox", { name: "Search the console" }).count(), 1);
    await page.locator("#filters-toggle").click();
    assert.equal(await page.getByRole("combobox", { name: "Destination port" }).count(), 1);

    for (const view of VIEWS) {
      await page.click(`button[data-view-target="${view}"]`);
      try {
        await page.waitForSelector(`section[data-view="${view}"].active`, { timeout: 10000 });
      } catch (e) {
        fail(`view "${view}" did not activate after nav click`);
      }
      assert.equal(await page.locator('[data-view-target][aria-current="page"]').getAttribute("data-view-target"), view);
      assert.equal(await page.locator('[data-view-target][aria-current="page"]').count(), 1);
      // Give any async loader for the view a moment to run (and possibly throw).
      await page.waitForTimeout(400);
    }

    const requests = [];
    page.on("request", (request) => requests.push(new URL(request.url()).pathname));
    await page.evaluate(() => window.runConsolePoll());
    await page.waitForTimeout(100);
    assert.equal(requests.length, 0, "health view must not request the dashboard or event feed");

    await page.click('[data-view-target="investigate"]');
    await page.locator("#event-load-older").click();
    await page.waitForFunction(() => document.querySelectorAll("#event-feed tr").length === 121);
    requests.length = 0;
    await page.evaluate(() => window.runConsolePoll());
    await page.waitForTimeout(100);
    assert.equal(requests.length, 0, "historical investigation must not request a new live page");

    await Promise.all([
      page.waitForResponse((response) => new URL(response.url()).pathname === "/api/v1/dashboard"),
      page.waitForResponse((response) => new URL(response.url()).pathname === "/api/v1/events"),
      page.waitForResponse((response) => new URL(response.url()).pathname === "/api/v1/geo/attacks"),
      page.click('[data-view-target="dashboard"]'),
    ]);
    await page.waitForTimeout(100);
    requests.length = 0;
    await page.evaluate(() => Promise.all([window.runConsolePoll(), window.runConsolePoll()]));
    // The Attack Map follows the poll in real time while "live" is on (default).
    assert.deepEqual(requests.sort(), ["/api/v1/dashboard", "/api/v1/events", "/api/v1/geo/attacks"]);
    // Paused map: the poll must not request map data.
    await page.click("#map-live");
    assert.equal(await page.getAttribute("#map-live", "aria-pressed"), "false");
    requests.length = 0;
    await page.evaluate(() => Promise.all([window.runConsolePoll(), window.runConsolePoll()]));
    assert.deepEqual(requests.sort(), ["/api/v1/dashboard", "/api/v1/events"]);
    await page.click("#map-live");
    assert.equal(await page.getAttribute("#map-live", "aria-pressed"), "true");
    await page.waitForTimeout(300);
    assert.equal(await page.locator("#event-feed tr").count(), 121, "dashboard poll preserves historical rows");

    const dashboardEndpoint = "**/api/v1/dashboard?*";
    await page.route(dashboardEndpoint, (route) => route.fulfill({status: 503, body: ""}));
    await page.evaluate(() => window.runConsolePoll());
    assert.match(await page.locator("#console-refresh-status").textContent(), /Refresh failed/);
    await page.unroute(dashboardEndpoint);
    await page.evaluate(() => window.runConsolePoll());
    assert.equal(await page.locator("#console-refresh-status").textContent(), "");

    // The detailed charts live in a collapsed "Detailed analysis" section (progressive disclosure).
    assert.equal(await page.locator("#analytics-fold").evaluate((node) => node.open), false);
    await page.locator("#analytics-fold > summary").click();
    assert.equal(await page.locator("#analytics-fold").evaluate((node) => node.open), true);
    for (const id of ["timeline-data", "unique-ip-timeline-data", "heatmap-data"]) {
      const details = page.locator("#" + id);
      const summary = details.locator("summary");
      assert.equal(await summary.textContent(), "Show data");
      await summary.focus();
      await page.keyboard.press("Enter");
      const table = details.getByRole("table");
      await table.getByRole("columnheader", { name: "Interval (UTC)" }).waitFor();
      await table.locator("tbody tr td:nth-child(2)").first().waitFor();
      assert.ok(Number(await table.locator("tbody tr td:nth-child(2)").first().textContent()) > 0);
    }

    const eventRow = page.locator("#dashboard-feed tr").first();
    await eventRow.focus();
    await page.evaluate(() => window.runConsolePoll());
    assert.equal(await eventRow.evaluate((row) => row === document.activeElement), true);
    await page.keyboard.press("Enter");
    await page.getByRole("button", { name: "Create case from event" }).click();
    await page.locator("#case-title").fill("Synthetic triage exercise");
    await page.locator('#case-title').press("Enter");
    const shareable = page.getByRole("button", { name: "Redacted Markdown report" });
    const [download] = await Promise.all([page.waitForEvent("download"), shareable.click()]);
    assert.match(download.suggestedFilename(), /-shareable\.md$/);
    const markdown = await fs.readFile(await download.path(), "utf8");
    assert.match(markdown, /Redaction: shareable/);
    assert.match(markdown, /Synthetic triage exercise/);
    await page.waitForFunction(() => Number(document.querySelector("#case-evidence-count").textContent) >= 1);
    assert.doesNotMatch(markdown, /203\.0\.113\.6/);

    await page.setViewportSize({ width: 390, height: 844 });
    await lock.click();
    await page.getByRole("dialog", { name: "Operator access" }).waitFor();
    assert.equal(await key.evaluate((node) => node === document.activeElement), true);
    const mobileDialog = await page.getByRole("dialog").boundingBox();
    assert.ok(mobileDialog.x >= 0 && mobileDialog.x + mobileDialog.width <= 390);
    await key.fill("operator-test-key");
    await key.press("Enter");
    await page.getByRole("dialog").waitFor({ state: "hidden" });

    if (jsErrors.length) {
      fail("uncaught JS error(s) during navigation:\n  " + jsErrors.join("\n  "));
    }

    console.log("NAV SMOKE OK: all " + VIEWS.length + " views activated with no uncaught JS error");
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
