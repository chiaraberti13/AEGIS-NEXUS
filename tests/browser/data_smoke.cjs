// "Data & control" browser smoke: ingestion stop/start, export download, import verify + restore, reset.
// Usage: node data_smoke.cjs <baseURL>
const { chromium } = require("playwright");
const assert = require("node:assert/strict");

const baseURL = process.argv[2];

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage({ acceptDownloads: true });
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(String(err && err.message ? err.message : err)));
    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.locator("#operator-key").fill("operator-test-key");
    await page.locator("#operator-key").press("Enter");
    await page.getByRole("dialog").waitFor({ state: "hidden" });
    // Dashboard control bar: same button names whether data is real or simulated.
    await page.waitForFunction(() => /attiva|active/i.test(document.getElementById("ctl-state").textContent));
    assert.equal(await page.locator("#ctl-start").isDisabled(), true);
    await page.locator("#ctl-pause").click();
    await page.waitForFunction(() => /pausa|paused/i.test(document.getElementById("ctl-state").textContent));
    assert.equal(await page.locator("#ctl-pause").isDisabled(), true);
    await page.locator("#ctl-start").click();
    await page.waitForFunction(() => /attiva|active/i.test(document.getElementById("ctl-state").textContent));
    // Filters are collapsed by default and open from one button; the scope selector replaces the old toggle.
    assert.equal(await page.locator("#filterbar").isHidden(), true);
    await page.locator("#filters-toggle").click();
    assert.equal(await page.locator("#filterbar").isVisible(), true);
    await page.locator("#filters-toggle").click();
    assert.equal(await page.locator("#data-scope").inputValue(), "real");
    assert.equal(await page.locator(".nav-group").count(), 3);
    // Simulation now lives in the Test e demo page (not in the top bar).
    assert.equal(await page.locator("#sim-manage").count(), 0);
    await page.locator('[data-view-target="lab"]').click();
    await page.locator('[data-view="lab"].active').waitFor();
    await page.locator("#sim-load").click();
    await page.waitForFunction(() => /\d/.test(document.getElementById("sim-status").textContent), null, { timeout: 15000 });
    await page.locator("#sim-remove").click();
    // Local real test: no decoy is configured in the test app, so the UI must show a readable cause (no crash).
    await page.locator("#lab-test-once").click();
    await page.waitForFunction(() => /non configurato|not configured/.test(document.getElementById("lab-test-msg").textContent), null, { timeout: 15000 });
    // The source-IP table lists the real events seeded by the test (RFC 5737 addresses).
    await page.locator("#lab-sources-refresh").click();
    await page.waitForFunction(() => document.querySelectorAll("#lab-sources-body tr").length >= 1, null, { timeout: 15000 });
    // One-click demo: loads the incident scenario and lands on the dashboard with real + simulated data.
    await page.locator("#lab-demo").click();
    await page.waitForFunction(() => document.getElementById("data-scope").value === "all", null, { timeout: 15000 });
    await page.locator('[data-view="dashboard"].active').waitFor();
    await page.request.delete(baseURL + "/api/v1/simulation", { headers: { "X-Aegis-Operator-Key": "operator-test-key" } });
    await page.locator('[data-view-target="dashboard"]').click();
    await page.locator('[data-view-target="data"]').click();
    await page.locator('[data-view="data"].active').waitFor();
    await page.locator("#data-db .fact").first().waitFor();

    const [download] = await Promise.all([page.waitForEvent("download"), page.locator("#data-export").click()]);
    const archive = await download.path();
    assert.ok(/aegis-archive-.*\.db$/.test(download.suggestedFilename()), download.suggestedFilename());
    assert.ok(archive);
    await page.waitForFunction(() => /SHA-256/.test(document.getElementById("data-message").textContent));

    // Destructive actions are guarded by a typed confirmation.
    assert.equal(await page.locator("#data-reset-run").isDisabled(), true);
    assert.equal(await page.locator("#data-import-run").isDisabled(), true);
    await page.locator("#data-reset-confirm").fill("AZZERA");
    assert.equal(await page.locator("#data-reset-run").isDisabled(), false);
    await page.locator("#data-reset-run").click();
    await page.waitForFunction(() => document.querySelector("#data-db .fact strong")?.textContent === "0");

    // Import: verify first, then restore after typing the confirmation word.
    await page.locator("#data-import-file").setInputFiles(archive);
    await page.locator("#data-import-check").click();
    await page.waitForFunction(() => /catena di hash integra|hash chain intact/.test(document.getElementById("data-message").textContent));
    await page.locator("#data-import-confirm").fill("RIPRISTINA");
    assert.equal(await page.locator("#data-import-run").isDisabled(), false);
    await page.locator("#data-import-run").click();
    await page.waitForFunction(() => document.querySelector("#data-db .fact strong")?.textContent !== "0");
    assert.deepEqual(jsErrors, []);
    console.log("DATA SMOKE OK");
  } catch (error) {
    console.error("DATA SMOKE FAIL: " + (error && error.stack ? error.stack : error));
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
