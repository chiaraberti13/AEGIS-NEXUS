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
    await page.locator('[data-view-target="data"]').click();
    await page.locator('[data-view="data"].active').waitFor();
    await page.locator("#data-db .fact").first().waitFor();
    assert.match(await page.locator("#data-ingest-state").textContent(), /In esecuzione|Running/);

    await page.locator("#data-ingest-stop").click();
    await page.waitForFunction(() => /pausa|paused/i.test(document.getElementById("data-ingest-state").textContent));
    await page.locator("#data-ingest-start").click();
    await page.waitForFunction(() => /In esecuzione|Running/.test(document.getElementById("data-ingest-state").textContent));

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
