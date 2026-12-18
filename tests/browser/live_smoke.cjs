// Real capture in the Dashboard ingestion strip, against a simulated host agent.
// Usage: node live_smoke.cjs <baseURL> <operatorKey> <agentStageFile>
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");

const [baseURL, key, marker] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage();
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(String(err && err.message ? err.message : err)));
    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.fill("#operator-key", key);
    await page.press("#operator-key", "Enter");
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
    await page.locator('[data-view="dashboard"].active #sim-banner #live-enable').waitFor();
    assert.equal(await page.locator(".live-card").count(), 0, "the separate capture card is back");
    assert.equal(await page.locator("#sim-banner #live-badge").count(), 1);
    assert.equal(await page.locator("#live-disable").isVisible(), false);
    assert.equal(await page.locator("#live-output").isVisible(), false);

    // Missing agent: start blocked and recovery instructions visible.
    await page.waitForFunction(() => !document.getElementById("live-install").hidden, null, {timeout: 10000});
    assert(await page.locator("#live-enable").isDisabled());
    assert.match(await page.locator("#live-install code").textContent(), /control-agent install/);
    assert(await page.locator("#live-panel").evaluate((n) => n.open));

    fs.writeFileSync(marker, "local");
    await page.waitForFunction(() => !document.getElementById("live-enable").disabled, null, {timeout: 30000});
    await page.locator("#live-panel-title").click();
    assert.equal(await page.locator("#live-panel").evaluate((n) => n.open), false);
    assert.equal(await page.locator("#live-install").isVisible(), false);
    assert.equal(await page.locator("#live-confirm-field").count(), 0);

    // One click: panel opens, streamed preflight visible, repeat click prevented.
    await page.locator("#live-enable").click();
    assert(await page.locator("#live-enable").isDisabled());
    assert(await page.locator("#live-panel").evaluate((n) => n.open));
    await page.waitForFunction(() => /Preflight: checking/.test(document.getElementById("live-output").textContent), null, {timeout: 20000});
    assert(await page.locator("#live-output").isVisible());
    fs.writeFileSync(marker, "fail");
    await page.waitForFunction(() => /Preflight failed/.test(document.getElementById("live-output").textContent), null, {timeout: 20000});
    assert.match(await page.locator("#live-msg").textContent(), /Non riuscito|Failed/);
    assert(await page.locator("#live-output").isVisible());
    assert.equal(await page.locator("#live-enable").isDisabled(), false);
    assert.equal(await page.locator("#live-disable").isVisible(), false);

    // Try again after resolving the simulated failure; success swaps in Stop.
    fs.writeFileSync(marker, "local");
    await page.locator("#live-enable").click();
    await page.waitForFunction(() => /Preflight: checking/.test(document.getElementById("live-output").textContent), null, {timeout: 20000});
    fs.writeFileSync(marker, "success");
    await page.waitForFunction(() => !document.getElementById("live-disable").hidden && !document.getElementById("live-disable").disabled, null, {timeout: 20000});
    assert.equal(await page.locator("#live-enable").isVisible(), false);
    assert.doesNotMatch(await page.locator("#live-badge").textContent(), /Internet/);

    // Stop: wait for actual reported local state and successful outcome.
    await page.locator("#live-disable").click();
    fs.writeFileSync(marker, "stop");
    await page.waitForFunction(() => /Restored local state/.test(document.getElementById("live-output").textContent), null, {timeout: 20000});
    assert.equal(await page.locator("#live-disable").isVisible(), false);
    assert.equal(await page.locator("#live-enable").isDisabled(), false);
    assert.match(await page.locator("#live-msg").textContent(), /Completato|Done/);
    assert.deepEqual(jsErrors, [], "page errors: " + jsErrors.join(" | "));
    console.log("live smoke ok");
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error); process.exit(1); });
