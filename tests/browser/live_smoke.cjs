// Real capture inside the Dashboard ingestion strip (no separate card): no agent → install hint; agent online → one click → request queued; exposed → the strip offers "Stop real capture".
// Usage: node live_smoke.cjs <baseURL> <operatorKey> <markAgentOnlineFile>
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const fs = require("node:fs");

const [baseURL, key, beatMarker] = process.argv.slice(2);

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
    // real capture is part of the ingestion strip (owner request 2026-12-13): no separate card, same row as Pause/Start
    await page.locator('[data-view="dashboard"].active #sim-banner #live-enable').waitFor();
    assert.equal(await page.locator(".live-card").count(), 0, "the separate real-capture card is back");
    assert.equal(await page.locator("#sim-banner #live-badge").count(), 1);
    assert.equal(await page.locator("#live-disable").isVisible(), false, "stop must be hidden while local");
    // 0) the result box must really be hidden until needed: `.data-actions` etc. set
    //    `display`, which silently overrides the `hidden` attribute unless a global [hidden] rule exists (owner photo, 2026-12-13)
    for (const id of ["live-output"]) {
      assert.equal(await page.locator("#" + id).isVisible(), false, id + " is visible before it was asked for");
    }
    // 1) no agent: actions disabled, install command visible
    await page.waitForFunction(() => document.getElementById("live-install").hidden === false, null, { timeout: 10000 });
    assert.equal(await page.locator("#live-enable").isDisabled(), true);
    assert.match(await page.locator("#live-install code").textContent(), /control-agent install/);
    assert.equal(await page.locator("#live-panel").evaluate((n) => n.open), true, "the panel must open to explain the missing agent");
    // 2) agent comes online (the test writes the heartbeat the host agent would send)
    fs.writeFileSync(beatMarker, "127.0.0.1");
    await page.waitForFunction(() => document.getElementById("live-enable").disabled === false, null, { timeout: 30000 });
    // the panel is a collapsible details: closing it by hand sticks (the next poll must not reopen it)
    await page.locator("#live-panel-title").click();
    assert.equal(await page.locator("#live-panel").evaluate((n) => n.open), false);
    await page.waitForTimeout(500);
    assert.equal(await page.locator("#live-install").isVisible(), false, "install hint must be hidden when closed");
    // 3) ONE click starts it: no typed word, no second confirmation step (owner request 2026-12-13)
    assert.equal(await page.locator("#live-confirm-field").count(), 0, "the typed confirmation is back");
    await page.locator("#live-enable").click();
    await page.waitForFunction(() => /Richiesta inviata|Request sent|In corso|In progress/.test(document.getElementById("live-msg").textContent), null, { timeout: 15000 });
    // 4) once the decoys are exposed the strip offers the stop button instead of the start button
    fs.writeFileSync(beatMarker, "0.0.0.0");
    await page.waitForFunction(() => document.getElementById("live-disable").hidden === false, null, { timeout: 30000 });
    assert.equal(await page.locator("#sim-banner #live-disable").isVisible(), true);
    assert.equal(await page.locator("#live-enable").isVisible(), false, "start must be hidden while exposed");
    assert.deepEqual(jsErrors, [], "page errors: " + jsErrors.join(" | "));
    console.log("live smoke ok");
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error); process.exit(1); });
