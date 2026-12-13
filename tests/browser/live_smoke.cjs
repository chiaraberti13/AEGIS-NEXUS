// "Real capture" card in Dashboard: no agent → install hint; agent online → typed confirmation → request queued.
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
    // the card lives on the dashboard, next to the ingestion controls (no navigation needed)
    await page.locator('[data-view="dashboard"].active #live-enable').waitFor();
    // 0) the confirmation form and the result box must really be hidden until needed: `.data-field`/`.data-actions` set
    //    `display`, which silently overrides the `hidden` attribute unless a global [hidden] rule exists (owner photo, 2026-12-13)
    for (const id of ["live-confirm-field", "live-confirm-actions", "live-output"]) {
      assert.equal(await page.locator("#" + id).isVisible(), false, id + " is visible before it was asked for");
    }
    // 1) no agent: actions disabled, install command visible
    await page.waitForFunction(() => document.getElementById("live-install").hidden === false, null, { timeout: 10000 });
    assert.equal(await page.locator("#live-enable").isDisabled(), true);
    assert.match(await page.locator("#live-install code").textContent(), /control-agent install/);
    // 2) agent comes online (the test writes the heartbeat the host agent would send)
    fs.writeFileSync(beatMarker, "go");
    await page.waitForFunction(() => document.getElementById("live-enable").disabled === false, null, { timeout: 30000 });
    // 3) exposure needs the typed word; Italian UI asks for ESPONI
    await page.locator("#live-enable").click();
    await page.locator("#live-confirm-field").waitFor({ state: "visible" });
    assert.equal(await page.locator("#live-confirm-run").isDisabled(), true);
    await page.fill("#live-confirm", "sbagliato");
    assert.equal(await page.locator("#live-confirm-run").isDisabled(), true);
    await page.fill("#live-confirm", "esponi");
    assert.equal(await page.locator("#live-confirm-run").isDisabled(), false);
    await page.locator("#live-confirm-run").click();
    for (const id of ["live-confirm-field", "live-confirm-actions"]) {
      assert.equal(await page.locator("#" + id).isVisible(), false, id + " still visible after confirming");
    }
    await page.waitForFunction(() => /Richiesta inviata|Request sent|In corso|In progress/.test(document.getElementById("live-msg").textContent), null, { timeout: 15000 });
    assert.deepEqual(jsErrors, [], "page errors: " + jsErrors.join(" | "));
    console.log("live smoke ok");
  } finally {
    await browser.close();
  }
})().catch((error) => { console.error(error); process.exit(1); });
