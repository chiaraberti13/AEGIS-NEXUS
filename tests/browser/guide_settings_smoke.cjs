// Command guide + Credentials & configuration + first-access (one-time token) browser smoke.
// Usage: node guide_settings_smoke.cjs <baseURL> <setupToken>
const { chromium } = require("playwright");
const assert = require("node:assert/strict");

const [baseURL, setupToken] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    // ---- first access: the installer's one-time token signs the browser in without typing the key ----
    const page = await browser.newPage({ permissions: [] });
    const jsErrors = [];
    page.on("pageerror", (err) => jsErrors.push(String(err && err.message ? err.message : err)));
    await page.goto(baseURL + "#setup=" + setupToken, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
    await page.waitForFunction(() => document.getElementById("operator-gate").hidden === true, null, { timeout: 15000 });
    assert.equal(await page.evaluate(() => window.location.hash), "", "the token must be removed from the address bar");
    // The token is single-use: a second browser with the same token falls back to the key prompt.
    const second = await browser.newPage();
    await second.goto(baseURL + "#setup=" + setupToken, { waitUntil: "domcontentloaded" });
    await second.getByRole("dialog").waitFor({ state: "visible", timeout: 15000 });

    // ---- command guide: search, filter and copy ----
    await page.locator('.nav-item[data-view-target="guide"]').click();
    await page.locator('[data-view="guide"].active').waitFor();
    await page.locator(".cmd-entry").first().waitFor();
    const total = await page.locator(".cmd-entry").count();
    assert.ok(total >= 40, "catalog should list every command, got " + total);
    await page.locator("#guide-search").fill("backup");
    await page.waitForFunction((n) => document.querySelectorAll(".cmd-entry").length < n, total);
    const names = await page.locator(".cmd-entry h4").allTextContents();
    assert.ok(names.some((n) => /backup/i.test(n)), names.join(" | "));
    await page.locator("#guide-search").fill("zzzz-nessuno");
    await page.waitForFunction(() => document.getElementById("guide-empty").hidden === false);
    await page.locator("#guide-search").fill("");
    await page.locator("#guide-where").selectOption("ui");
    await page.waitForFunction(() => document.querySelectorAll(".cmd-where-terminal").length === 0);
    await page.locator("#guide-where").selectOption("");
    // loadGuide() re-renders asynchronously: wait for the full list to be back before clicking,
    // otherwise the click can land on an entry of the previous (filtered) list (TST-01).
    await page.waitForFunction((n) => document.querySelectorAll(".cmd-entry").length === n, total);
    await page.locator(".cmd-code button").first().click();
    await page.waitForFunction(() => /✓|copia/i.test(document.querySelector(".cmd-code button").textContent));
    // A UI entry offers a button that opens the right page.
    await page.locator("#guide-search").fill("esportare");
    // Wait for the filtered render (every remaining entry matches) before picking the first button.
    await page.waitForFunction((n) => {
      const entries = [...document.querySelectorAll(".cmd-entry")];
      return entries.length > 0 && entries.length < n && entries.every((e) => /esportare/i.test(e.textContent));
    }, total);
    await page.locator(".cmd-entry button:not(.cmd-code button)").first().click();
    await page.locator('[data-view="data"].active').waitFor();

    // ---- credentials & configuration ----
    await page.locator('.nav-item[data-view-target="settings"]').click();
    await page.locator('[data-view="settings"].active').waitFor();
    await page.locator("#settings-access .fact").first().waitFor();
    const text = await page.locator('[data-view="settings"]').innerText();
    assert.ok(!text.includes("operator-test-key") && !text.includes("sensor-secret"), "no secret may be displayed");
    await page.locator("#settings-labgeo").fill("bad entry");
    await page.locator("#settings-labgeo-save").click();
    await page.waitForFunction(() => /non valida|invalid/i.test(document.getElementById("settings-labgeo-msg").textContent));
    await page.locator("#settings-labgeo").fill("10.0.0.0/8=45.46,9.19,Milano lab");
    await page.locator("#settings-labgeo-save").click();
    await page.waitForFunction(() => /Salvato|Saved/.test(document.getElementById("settings-labgeo-msg").textContent));
    await page.waitForFunction(() => /1/.test(document.getElementById("settings-labgeo-source").textContent));
    assert.deepEqual(jsErrors, []);
    console.log("GUIDE SETTINGS OK");
  } catch (error) {
    console.error("GUIDE SETTINGS FAIL: " + (error && error.stack ? error.stack : error));
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
