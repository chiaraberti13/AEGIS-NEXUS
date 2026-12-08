// Attack Map browser smoke (Node Playwright, CommonJS).
// Usage: node map_smoke.cjs <baseURL-with-data> <baseURL-empty> <baseURL-private-only> [screenshotDir]
// Covers: real base map (land + borders), markers/clusters, tooltip, detail card, cluster zoom,
// heatmap, replay, zoom/reset/keyboard, empty/GeoIP-off states, EN/IT, mobile reflow, and that
// the page never contacts an origin other than the collector (no map tiles, no CDN).
const { chromium } = require("playwright");
const assert = require("node:assert/strict");

const [dataURL, emptyURL, privateURL, shotDir] = process.argv.slice(2);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const box = async (page) => (await page.getAttribute("#attack-map", "viewBox")).split(" ").map(Number);

async function open(browser, url, viewport) {
  const context = await browser.newContext({ viewport, deviceScaleFactor: 1 });
  const page = await context.newPage();
  const errors = [];
  const foreign = [];
  page.on("pageerror", (e) => errors.push(String(e.message || e)));
  page.on("request", (r) => { if (!r.url().startsWith(new URL(url).origin) && !r.url().startsWith("data:")) foreign.push(r.url()); });
  await page.goto(url);
  await page.waitForSelector("#attack-map .map-land", { state: "attached" });
  return { context, page, errors, foreign };
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    // ── map with geolocated data ──
    let { context, page, errors, foreign } = await open(browser, dataURL, { width: 1280, height: 900 });
    await page.waitForSelector("#map-points .map-marker", { timeout: 15000 });
    const landLen = await page.getAttribute("#attack-map .map-land", "d").then((d) => d.length);
    const borderLen = await page.getAttribute("#attack-map .map-borders", "d").then((d) => d.length);
    assert.ok(landLen > 20000, "real land geometry expected, got " + landLen);
    assert.ok(borderLen > 5000, "country borders expected, got " + borderLen);
    const markers = await page.locator("#map-points .map-marker").count();
    assert.ok(markers >= 5, "markers: " + markers);
    assert.ok(await page.locator("#map-points .map-marker.is-cluster").count() >= 1, "nearby European origins must cluster");
    assert.equal(await page.locator("#map-overlay").isHidden(), true, "no overlay when data is mapped");
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-desktop.png" });

    // tooltip on hover of a single marker
    const single = page.locator("#map-points .map-marker:not(.is-cluster)").first();
    await single.hover();
    await page.waitForSelector("#map-tooltip:not([hidden])");
    assert.ok((await page.textContent("#map-tooltip")).length > 10);

    // detail card with filter + IP pivot, built via textContent (no HTML injection)
    await single.click();
    await page.waitForSelector("#map-detail:not([hidden])");
    assert.ok(await page.locator("#map-detail button").count() >= 2);
    assert.ok(await page.locator("#map-detail .ip-chip").count() >= 1, "top source IP pivots expected");
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-detail.png" });

    // cluster click zooms in
    const before = (await box(page))[2];
    await page.locator("#map-points .map-marker.is-cluster").first().click();
    await sleep(200);
    assert.ok((await box(page))[2] < before, "cluster click must zoom");
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-cluster-zoom.png" });

    // controls
    await page.click("#map-reset");
    assert.ok(Math.abs((await box(page))[2] - 1000) < 1);
    await page.click("#map-zoom-in");
    assert.ok((await box(page))[2] < 1000);
    await page.click("#map-reset");
    await page.focus("#attack-map");
    await page.keyboard.press("+");
    assert.ok((await box(page))[2] < 1000, "keyboard zoom");
    await page.keyboard.press("0");
    assert.ok(Math.abs((await box(page))[2] - 1000) < 1);

    // drag to pan when zoomed
    await page.click("#map-zoom-in");
    const b0 = await box(page);
    const r = await page.locator("#attack-map").boundingBox();
    await page.mouse.move(r.x + r.width / 2, r.y + r.height / 2);
    await page.mouse.down();
    await page.mouse.move(r.x + r.width / 2 + 80, r.y + r.height / 2 + 20, { steps: 6 });
    await page.mouse.up();
    const b1 = await box(page);
    assert.ok(Math.abs(b1[0] - b0[0]) > 1 || Math.abs(b1[1] - b0[1]) > 1, "drag must pan");
    await page.click("#map-reset");

    // heatmap
    await page.click("#map-heat-toggle");
    assert.ok(await page.locator("#map-heat circle").count() >= 5, "heat blobs");
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-heat.png" });
    await page.click("#map-heat-toggle");
    assert.equal(await page.locator("#map-heat circle").count(), 0);

    // replay
    assert.equal(await page.isDisabled("#map-replay"), false);
    await page.click("#map-replay");
    await page.waitForSelector("#map-replay-controls:not([hidden])");
    assert.ok((await page.textContent("#map-replay-label")).includes("UTC"));
    await page.click("#map-replay");
    await page.waitForSelector("#map-replay-controls", { state: "hidden" });

    // language switch re-renders map text
    await page.click(".top-actions [data-lang-toggle]");
    const lang = await page.evaluate(() => document.querySelector("#map-replay").textContent);
    assert.ok(lang.length > 0);
    // accessibility: markers expose names, svg is a focusable named group
    const label = await page.locator("#map-points .map-marker").first().getAttribute("aria-label");
    assert.ok(label && label.length > 3);
    assert.equal(await page.getAttribute("#attack-map", "role"), "group");
    assert.deepEqual(errors, [], "page errors: " + errors.join("; "));
    assert.deepEqual(foreign, [], "external requests: " + foreign.join(", "));
    await context.close();

    // ── mobile reflow ──
    ({ context, page, errors, foreign } = await open(browser, dataURL, { width: 390, height: 844 }));
    await page.waitForSelector("#map-points .map-marker", { timeout: 15000 });
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(overflow <= 1, "horizontal overflow on mobile: " + overflow);
    const stage = await page.locator("#map-stage").boundingBox();
    assert.ok(stage.width <= 390 && stage.height >= 200, "mobile stage size " + JSON.stringify(stage));
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-mobile.png" });
    assert.deepEqual(errors, []);
    await context.close();

    // ── empty database: base map + informative state ──
    ({ context, page, errors, foreign } = await open(browser, emptyURL, { width: 1280, height: 900 }));
    await page.waitForSelector("#map-overlay:not([hidden])", { timeout: 15000 });
    assert.ok((await page.textContent("#map-overlay")).length > 10);
    assert.ok((await page.getAttribute("#attack-map .map-land", "d")).length > 20000, "base map visible even when empty");
    assert.equal(await page.isDisabled("#map-replay"), true);
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-empty.png" });
    assert.deepEqual(errors, []);
    await context.close();

    // ── private-only events, GeoIP off: explains how to enable ──
    ({ context, page, errors, foreign } = await open(browser, privateURL, { width: 1280, height: 900 }));
    await page.waitForSelector("#map-overlay:not([hidden])", { timeout: 15000 });
    const text = await page.textContent("#map-overlay");
    assert.ok(/aegisctl geoip/.test(text), "GeoIP hint expected: " + text);
    await page.waitForSelector("#map-geoip-hint:not([hidden])", { timeout: 5000 });
    assert.ok(/aegisctl geoip install-dbip/.test(await page.textContent("#map-geoip-hint")), "persistent GeoIP hint");
    if (shotDir) await page.locator("#map-stage").screenshot({ path: shotDir + "/map-nogeo.png" });
    await page.click(".top-actions [data-lang-toggle]");
    await sleep(100);
    assert.notEqual(await page.textContent("#map-overlay"), text, "overlay must follow language");
    assert.deepEqual(errors, []);
    await context.close();

    // ── error state: collector fails ──
    ({ context, page, errors } = await open(browser, emptyURL, { width: 1280, height: 900 }));
    await page.route("**/api/v1/geo/attacks*", (route) => route.fulfill({ status: 500, body: "{}" }));
    await page.reload();
    await page.waitForSelector("#map-overlay:not([hidden])", { timeout: 15000 });
    await page.waitForFunction(() => document.querySelector("#map-overlay button"), null, { timeout: 15000 });
    await context.close();
    console.log("MAP SMOKE OK");
  } catch (e) {
    console.error("MAP SMOKE FAIL: " + (e && e.stack ? e.stack : e));
    process.exit(1);
  } finally {
    await browser.close();
  }
})();
