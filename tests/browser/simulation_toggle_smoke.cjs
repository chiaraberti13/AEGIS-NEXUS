// "Include simulation data" toggle smoke test (Node Playwright, CommonJS).
// Usage: node simulation_toggle_smoke.cjs <baseURL>
//
// AN-06: synthetic demo events carry derived.data_mode=simulation and are
// excluded from the dashboard analytics by default. The topbar toggle lets an
// operator include them. With a DB seeded with ONLY simulation events, the
// events KPI must read 0 by default and a positive number once the toggle is
// on, and the dashboard request must then carry include_simulation=true.
const { chromium } = require("playwright");

const baseURL = process.argv[2];

function fail(msg) {
  console.error("SIM TOGGLE FAIL: " + msg);
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 1024 } });
    const dashUrls = [];
    page.on("request", (req) => {
      if (req.url().includes("/api/v1/dashboard")) dashUrls.push(req.url());
    });
    // An explicit stored choice ("off") is always respected.
    await page.addInitScript(() => localStorage.setItem("aegis-data-scope", "real"));
    await page.goto(baseURL, { waitUntil: "domcontentloaded" });
    await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
    await page.waitForFunction(() => document.getElementById("kpi-events") !== null);

    const toggle = await page.$("#data-scope");
    if (!toggle) fail("data-scope selector not found in the control strip");
    if ((await toggle.inputValue()) !== "real") fail("scope should default to real only");

    // Default: simulation-only data is hidden, so the events KPI is 0.
    await page.waitForFunction(() => document.getElementById("kpi-events").textContent.trim() === "0",
      null, { timeout: 10000 }).catch(() => {});
    const before = await page.$eval("#kpi-events", (el) => el.textContent.trim());
    if (before !== "0") fail(`events KPI should be 0 with simulation excluded, got ${before}`);

    // Turn the toggle on; the dashboard should now count the simulation events.
    await toggle.selectOption("all");
    await page.waitForFunction(
      () => Number(document.getElementById("kpi-events").textContent.trim()) > 0,
      null, { timeout: 10000 },
    ).catch(() => {});
    const after = await page.$eval("#kpi-events", (el) => el.textContent.trim());
    if (!(Number(after) > 0)) fail(`events KPI should be > 0 with simulation included, got ${after}`);

    if (!dashUrls.some((u) => /include_simulation=(true|1|yes)/.test(u))) {
      fail("no dashboard request carried include_simulation=true\n  " + dashUrls.join("\n  "));
    }

    // First visit (no stored choice) with a loaded simulation and no real telemetry: shown by default.
    const fresh = await browser.newPage({ viewport: { width: 1280, height: 1024 } });
    await fresh.goto(baseURL, { waitUntil: "domcontentloaded" });
    await fresh.waitForFunction(() => document.getElementById("data-scope")?.value === "all", null, { timeout: 10000 })
      .catch(() => fail("toggle should auto-enable on first visit when only simulation data exists"));

    console.log(`SIM TOGGLE OK: events KPI ${before} -> ${after} when simulation data is included`);
    await browser.close();
    process.exit(0);
  } catch (err) {
    await browser.close();
    fail(String(err && err.message ? err.message : err));
  }
})();
