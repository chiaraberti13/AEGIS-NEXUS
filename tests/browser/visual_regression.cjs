// Visual regression for the main views (Node Playwright, CommonJS) — ROADMAP UX-10.
//
//   node visual_regression.cjs compare <baseURL>   compare against the baselines
//   node visual_regression.cjs update  <baseURL>   re-record API fixture + baselines
//
// Determinism: the backend is not involved in `compare`. Every /api/** response
// comes from the recorded fixture, keyed by method + path + query (origin ignored) (tests/visual/api-fixture.json) and the browser clock is
// frozen at the recording time (manifest.json), so only the frontend rendering
// (HTML/CSS/JS) is under test. `update` must run against a server that holds the
// data to record (e.g. the "incident" simulation loaded in the lab).
// Images are compared inside Chromium with a canvas (no extra dependencies).
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");

const [mode, baseURL] = process.argv.slice(2);
const DIR = path.resolve(__dirname, "..", "visual");
const BASE = path.join(DIR, "baseline");
const FIXTURE = path.join(DIR, "api-fixture.json");
const MANIFEST = path.join(DIR, "manifest.json");
const OUT = process.env.AEGIS_VISUAL_OUT || path.join(require("os").tmpdir(), "aegis-visual-diff");
const KEY = "visual-test-operator-key-0123456789abcdef";
// Tolerance: a pixel differs when any channel moves by more than PIXEL_DELTA;
// a shot fails when more than MAX_RATIO of its pixels differ.
const PIXEL_DELTA = Number(process.env.AEGIS_VISUAL_DELTA || 12); // AEGIS_VISUAL_DELTA=0 for a strict diagnostic run
// 0.25 %: measured text anti-aliasing noise between the recording run and the pytest run is up to 0.18 % on
// two dashboard lines (same text, sub-pixel offset); real layout changes measured 0.64-4.5 % and still fail.
const MAX_RATIO = 0.0025;

const DESKTOP = { width: 1440, height: 900 };
const MOBILE = { width: 390, height: 844 };
const SHOTS = [
  ...["dashboard", "alerts", "cases", "lab", "quality", "health", "data"].map((v) => ({ id: `${v}-it-desktop`, view: v, lang: "it", vp: DESKTOP })),
  { id: "dashboard-en-desktop", view: "dashboard", lang: "en", vp: DESKTOP },
  { id: "quality-en-desktop", view: "quality", lang: "en", vp: DESKTOP },
  { id: "dashboard-it-mobile", view: "dashboard", lang: "it", vp: MOBILE },
  { id: "alerts-it-mobile", view: "alerts", lang: "it", vp: MOBILE },
];

function fail(msg) { console.error("VISUAL REGRESSION FAIL: " + msg); process.exit(1); }

let FIXTURE_DATA = null;

async function record(browser, frozenAt) {
  // One context visits every distinct view so the fixture holds the union of all API calls.
  const fixture = {};
  const ctx = await browser.newContext({ viewport: DESKTOP, locale: "it-IT", timezoneId: "UTC" });
  await ctx.addInitScript((k) => { localStorage.setItem("aegis-lang", "it"); sessionStorage.setItem("aegis-operator-key", k); }, KEY);
  const page = await ctx.newPage();
  page.on("response", async (res) => {
    const u = new URL(res.url());
    if (!u.pathname.startsWith("/api/")) return;
    try {
      const body = await res.body();
      fixture[`${res.request().method()} ${u.pathname}${u.search}`] = {
        status: res.status(), contentType: res.headers()["content-type"] || "application/json", body: body.toString("base64"),
      };
    } catch (_) { /* response body unavailable (redirect/abort) */ }
  });
  await page.clock.install({ time: frozenAt });
  await page.clock.setFixedTime(frozenAt);
  await page.goto(baseURL, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
  for (const v of [...new Set(SHOTS.map((x) => x.view))]) {
    await page.click(`[data-view-target="${v}"]`);
    await page.waitForTimeout(1500);
  }
  await ctx.close();
  fs.writeFileSync(FIXTURE, JSON.stringify(fixture));
  console.log("fixture entries:", Object.keys(fixture).length);
}

async function shoot(browser, shot, frozenAt) {
  const ctx = await browser.newContext({ viewport: shot.vp, deviceScaleFactor: 1, reducedMotion: "reduce", locale: shot.lang === "it" ? "it-IT" : "en-GB", timezoneId: "UTC" });
  await ctx.addInitScript(([l, k]) => { localStorage.setItem("aegis-lang", l); sessionStorage.setItem("aegis-operator-key", k); }, [shot.lang, KEY]);
  await ctx.route("**/api/**", (route) => {
    const req = route.request();
    const u = new URL(req.url());
    const hit = FIXTURE_DATA && FIXTURE_DATA[`${req.method()} ${u.pathname}${u.search}`];
    if (!hit) return route.fallback();
    return route.fulfill({ status: hit.status, contentType: hit.contentType, body: Buffer.from(hit.body, "base64") });
  });
  const page = await ctx.newPage();
  await page.clock.install({ time: frozenAt });
  await page.clock.setFixedTime(frozenAt);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto(baseURL, { waitUntil: "domcontentloaded" });
  await page.waitForSelector('section[data-view="dashboard"].active', { timeout: 20000 });
  if (shot.vp.width < 800) await page.click("#nav-toggle");
  await page.click(`[data-view-target="${shot.view}"]`);
  await page.waitForTimeout(1200);
  const png = await page.screenshot({ animations: "disabled", caret: "hide" });
  await ctx.close();
  return { png, errors };
}

async function diffRatio(browser, a, b) {
  const page = await browser.newPage();
  try {
    return await page.evaluate(async ([x, y, delta]) => {
      const load = (b64) => new Promise((res, rej) => { const i = new Image(); i.onload = () => res(i); i.onerror = rej; i.src = "data:image/png;base64," + b64; });
      const [ia, ib] = await Promise.all([load(x), load(y)]);
      if (ia.width !== ib.width || ia.height !== ib.height) return { size: [ia.width, ia.height, ib.width, ib.height] };
      const px = (img) => { const c = document.createElement("canvas"); c.width = img.width; c.height = img.height; const g = c.getContext("2d"); g.drawImage(img, 0, 0); return g.getImageData(0, 0, img.width, img.height).data; };
      const da = px(ia), db = px(ib);
      let bad = 0;
      for (let i = 0; i < da.length; i += 4) {
        if (Math.abs(da[i] - db[i]) > delta || Math.abs(da[i + 1] - db[i + 1]) > delta || Math.abs(da[i + 2] - db[i + 2]) > delta) bad++;
      }
      return { ratio: bad / (da.length / 4), bad };
    }, [a.toString("base64"), b.toString("base64"), PIXEL_DELTA]);
  } finally { await page.close(); }
}

(async () => {
  if (!["compare", "update"].includes(mode) || !baseURL) fail("usage: visual_regression.cjs compare|update <baseURL>");
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  try {
    if (mode === "update") {
      fs.mkdirSync(BASE, { recursive: true });
      if (fs.existsSync(FIXTURE)) fs.rmSync(FIXTURE);
      const frozenAt = Date.now();
      await record(browser, frozenAt);
      FIXTURE_DATA = JSON.parse(fs.readFileSync(FIXTURE, "utf8"));
      for (const shot of SHOTS) {
        const { png, errors } = await shoot(browser, shot, frozenAt);
        if (errors.length) fail(`${shot.id}: JS errors while recording: ${errors.join("; ")}`);
        fs.writeFileSync(path.join(BASE, shot.id + ".png"), png);
        console.log("baseline", shot.id);
      }
      fs.writeFileSync(MANIFEST, JSON.stringify({ frozenAt, chromium: browser.version(), pixelDelta: PIXEL_DELTA, maxRatio: MAX_RATIO, shots: SHOTS.map((s) => s.id) }, null, 2) + "\n");
      console.log("VISUAL UPDATE OK:", SHOTS.length, "baselines");
      await browser.close(); process.exit(0);
    }
    if (!fs.existsSync(MANIFEST) || !fs.existsSync(FIXTURE)) fail("no baseline recorded (run `update` first)");
    const manifest = JSON.parse(fs.readFileSync(MANIFEST, "utf8"));
    FIXTURE_DATA = JSON.parse(fs.readFileSync(FIXTURE, "utf8"));
    const major = (v) => String(v).split(".")[0];
    if (major(manifest.chromium) !== major(browser.version())) {
      console.log(`VISUAL REGRESSION SKIP: baselines recorded with Chromium ${manifest.chromium}, running ${browser.version()}`);
      await browser.close(); process.exit(3);
    }
    fs.mkdirSync(OUT, { recursive: true });
    const problems = [];
    for (const shot of SHOTS) {
      const { png, errors } = await shoot(browser, shot, manifest.frozenAt);
      if (errors.length) problems.push(`${shot.id}: JS errors: ${errors.join("; ")}`);
      const basePath = path.join(BASE, shot.id + ".png");
      if (!fs.existsSync(basePath)) { problems.push(`${shot.id}: baseline missing`); continue; }
      const r = await diffRatio(browser, fs.readFileSync(basePath), png);
      if (r.size) problems.push(`${shot.id}: size changed ${r.size.join("x")}`);
      else if (r.ratio > manifest.maxRatio) { fs.writeFileSync(path.join(OUT, shot.id + ".actual.png"), png); problems.push(`${shot.id}: ${(r.ratio * 100).toFixed(2)}% pixels differ (max ${(manifest.maxRatio * 100).toFixed(2)}%), actual saved in ${OUT}`); }
      else console.log(`ok ${shot.id} (${(r.ratio * 100).toFixed(3)}% differ)`);
    }
    await browser.close();
    if (problems.length) fail("\n  " + problems.join("\n  "));
    console.log(`VISUAL REGRESSION OK: ${SHOTS.length} views match their baselines`);
    process.exit(0);
  } catch (err) {
    await browser.close().catch(() => {});
    fail(String(err && err.stack ? err.stack : err));
  }
})();
