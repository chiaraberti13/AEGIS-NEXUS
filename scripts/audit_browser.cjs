// Audit browser stage. Usage: node audit_browser.cjs <baseURL> <shotsDir> <viewportsJSON>
// Prints ONE JSON line: per-viewport screenshots, JS errors, overflow, basic a11y findings,
// Attack Map interaction results (heatmap, zoom, tooltip, replay, filter) and nav results.
const { chromium } = require("playwright");
const [baseURL, shots, vpJson] = process.argv.slice(2);
const viewports = JSON.parse(vpJson);
const VIEWS = ["dashboard", "alerts", "iocs", "investigate", "cases", "relations", "audit", "health"];

(async () => {
  const browser = await chromium.launch({ headless: true, args: ["--no-sandbox"] });
  const out = { viewports: {}, navErrors: [], navVisited: 0 };
  try {
    for (const [name, [w, h]] of Object.entries(viewports)) {
      const page = await browser.newPage({ viewport: { width: w, height: h } });
      const errors = [];
      page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
      page.on("console", (m) => { if (m.type() === "error" && !/HTTP 4\d\d/.test(m.text())) errors.push("console: " + m.text()); });
      await page.addInitScript(() => localStorage.setItem("aegis-include-sim", "true"));
      await page.goto(baseURL, { waitUntil: "domcontentloaded" });
      await page.waitForTimeout(2500);
      const file = `${shots}/${name}.png`;
      await page.screenshot({ path: file, fullPage: false });
      const metrics = await page.evaluate(() => {
        const findings = [];
        if (!document.documentElement.lang) findings.push("html lang missing");
        const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
        const dup = ids.filter((v, i) => ids.indexOf(v) !== i);
        if (dup.length) findings.push("duplicate ids: " + [...new Set(dup)].slice(0, 5).join(","));
        document.querySelectorAll("button").forEach((b) => {
          if (!(b.textContent || "").trim() && !b.getAttribute("aria-label") && !b.title) findings.push("button without name: " + (b.id || b.className));
        });
        document.querySelectorAll("img").forEach((i) => { if (!i.hasAttribute("alt")) findings.push("img without alt"); });
        document.querySelectorAll("input,select,textarea").forEach((i) => {
          if (i.type === "hidden") return;
          const labelled = i.getAttribute("aria-label") || i.getAttribute("aria-labelledby") || i.labels?.length || i.title;
          if (!labelled) findings.push("unlabelled control: " + (i.id || i.name || i.type));
        });
        return { sw: document.documentElement.scrollWidth, findings: [...new Set(findings)],
                 markers: document.querySelectorAll(".map-marker").length };
      });
      const res = { screenshot: file, errors, width: w, scrollWidth: metrics.sw, overflowX: metrics.sw > w + 1,
                    a11y: metrics.findings, mapMarkers: metrics.markers };
      if (name === "desktop") {
        // Attack Map interactions: heatmap, zoom, reset, tooltip, replay.
        const steps = [];
        const click = async (sel, label) => { try { await page.click(sel, { timeout: 2000 }); steps.push(label + ":ok"); } catch (e) { steps.push(label + ":FAIL"); errors.push("map " + label + " failed"); } };
        await click("#map-heat-toggle", "heat");
        await click("#map-zoom-in", "zoom-in");
        await click("#map-zoom-out", "zoom-out");
        await click("#map-reset", "reset");
        try {
          await page.hover(".map-marker", { timeout: 2000 });
          const visible = await page.locator("#map-tooltip").isVisible();
          steps.push("tooltip:" + (visible ? "ok" : "FAIL"));
          if (!visible) errors.push("map tooltip not shown");
        } catch { steps.push("tooltip:FAIL"); errors.push("map tooltip hover failed"); }
        try {
          if (await page.locator("#map-replay").isEnabled()) { await page.click("#map-replay"); steps.push("replay:ok"); }
          else steps.push("replay:disabled");
        } catch { steps.push("replay:FAIL"); }
        res.mapSteps = steps;
        // Real-time map: with no interaction, the map must re-request its data on the 5 s console poll and the
        // feed KPI must follow new simulated events.
        const mapRequests = [];
        page.on("request", (r) => { if (r.url().includes("/api/v1/geo/attacks")) mapRequests.push(Date.now()); });
        const kpi = () => page.$eval("#kpi-events", (e) => Number(e.textContent.trim()) || 0).catch(() => 0);
        const kpiBefore = await kpi();
        await page.evaluate((base) => fetch(base + "/api/v1/simulation/tick", {method: "POST", headers: {"Content-Type": "application/json"}, body: '{"count":40}'}), baseURL);
        await page.waitForTimeout(11000);
        res.mapTickerItems = await page.locator('.map-ticker-item').count();
        res.mapLive = { requests: mapRequests.length, kpiBefore, kpiAfter: await kpi() };
        // Simulation dialog.
        await page.click('[data-view-target="lab"]');
        await page.waitForTimeout(700);
        res.simDialog = (await page.textContent("#sim-status")) || "";
        await page.screenshot({ path: `${shots}/desktop-sim-dialog.png` });
        await page.click('[data-view-target="dashboard"]');
        // Navigation through every view (a missing import/ref surfaces as pageerror).
        for (const view of VIEWS) {
          try {
            await page.click(`[data-view-target="${view}"]`, { timeout: 3000 });
            await page.waitForTimeout(400);
            const active = await page.locator(`section[data-view="${view}"]`).evaluate((n) => n.classList.contains("active"));
            if (!active) out.navErrors.push(view + ": section not active");
            await page.screenshot({ path: `${shots}/view-${view}.png` });
            out.navVisited += 1;
          } catch (e) { out.navErrors.push(view + ": " + String(e.message).split("\n")[0]); }
        }
        out.navErrors.push(...errors.filter((e) => e.startsWith("pageerror")));
      }
      out.viewports[name] = res;
      await page.close();
    }
  } finally { await browser.close(); }
  console.log(JSON.stringify(out));
})().catch((e) => { console.error(String(e)); process.exit(1); });
