// Deterministic UI state/logic regression check using the production modules.
// No browser or real host capture is started. The real-browser smoke separately
// exercises these controls against the collector.
const assert = require("node:assert/strict");
const path = require("node:path");
const os = require("node:os");
const fs = require("node:fs");
const {pathToFileURL} = require("node:url");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "aegis-live-ui-"));
process.on("exit", () => fs.rmSync(dir, {recursive:true, force:true}));

(async () => {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) elements.set(id, {
      textContent: "", className: "", hidden: false, disabled: false, open: false,
      value: "real", scrollHeight: 0, scrollTop: 0, clientHeight: 0,
      addEventListener(name, fn) { this[name] = fn; },
    });
    return elements.get(id);
  }
  global.document = {
    hidden: false,
    getElementById: element,
    querySelector: () => ({addEventListener() {}}),
    addEventListener() {},
  };
  element("operator-gate").hidden = true;
  global.window = {addEventListener() {}};
  global.localStorage = {getItem: () => "en"};
  global.sessionStorage = {getItem: () => ""};
  global.setTimeout = () => 1;
  global.clearTimeout = () => {};
  require(path.resolve(__dirname, "../../src/aegis_nexus/static/i18n.js"));

  let status = {agent: {online: false, seen: false}, exposure: {exposed: null}, request: null, last_result: null};
  let offline = false;
  let received = [];
  let releasePost;
  global.fetch = async (url, options = {}) => {
    if (offline) throw Error("not reachable");
    if (options.method === "POST") {
      received.push(JSON.parse(options.body));
      await new Promise((resolve) => { releasePost = resolve; });
    }
    return {ok: true, json: async () => status};
  };

  // Mark the copied production module files as ESM for Node 18/20 as well.
  fs.writeFileSync(path.join(dir, "package.json"), '{"type":"module"}');
  for (const file of ["live.js", "core.js"]) fs.copyFileSync(path.resolve(__dirname, "../../src/aegis_nexus/static", file), path.join(dir, file));
  const {initLive, loadLive} = await import(pathToFileURL(path.join(dir, "live.js")).href);
  initLive();
  assert(element("live-enable").disabled, "guard controls before any status");
  assert(element("live-check").disabled);
  await loadLive();
  assert.equal(element("live-panel").open, true);
  assert.equal(element("live-install").hidden, false);

  status.agent = {online: true, seen: true};
  status.exposure.exposed = false;
  await loadLive();
  assert.equal(element("live-enable").disabled, false);
  assert.equal(element("live-disable").hidden, true);
  element("live-panel").open = false;
  const start = element("live-enable").click();
  assert.equal(element("live-panel").open, true, "open progress on click");
  assert(element("live-enable").disabled, "prevent duplicate submission");
  await element("live-enable").click();
  assert.deepEqual(received, [{action:"enable", confirm:"EXPOSE"}]);
  status.request = {id:"r1", state:"running", action:"enable", output:"Checking egress guard\nChecking sensors"};
  releasePost();
  await start;
  assert.match(element("live-msg").textContent, /In progress/);
  assert.equal(element("live-output").hidden, false);
  assert.match(element("live-output").textContent, /Checking egress guard/);
  assert(element("live-enable").disabled);

  // Simulate collector downtime; cached status cannot re-enable controls.
  offline = true;
  await loadLive();
  assert.equal(element("live-badge").textContent, "State unknown");
  assert(element("live-enable").disabled);
  offline = false;
  status.request = null;
  status.last_result = {id:"r1", action:"enable", ok:false, output:"Firewall check failed"};
  await loadLive();
  assert.match(element("live-msg").textContent, /Failed/);
  assert.equal(element("live-output").textContent, "Firewall check failed");
  assert.equal(element("live-enable").disabled, false);

  // A stale request without a matching result must not inherit the previous result.
  status.request = {id:"expired", action:"enable", state:"pending"};
  await loadLive();
  status.request = null;
  await loadLive();
  assert.match(element("live-msg").textContent, /No result/);
  assert(element("live-output").hidden);

  // External bind is not evidence of Internet reachability; allow stop.
  status.exposure.exposed = true;
  status.last_result = {id:"r2", action:"enable", ok:true, output:"Checks passed"};
  await loadLive();
  assert(!element("live-badge").textContent.includes("Internet"));
  assert.equal(element("live-enable").hidden, true);
  assert.equal(element("live-disable").disabled, false);
  const stop = element("live-disable").click();
  assert.deepEqual(received[1], {action:"disable"});
  status.request = {id:"r3", action:"disable", state:"running", output:"Restoring local bind"};
  releasePost();
  await stop;
  assert(element("live-disable").disabled);
  status.request = null;
  status.last_result = {id:"r3", action:"disable", ok:true, output:"Local only"};
  status.exposure.exposed = false;
  await loadLive();
  assert.equal(element("live-enable").hidden, false);
  assert.equal(element("live-enable").disabled, false);

  // An online agent with unknown actual runtime may recover local-only but not expose.
  status.exposure.exposed = null;
  await loadLive();
  assert.equal(element("live-enable").disabled, true);
  assert.equal(element("live-disable").disabled, false);
  console.log("live UI logic ok");
})().catch((error) => {console.error(error); process.exit(1);});
