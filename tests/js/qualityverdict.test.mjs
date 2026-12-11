import test from "node:test";
import assert from "node:assert/strict";
import { qualityVerdict } from "../../src/aegis_nexus/static/qualityverdict.js";

test("no counters or all zero is ok", () => {
  assert.equal(qualityVerdict(undefined).level, "ok");
  assert.equal(qualityVerdict({events_with_truncation: 0, dropped_keys: 0}).problems, 0);
});

test("any loss-type counter raises a warning and is listed", () => {
  const v = qualityVerdict({events_with_truncation: 3, dropped_keys: 1, events_with_sensor_rejection: 0});
  assert.equal(v.level, "warn");
  assert.equal(v.problems, 2);
  assert.deepEqual(v.keys.sort(), ["dropped_keys", "events_with_truncation"]);
});

test("credential redaction is protective, never a warning", () => {
  assert.equal(qualityVerdict({events_with_credential_redaction: 115}).level, "ok");
});
