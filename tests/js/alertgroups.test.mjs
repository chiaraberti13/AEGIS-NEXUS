import test from "node:test";
import assert from "node:assert/strict";
import { groupAlerts } from "../../src/aegis_nexus/static/alertgroups.js";

const mk = (id, rule, ip, severity, last, n = 1) => ({id, rule_id: rule, source_ip: ip, severity, last_seen: last, occurrence_count: n});

test("same rule and source collapse into one group with summed occurrences", () => {
  const groups = groupAlerts([
    mk("a", "r1", "1.1.1.1", "medium", "2026-12-01T10:00:00Z", 2),
    mk("b", "r1", "1.1.1.1", "medium", "2026-12-01T11:00:00Z", 3),
    mk("c", "r1", "2.2.2.2", "medium", "2026-12-01T09:00:00Z"),
  ]);
  assert.equal(groups.length, 2);
  const merged = groups.find((g) => g.items.length === 2);
  assert.equal(merged.occurrences, 5);
  assert.equal(merged.latest.id, "b");
});

test("groups are ordered by severity then recency, and take the highest severity", () => {
  const groups = groupAlerts([
    mk("low", "r2", "3.3.3.3", "low", "2026-12-02T00:00:00Z"),
    mk("old-high", "r3", "4.4.4.4", "high", "2026-12-01T00:00:00Z"),
    mk("mix1", "r4", "5.5.5.5", "low", "2026-12-03T00:00:00Z"),
    mk("mix2", "r4", "5.5.5.5", "critical", "2026-12-01T00:00:00Z"),
  ]);
  assert.deepEqual(groups.map((g) => g.severity), ["critical", "high", "low"]);
});

test("empty input yields no groups", () => {
  assert.deepEqual(groupAlerts([]), []);
});
