"use strict";

// Pure helper (no DOM) so the grouping rule is unit-testable in Node.
export const SEVERITY_RANK = {critical: 4, high: 3, medium: 2, low: 1, info: 0};

// Alerts raised by the same rule from the same source are the same story told
// many times. Group them so the queue shows one row per story (with a count)
// instead of dozens of identical rows. The row opens its most recent alert.
export function groupAlerts(items) {
  const groups = new Map();
  items.forEach((item) => {
    const key = String(item.rule_id) + "|" + String(item.source_ip || "");
    let group = groups.get(key);
    if (!group) {
      group = {key, latest: item, items: [], occurrences: 0, severity: item.severity};
      groups.set(key, group);
    }
    group.items.push(item);
    group.occurrences += Number(item.occurrence_count || 1);
    if (String(item.last_seen) > String(group.latest.last_seen)) group.latest = item;
    const rank = (value) => SEVERITY_RANK[String(value || "info").toLowerCase()] ?? 0;
    if (rank(item.severity) > rank(group.severity)) group.severity = item.severity;
  });
  const rank = (value) => SEVERITY_RANK[String(value || "info").toLowerCase()] ?? 0;
  return [...groups.values()].sort(
    (a, b) => rank(b.severity) - rank(a.severity) || String(b.latest.last_seen).localeCompare(String(a.latest.last_seen))
  );
}
