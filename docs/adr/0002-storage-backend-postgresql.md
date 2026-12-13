# ADR 0002 — StorageBackend abstraction and optional PostgreSQL backend

- Status: **Accepted** (standalone adapter implemented; collector integration deferred)
- Date: 2026-11-24
- Context: planned work item — "Define StorageBackend interface", "Refactor SQLite
  backend behind StorageBackend", "Add optional PostgreSQL backend", "Extend the
  Cycle P migration strategy to PostgreSQL", "Add backend compatibility tests",
  "Document SQLite vs PostgreSQL deployment profiles".

## Context

AEGIS-NEXUS deliberately uses raw SQLite (WAL, no ORM) as a single-node,
file-based store. The Cycle H items propose abstracting storage behind a
`StorageBackend` interface and adding an optional PostgreSQL backend for larger,
multi-node deployments.

Several properties of the current design are tightly coupled to SQLite and would
need careful re-expression on PostgreSQL without changing investigation
semantics:

- the forward-only migration framework keyed on `PRAGMA user_version`, each
  migration in its own `BEGIN IMMEDIATE` with a pre-migration file backup and a
  refusal to open a database written by a newer release;
- the event hash chain and `PRAGMA`-based integrity (`quick_check`,
  `integrity_check`, `secure_delete`, WAL) used by backup and restore
  verification;
- WAL-specific operations (checkpoint/truncate) in maintenance and the
  file-copy backup/restore path;
- bounded, parameterized raw SQL throughout `store.py`.

## Original decision (2026-11-24)

**Defer the StorageBackend abstraction and the PostgreSQL backend.** They are
not implemented in this cycle. Reasons:

- No current deployment requires multi-node/concurrent-writer storage; the
  honeypot collector is a single-node service and SQLite-WAL meets its bounds.
  Introducing an abstraction now would be speculative generality.
- A PostgreSQL backend cannot be built and verified in this project's test and
  CI environment without provisioning a PostgreSQL service and a parallel
  migration/integrity story, which is out of scope here. Shipping an
  unverifiable second backend would violate the project rule against declaring
  something correct without verification.
- The investigation semantics and evidence-first guarantees must be identical
  across backends; proving that needs a backend-parity test suite that only has
  value once a second backend actually exists.

## Original consequences (2026-11-24)

- The six Cycle H storage-backend items stay unchecked and are tracked by this
  ADR rather than being marked done.
- Observability work that does **not** depend on a storage abstraction was
  completed instead (platform state, Prometheus metrics, JSON logging, sensor
  health, restore verification, evidence-loss metrics).
- When a concrete multi-node need appears, a superseding ADR should define the
  `StorageBackend` interface first (events, sessions, alerts, cases, analytics,
  relationships, migrations, integrity), keep the SQLite backend as the
  reference implementation, add a PostgreSQL backend behind it, port the
  migration strategy (a transactional schema-version ledger in place of
  `PRAGMA user_version`), and add a backend-parity test suite asserting
  identical investigation results. Only then should these items be checked.

## Update (2026-11-26) — core PostgreSQL backend implemented

The `StorageBackend` interface now has a second, opt-in implementation:
`src/aegis_nexus/postgres_backend.py` (`PostgresBackend`, psycopg 3, installed
via the `postgres` extra). SQLite `Store` stays the default reference backend.

Scope — **core persistence, verified against a real PostgreSQL 16**:

- event ingest + fetch (full event JSON in a `jsonb` column, the four
  provenance classes preserved), bounded recent-event paging;
- collector counters, operator cases (CRUD + list + retention prune), sensor
  heartbeats, sensor nonce anti-replay;
- operational health and a SQL-computed dashboard rollup.

The behavioural compatibility suite (`tests/test_backend_compatibility.py`) is
parametrized over SQLite **and** PostgreSQL and passes on both (the Postgres
leg runs wherever `AEGIS_TEST_POSTGRES_DSN` is set — locally and via the CI
`postgres:16` service). This is the backend-parity assertion this ADR called
for, at the core-contract level.

The migration strategy is now ported too: `apply_pg_migrations` maintains a
transactional `schema_migrations` ledger (replacing SQLite's
`PRAGMA user_version`), applying forward-only steps each under a transaction-level
advisory lock so concurrent workers never double-apply, and **refusing** a
database whose version exceeds the latest known migration (`SchemaVersionError`)
rather than migrating it down. Guarded by `tests/test_postgres_migrations.py`
(apply-to-latest, idempotence, ledger rows, future-version refusal) against real
PostgreSQL. So all three storage items — "optional PostgreSQL backend",
"backend compatibility tests" and "extend the migration strategy to
PostgreSQL" — are done at the core-persistence level.

Analytics surface — incrementally extended on top of the foundation, each
method verified on SQLite **and** PostgreSQL by the parametrized compatibility
suite. Implemented on PostgreSQL so far: `page_events` (filters on persisted
columns, time window, opaque cursor paging via the shared `pagination` module),
`filter_options` (persisted columns + jsonb-derived dimensions),
`detection_context` (same-source-IP and credential-fingerprint evidence in a
timestamp-anchored window; fingerprints only, never raw secrets),
`behavioral_context` (historical baseline ending at the anchor, excluding it),
and the sensor rollups `sensor_telemetry_observation` + `sensor_health` (per
honeypot event aggregation + heartbeat freshness; per-sensor event sequencing is
an SQLite-only feature, so PG reports sensors unsequenced).

## Update (2026-11-26) — full StorageBackend contract implemented on PostgreSQL

The case evidence/report/timeline methods — the last deferred cluster — are now
implemented, so **every one of the 26 `StorageBackend` contract methods is
implemented on PostgreSQL** and no method raises `PostgresBackendUnsupported`
any more (the exception type is kept as a stable symbol for future deferrals).

Migration **v2** (`case_schema`) adds the richer case tables mirroring the
SQLite schema: `case_evidence` (evidence references, `UNIQUE(case_id,
evidence_type, evidence_id)`) and `case_history` (lifecycle log, `detail` as
`jsonb`), both `ON DELETE CASCADE` from `cases`. Analyst **notes** are an
SQLite-only Store extension (`add_case_note` is not in the contract), so
`case_notes` is intentionally not created; `get_case` reports `notes: []`. Case
**tags** stay inside the case `document` JSONB (not a separate table). `get_case`
now assembles the full view (document core + tags + resolved evidence +
history) exactly as the SQLite Store joins its child tables, while the stored
document keeps only the analyst-authored core fields.

`add_case_evidence`, `case_report` and `case_timeline` mirror Store's behaviour
and provenance labelling (observed vs analyst timestamps; the same limitations
caveats; IOC evidence resolved on the fly via the injected derived-IOC
resolver). All verified on SQLite **and** PostgreSQL by the parametrized
compatibility suite (event evidence, idempotent linking, unknown-evidence
refusal, report statistics, timeline ordering/provenance, IOC resolution).

Two capabilities remain SQLite-only **by design**, honestly reported rather than
faked: per-sensor event *sequencing* (PG reports sensors unsequenced), and the
`session`/`alert` case-evidence kinds — the PG core backend models no
sessions/alerts domain, so such references cannot be verified and are
refused or reported unavailable (`evidence_not_found`). Case notes also stay
in the SQLite extension.

## Current deployment boundary

The 26-method contract is implemented by both adapters. The Flask factory
instantiates SQLite stores for the collector, including the event, alert and
suppression stores. Docker Compose runs this same SQLite-backed collector.
PostgreSQL is available to Python callers as a standalone adapter with one
connection per instance.

Revisit collector integration when measured write contention or a concrete
multi-node use case warrants it. An integration decision must address session
and alert evidence, analyst notes, sequencing and event integrity,
retention and backup/restore, and connection lifecycle. The PostgreSQL
dashboard currently returns all-time event and severity totals. Establish
window, filter and response parity before using it in the console. Verify full HTTP
workflows and concurrent operation against PostgreSQL before treating it as a
collector deployment profile.

See [storage backends](../STORAGE.md) for operator-facing guidance.
