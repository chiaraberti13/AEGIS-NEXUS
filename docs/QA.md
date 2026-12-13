# QA, audit and simulation / QA, audit e simulazione

**EN** · [IT](#italiano)

## Simulation mode (single command)

```bash
./aegisctl sim load [--state quiet|normal|busy|incident]   # (re)generate; replaces any previous simulation
./aegisctl sim status
./aegisctl sim remove                                      # deletes ONLY simulation data
```

The console also has a **Simulation** button (load / regenerate / remove) and a **Simulation data** toggle.
API (operator-only, audit-logged): `GET|POST|DELETE /api/v1/simulation`.

What it generates (deterministic per `seed`+`state`): 24 sources across all continents with country/city/coordinates/ASN,
all 9 sensors, all 12 detection rules (`honeytoken_reuse` and `honeyfile_access` use public simulation fixtures, no seed needed), all five severities,
sessions, alerts, 4 cases with evidence and notes, IOC (derived), synthetic threat-intel context, MITRE mappings, IDS alerts.
Sources are RFC 5737 documentation addresses; credentials are fake (`sim-…`); commands/payloads are inert strings with
`.invalid` hosts and are never executed or fetched.

**Separation guarantees**

| Rule | Mechanism |
|---|---|
| Rows are labelled | `derived.data_mode = "simulation"`, session id `sim_…`, case id `case_sim_…`, enrichment `source = aegis-simulation` |
| Hidden by default | request-scoped `DATA_SCOPE` (`real` / `all` / `sim`) applied to events, sessions, alerts, cases, IOC, correlations, dashboard, health |
| Opt-in | `?include_simulation=true` (the UI toggle adds it to every GET) |
| Evidence integrity | simulation rows stay outside the event hash chain and the sensor-sequence ledger; removal cannot alter real evidence |
| Geo/ASN honesty | simulation geography is *scenario data*, never presented as a GeoIP observation |

Known behaviour: opening a simulated object by its explicit id (e.g. `/api/v1/sessions/sim_…`) returns it, labelled by its id
prefix and `data_mode`; list/aggregate views never include it unless `include_simulation` is set.

### Automatic and real-time

* **Default: no autonomous fake traffic.** The console shows only real or test-phase telemetry (what your sensors and
  `./aegisctl test` actually receive). The simulation is strictly opt-in: `./install.sh --sim`, `./aegisctl sim load`
  or `./aegisctl sim live`. The self-streaming mode (`AEGIS_SIMULATION_STREAM=1`, `AEGIS_SIMULATION_AUTOLOAD=1`,
  interval `AEGIS_SIMULATION_STREAM_INTERVAL`) is off unless you enable it explicitly.
* **Real-time map for your own test traffic**: private source IPs (LAN, Docker, your own machine) cannot be geolocated by
  GeoIP. Declare where your lab is with `AEGIS_LAB_GEO="192.168.1.0/24=45.46,9.19,Milano lab;172.16.0.0/12=41.9,12.5,Roma lab"`
  (CIDR=lat,lon,label, `;`-separated). Matching private IPs are plotted live with `source: aegis-lab-mapping` (operator-declared,
  not GeoIP; public IPs always use the GeoIP database). Without it they stay "unmapped" by design.
  DB-IP databases are downloaded by `./install.sh` (skip with `--no-geoip`; `--yes` accepts the CC BY 4.0 licence).
  Before studying real attacks run `./aegisctl sim remove` (simulation is hidden from real views anyway).
* Map points: only **public** IPs are geolocated. LAN/Docker/local-test sources (10.x, 172.16-31.x, 192.168.x) stay
  "unmapped" by design; use the simulation (or real internet attackers) to see markers. `./aegisctl geoip status` now also
  shows whether the collector loaded the databases.

## Permanent audit tool

```bash
./aegisctl audit --bootstrap        # first run: creates .qa-venv with the dev dependencies
./aegisctl audit                    # full run -> audit-report.md + audit-report.json
./aegisctl audit --skip-browser     # no Node/Playwright required
```

* Runs in a **verified-writable work directory** (SQLite write test; `AEGIS_QA_DIR`, `.qa-work`, `$TMPDIR`, `~/.cache`).
  `TMPDIR`, `COVERAGE_FILE`, the pytest `--basetemp` and the database all live there, which removes the "unable to open
  database file / SQLITE_CANTOPEN" cascade seen on read-only checkouts. If nothing is writable the run stops with BLOCKED.
* Never touches `.env`, credentials, the operational database or services; `AEGIS_*` variables are stripped from the
  in-process app (asserted by `tests/test_audit_tool.py`).
* Stages: prerequisites → pytest (junit; failures with SQLite/IO signatures are reported as an **environment cascade**
  separately from **primary** failures) → real ingest + simulation load + separation/coverage/API probes (with correct
  parameters, e.g. `session_id` for correlations/relations) → browser (4 viewports, screenshots, JS errors, horizontal
  overflow, automated a11y subset, Attack Map heatmap/zoom/reset/tooltip/replay, simulation dialog, navigation) →
  route traceability census.
* Outcomes: `PASS`, `FAIL`, `ERROR`, `BLOCKED` (missing prerequisite), `SKIPPED`, `NOT_RUN`. Coverage is reported per kind
  (functional / code / api / browser / manual). The route census matches by path (not method) and only finds gaps; it is
  not proof of behaviour.

### Not covered by the tool (needs dedicated infrastructure)

Real iptables egress guard and port publishing (`./aegisctl live check` on the host with sudo), Docker image builds and
compose isolation, a Docker-based browser mode, manual WCAG 2.2 AA review, PCAP/quarantine artifacts in the simulation.

<a id="italiano"></a>
## Italiano

**Simulazione**: `./aegisctl sim load [--state quiet|normal|busy|incident]`, `sim status`, `sim remove` (rimuove SOLO la
simulazione). Nella console: pulsante **Simulazione** e casella **Dati di simulazione**. API operatore:
`GET|POST|DELETE /api/v1/simulation`. Genera 24 sorgenti mondiali con paese/città/coordinate/ASN, 9 sensori, tutte le 12 regole
(`honeytoken_reuse` e `honeyfile_access` usano fixture pubbliche di simulazione, senza seed), tutte le severità, sessioni, alert, 4 casi, IOC, TI sintetica, MITRE.
IP RFC 5737, credenziali finte, comandi inerti con host `.invalid`. Le righe sono etichettate (`data_mode=simulation`, id
`sim_…`/`case_sim_…`), nascoste per impostazione predefinita, fuori dalla catena di hash: la rimozione non altera le evidenze
reali. Geo/ASN della simulazione sono dati di scenario, non osservazioni GeoIP.

**Audit**: `./aegisctl audit --bootstrap` (prima volta), poi `./aegisctl audit` → `audit-report.md/.json`. Usa una directory di
lavoro verificata scrivibile (risolve la cascata «unable to open database file»), non tocca `.env`, DB operativo o servizi,
separa le cascate ambientali dai fallimenti primari, esegue sonde API con i parametri corretti, browser a 4 viewport
(screenshot, errori JS, overflow, a11y automatica parziale, interazioni della mappa) e il censimento delle rotte.
Stati: PASS/FAIL/ERROR/BLOCKED/SKIPPED/NOT_RUN. Non copre: egress guard iptables reale, build Docker, revisione WCAG manuale.

## Remote evidence from macOS and resource checks

* `scripts/aegis_remote_audit_macos.sh user@vm [--skip-browser] [--out file.zip]` runs doctor, `sim status` and `./aegisctl audit`
  on the Ubuntu VM over SSH and returns one ZIP (commit, ulimit, docker images, JUnit, coverage JSON, screenshots, CSV, BACKLOG.md).
  `.env*` files are never copied and keys/tokens are redacted; the ZIP is refused if a secret pattern remains.
* The audit classifies `Too many open files` (TST-04) before SQLite "unable to open database file" (TST-02, a cascade) and records
  `RLIMIT_NOFILE` (ENV-nofile). Raising `ulimit -n` only masks a leak; `tests/test_resource_leaks.py` proves descriptors stay flat.


## Data & control view (IN-26)

Covered by `tests/test_data_admin.py` (export/validate/restore/reset/ingest pause), `tests/test_browser_data.py` (real browser: guarded actions, typed confirmation, IT/EN), the nav smoke test and the API matrix. The binary export route is excluded from the text-based simulation-separation scans (`SEP-01`). Real PostgreSQL checks: run `tests/test_postgres_migrations.py` and `tests/test_backend_compatibility.py` with `AEGIS_TEST_POSTGRES_DSN` set (verified once against an ephemeral PostgreSQL 16: 38 passed).

## UI regression: contrast and visual baselines / Regressione UI: contrasto e riferimenti visivi

- **Contrast (always on):** `tests/test_browser_contrast.py` audits every visible text element of every view, in IT and EN, against WCAG 2.2 AA 1.4.3 (4.5:1; 3:1 for large text). Disabled controls are exempt and counted separately. Use the `--text-*` tokens: a lighter value passes, a darker one fails the test.
- **Visual baselines (opt-in):** `AEGIS_VISUAL=1 pytest tests/test_browser_visual.py` compares 11 screenshots with `tests/visual/baseline/`. API answers are replayed from `tests/visual/api-fixture.json` with a frozen browser clock, so the result does not depend on the backend. Baselines depend on fonts and the Chromium build; the test skips itself on another Chromium major version.
- **After an intentional UI change**, load the `incident` simulation in a console started with `AEGIS_OPERATOR_API_KEY=visual-test-operator-key-0123456789abcdef`, then run `node tests/browser/visual_regression.cjs update http://127.0.0.1:<port>/` and commit the changed files in `tests/visual/` (review the PNGs first).
- **Italiano:** il contrasto è sempre verificato (tutte le viste, IT/EN). I riferimenti visivi sono opzionali (`AEGIS_VISUAL=1`) perché dipendono da font e versione di Chromium. Dopo una modifica voluta dell'interfaccia rigenera con il comando `update` sopra, dopo aver caricato la simulazione «incident», e controlla i PNG prima del commit.

## Sensor E2E and sustained-load soak (IN-22) / E2E sensori e soak (IN-22)

- **Sensors, real processes:** `pytest tests/test_sensors_e2e.py` starts a real collector (signatures required, as in compose) and the real decoys on free loopback ports (SSH, SMTP, Redis, MySQL, SMB, generic TCP, FTP with EPSV data channel and quarantine, telnet, web via gunicorn) and talks to them over real sockets. It asserts what is stored (credentials hashed, uploads quarantined with sha256 and mode 0600, nothing executed), the signed Suricata EVE path (replay 409, tampered/unsigned/stale/wrong-key 401), gap-free sensor sequences, hash-chain integrity and no traceback in any sensor log. ~7 s, no Docker. Not covered here: packet capture (needs `CAP_NET_RAW`/tcpdump, see `make pcap-smoke`) and the real Suricata binary.
- **Soak:** `make soak DURATION=300` (or `python scripts/soak.py --help`) runs gunicorn 2 workers x 4 threads like the image, drives signed concurrent ingest plus operator reads, samples RSS/fd/threads/CPU of the process tree from `/proc`, takes a backup and a restore rehearsal twice **under load**, then checks: zero 5xx/transport errors, every ingest answered 201, stored events == 201 answers, hash chain, `quick_check`, no traceback, fd count flat, RSS steady-state growth. `--mode pg --dsn ...` runs the PostgreSQL storage contract under concurrency (one backend per worker); PostgreSQL is not a shipped runtime store (ADR 0002). Numbers depend on the host: use them for trends, not capacity claims.
- **Italiano:** `tests/test_sensors_e2e.py` avvia collector e decoy reali (processi veri, socket veri, firme obbligatorie) e verifica ciò che viene salvato. `make soak` misura memoria, descrittori e CPU sotto carico sostenuto con backup e prova di ripristino durante il carico; il limite della cache anti-replay (4096 nonce/sensore/300 s, ~13,6 eventi/s/sensore) è un tetto documentato (default alzato da 4096 a 30000 dopo la misura del soak: costo ~1,1 ms a 4096 nonce, ~1,8 ms a 20000); il soak lo alza ancora di default (`--nonce-cap 4096` lo riproduce).

## Viewport matrix (IN-22f) / Matrice di viewport

- `tests/test_browser_viewport_matrix.py` (`tests/browser/viewport_matrix_smoke.cjs`) opens every view at 320, 390, 768 and 1280 px, in IT and EN (104 combinations): no page-level horizontal scroll (WCAG 2.2 1.4.10), no element outside the viewport unless a scrolling ancestor contains it (SVG map excluded: it is clipped by its viewBox on purpose), no text cut by `overflow:hidden`, and every button/input/select/summary/checkbox label at least 24x24 CSS px on <= 768 px (2.5.8 Target Size Minimum). Pass a second argument to write one full-page PNG per combination for human review.
- First run found real defects, now fixed: the «Chi ha contattato le esche» table, the runtime table in settings and the import file field forced horizontal page scroll at 320-390 px; bar rows, inline link buttons, `summary` toggles, the simulation-state select and checkbox labels were 18-21 px high.
- **Italiano:** la matrice apre ogni vista a 320/390/768/1280 px in IT e EN e verifica assenza di scroll orizzontale, di contenuti fuori schermo o tagliati e target di almeno 24 px. Il primo passaggio ha trovato difetti veri (tabella sorgenti e campo file a 320 px, righe e toggle alti 18-21 px), ora corretti. Passando una cartella come secondo argomento salva uno screenshot per combinazione.

