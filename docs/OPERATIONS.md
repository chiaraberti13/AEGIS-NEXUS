# Operations / Operazioni

## English

AEGIS-NEXUS is designed to keep the operator console on a management interface and the decoys on exposed ports. The default Compose mapping keeps the collector on `127.0.0.1:8600`; do not publish that port directly to the Internet.

### Secrets

Generate independent high-entropy values for every sensor and for operator access:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

The default Compose stack uses separate `AEGIS_SSH_SENSOR_API_KEY`, `AEGIS_WEB_SENSOR_API_KEY` and `AEGIS_LEGACY_SENSOR_API_KEY` values and builds the collector-side sensor allowlist from them. It also assigns explicit `AEGIS_*_MGMT_SUBNET` CIDRs and binds each built-in sensor identity to its expected source network; those networks are denied access to the operator/UI surface. Configure `AEGIS_SURICATA_SENSOR_API_KEY` when Suricata ingestion is enabled. `AEGIS_INGEST_API_KEY` is a legacy/shared fallback for direct deployments and should remain empty when the allowlist is in use. Keep `AEGIS_OPERATOR_API_KEY` independent from all sensor secrets and never commit the resulting `.env`.

### Secret rotation without downtime

Sensor and operator secrets can be rotated with an overlap window, so no sensor loses telemetry and no analyst is locked out. Only the collector ever holds more than one key; each sensor and each analyst uses a single key at a time.

**Sensor key (per sensor, independent of the others)**

1. Generate a new secret and give the collector both keys, new first. `AEGIS_SENSOR_KEYS` accepts a JSON list (max 4) instead of a string for any sensor, e.g. `{"ssh-decoy-01":["<new>","<old>"]}`. With the default Compose file, supply the whole `AEGIS_SENSOR_KEYS` value through a `docker-compose.override.yml`. Restart/reload only the collector; sensors keep signing with the old key and are still accepted.
2. Update the sensor's `AEGIS_SENSOR_API_KEY` to the new secret and restart that sensor. Signed requests use the key that matched the `X-Aegis-Key` header, so old and new sensors can coexist.
3. Verify the sensor reports through `/api/v1/operations/status` (fresh heartbeat/telemetry), then remove the old key from the list and restart the collector. Any request still using the old key now receives HTTP 401.

**Operator key**

1. Set `AEGIS_OPERATOR_API_KEY` to the new value and `AEGIS_OPERATOR_API_KEY_PREVIOUS` to the old one; restart the collector. Both keys are accepted.
2. Distribute the new key to analysts and automation.
3. Clear `AEGIS_OPERATOR_API_KEY_PREVIOUS` and restart the collector.

For the legacy shared fallback the same pattern applies with `AEGIS_INGEST_API_KEY` and `AEGIS_INGEST_API_KEY_PREVIOUS` (only when `AEGIS_SENSOR_KEYS` is not used).

Rules: keep the overlap as short as possible (it doubles the credential exposure for that sensor); after suspected compromise skip the overlap and replace the key immediately, accepting a short telemetry gap, which will be visible as a sequence gap; never reuse a retired key; a new key must never equal another sensor's or the operator's key. All accepted keys are treated as secrets and stripped from shareable exports. Nonce replay protection is unaffected by rotation.

### Signed telemetry

Signed sensor requests are required by default (code, compose and `.env.example` agree; set `AEGIS_REQUIRE_SENSOR_SIGNATURE=false` only for a trusted, isolated feed that cannot sign). A sensor sends its ID, Unix timestamp, a cryptographically random URL-safe nonce and an HMAC-SHA256 signature over `timestamp + "." + nonce + "." + raw_body`. The collector rejects invalid/stale signatures, missing/malformed nonces and every nonce already accepted for that sensor inside the signature-skew window. Nonces are reserved atomically in SQLite, so the protection is shared by all Gunicorn workers and covers events, Suricata forwarding, heartbeats and quarantine uploads before application processing.

The cache expires old entries and fails closed at `AEGIS_SENSOR_REPLAY_MAX_NONCES_PER_SENSOR` (default 30000, about 100 signed events/s per sensor sustained over the 300 s window) per sensor. Keep this value above the legitimate number of signed requests a sensor can emit during `AEGIS_SENSOR_SIGNATURE_MAX_SKEW`, and do not disable signatures on untrusted networks. HTTP 409 with `sensor_replay_rejected` means the nonce was already used or the bounded window is full; it is not evidence that the source event itself was duplicated.

For Suricata EVE JSON lines, install the project package on the forwarding host first (`python -m pip install -e .`), then:

```bash
export AEGIS_SURICATA_SENSOR_API_KEY='...'
python scripts/send_suricata_event.py --file /var/log/suricata/eve.json --sensor suricata-01
```

The Suricata adapter creates a deterministic event ID from the EVE record, so repeated forwarding of the same record is rejected rather than counted twice.

### Operator access

When `AEGIS_OPERATOR_API_KEY` is configured, analytical APIs require `X-Aegis-Operator-Key`. The web console asks for the key and keeps it in browser `sessionStorage` only. Closing the browser session or using the lock control removes it.

Do not use remote operator access without TLS. The example in `deploy/nginx.conf.example` provides a starting point for TLS termination and edge rate limiting. Adjust it to your environment and certificate management.

#### Named operator identities (per-analyst keys)

The single `AEGIS_OPERATOR_API_KEY` is the lab mode and still works unchanged. For multi-analyst deployments you can additionally configure `AEGIS_OPERATOR_KEYS` as a JSON object mapping an identity name to a key (or to a rotation list whose first entry is the current key and the rest stay valid during a cut-over, max 4):

```
AEGIS_OPERATOR_KEYS={"alice":"alice-long-random-secret","bob":["bob-new","bob-old"]}
```

Identity names are bounded to `[A-Za-z0-9._@-]` (max 64 characters) and at most 64 identities. Named keys are accepted **alongside** the single key, so you can introduce per-analyst keys without an outage and retire the shared key afterwards. When no named identity is configured, the single/shared key resolves to the identity in `AEGIS_OPERATOR_IDENTITY` (default `operator`).

The authenticated identity is reported by `GET /api/v1/operator/status` (as `operator`, with `operator_auth_mode` one of `named_identities`, `shared_key` or `unauthenticated_lab`) and shown in the console header. The identity is attached to the request so later audit logging and case ownership can attribute actions to a named operator. The roster is never exposed to unauthenticated callers, and operator keys are stripped from shareable CTI exports. All configured keys are compared in constant time without an early exit.

#### Operator audit log

Alert-lifecycle changes, case changes, exports and PCAP/artifact access are recorded in an append-only audit log attributed to the authenticated operator identity and the request source IP. Rows are immutable (a `BEFORE UPDATE` trigger rejects edits) and read back via `GET /api/v1/audit` (filters: `operator`, `action`, `target_type`, `target_id`, `limit`). Retention is bounded by `AEGIS_AUDIT_LOG_RETENTION_DAYS` (default 365) and `AEGIS_AUDIT_LOG_MAX_ROWS` (default 1000000), with oldest-first pruning logged as evidence loss. See [`AUDIT_LOG.md`](AUDIT_LOG.md).

### Local performance baseline

Run from the repository root after installing the project dependencies.

```bash
PYTHONPATH=src python scripts/benchmark_dashboard.py --volumes 500 5000 --requests 24 --clients 8 --repeats 2
```

The benchmark starts two Gunicorn workers with four threads each on loopback. It uses a disposable SQLite fixture for each run and generates credentials in memory. It measures dashboard-only, ingestion-only and mixed traffic separately. Each JSON line reports the median of per-run p95 latencies, throughput and SQLite file plus WAL size. Compare checkouts on the same machine. This local workload is a diagnostic baseline and excludes TLS, sensor transport and production traffic.

### Rate limits and analytics bounds

Application-level request limits protect sensor ingestion and operator APIs, but they are per process. For an Internet-facing deployment, keep an independent firewall/reverse-proxy rate limit as well.

Dashboard analysis is explicitly capped by `AEGIS_ANALYTICS_MAX_EVENTS`. Single-session investigation loads are capped by `AEGIS_SESSION_MAX_EVENTS`, while temporal fallback correlation uses `AEGIS_SESSION_GAP_MINUTES`. The default Compose file forwards all three values from `.env`. If an analytical cap is reached the UI reports the limitation; narrow the scope before treating displayed totals as complete.

### Readiness and telemetry receipt

`GET /health` is a deliberately minimal readiness endpoint. It returns only `{"status":"ok"}` when the SQLite database is reachable and free storage is at or above `AEGIS_MIN_FREE_BYTES`; otherwise it returns HTTP 503 with `{"status":"degraded"}`. Detailed filesystem values are not exposed publicly.

Authenticated operators can use `GET /api/v1/operations/status`. It includes database/storage readiness and per-sensor **telemetry receipt** information based on collector-side `received_at`.

`collector` also reports a deterministic platform `state` — `healthy`, `degraded` or `critical` — and a `storage` block (`database_size_bytes` including WAL/SHM, `event_count`, `max_events`, `capacity_used_fraction`, `retention_days`). `critical` means the collector cannot operate safely (database unreachable, schema not current, or free disk below the minimum); `degraded` means free disk is below twice the minimum or stored events are at ≥90% of capacity; otherwise `healthy`.

`GET /api/v1/metrics` (operator-authenticated) exposes the same signals in **Prometheus text exposition format** for scraping: `aegis_platform_state{state=...}`, `aegis_ready`, `aegis_database_ready`, `aegis_schema_current`, `aegis_storage_ready`, `aegis_storage_free_bytes`, `aegis_database_size_bytes`, `aegis_events_total`/`_max`/`_capacity_used_fraction`, `aegis_retention_days`, sensor aggregates (`aegis_sensors_*`, `aegis_missing_sequenced_events`) and normalization/evidence-loss gauges (`aegis_evidence_*`, computed over a bounded recent window). The console also includes an **Operations/Health** view surfacing the platform state, storage/retention, per-sensor health, operational counters and evidence-loss signals (status shown with both colour and a text label for accessibility). Monotonic operational counters are also exported (`aegis_sensor_auth_failures_total`, `aegis_sensor_replay_rejections_total`, `aegis_ingest_validation_rejections_total`, `aegis_load_shed_events_total`) and mirrored in `operations/status.counters`. Under storage pressure the collector sheds ingest: when free disk is below `AEGIS_MIN_FREE_BYTES` a new event is rejected with HTTP 503 and the drop is recorded as evidence loss (`load_shed_events`); if free disk cannot be read the collector does not shed, so evidence is never dropped on an unknown condition. Only fixed metric names and a fixed set of state labels are emitted — no attacker-controlled value becomes a metric name or label.

Setting `AEGIS_LOG_FORMAT=json` switches application logs to structured JSON (one object per line: `timestamp`, `level`, `logger`, `message`, optional `exception`). The message and all values are JSON-encoded, so attacker-controlled content reaching a log line cannot forge a new line or inject extra fields; the field set is fixed.

`GET /api/v1/sensors/health` (operator-authenticated) returns a per-sensor health model derived from telemetry receipt, heartbeats and sequence gaps: `last_event_at`, `event_rate_per_hour`, `sequence_gaps` and a `health` state. A configured sensor with no recent telemetry **and** a stale or absent heartbeat is `silent` (the silence alert, also exported as the `aegis_sensors_silent` metric); sequence gaps or a stale heartbeat with recent events are `degraded`; otherwise `healthy`. Silence is a high-signal alert but not by itself proof of cause (sensor down, network, or simply no attacker activity).

`timestamp` and `received_at` have different meanings:

- `timestamp`: event time reported by the sensor/IDS and used for investigation timelines;
- `received_at`: time the collector accepted the event, generated by AEGIS and used for retention, capacity ordering and operational freshness.

Sensors also send a signed heartbeat to `POST /api/v1/sensors/heartbeat` on a separate operational channel. Heartbeats are stored outside the attack-event/session tables, so a quiet but healthy sensor does not inflate SOC event counts. `AEGIS_SENSOR_HEARTBEAT_INTERVAL_SECONDS` defaults to 60 seconds and the collector marks contact `stale` after `AEGIS_SENSOR_HEARTBEAT_STALE_SECONDS` (default 180 seconds).

The operator status distinguishes `healthy`, `stale` and `never`. Health uses the collector-controlled heartbeat receipt time, not the sensor-reported clock. A `stale` heartbeat means authenticated contact is overdue; it does not prove whether the sensor process, network path or collector-side connectivity is the cause.

### Telemetry gaps (sensor sequence numbers)

Every built-in sensor process opens a random delivery **stream** and numbers its events 1, 2, 3, … inside the signed payload (`observed.sensor_sequence = {stream_id, sequence}`). The number is assigned before any local drop, so an event discarded by the sensor (oversize, collector unreachable) or rejected by the collector (rate limit, validation error) still leaves a hole. Heartbeats carry the highest sequence emitted so far (`event_sequence.last_sequence`), which also exposes losses at the tail of a stream.

The collector stores received sequences as compacted ranges in the same transaction as the event, so out-of-order delivery across Gunicorn workers is counted correctly: `missing = highest sequence reported − distinct sequences received`. `GET /api/v1/operations/status` exposes, per sensor, `event_sequence` (`state` = `complete`, `gaps_detected` or `unsequenced`, `missing`, `duplicates`, the current stream and up to 10 `missing_ranges`) plus the totals `sensors_with_sequence_gaps` and `missing_sequenced_events`; the console sidebar shows the same total.

Interpretation and limits:

- a gap is **evidence loss**, not attacker behaviour, and it does not by itself identify the cause;
- an event emitted a moment ago can appear missing until it arrives;
- a sensor restart opens a new stream, so it is never reported as a gap, but events lost just before the restart and not yet covered by a heartbeat cannot be counted;
- a reused sequence number with a new event ID is stored, counted under `duplicates` and never hides a gap;
- storage is bounded (32 streams per sensor, 256 ranges per stream); when range detail is exhausted, `detail_truncated` is set and counting continues without duplicate detection for that stream;
- counters are independent of event retention, and Suricata forwarding (`unsequenced`) carries no sequence;
- an authenticated but compromised sensor can still lie about its own numbering — sequences detect loss in transit and at the collector, not sensor compromise.

### Event hash chain (tamper evidence)

Every stored event carries `chain_seq`, `prev_hash` and `record_hash` (SHA-256 over the exact stored columns, including the observed/enrichment/derived/hypotheses/collector JSON, plus the previous hash). The chain head (`last_seq`, `last_hash`) is advanced in the same `BEGIN IMMEDIATE` transaction as the event insert, so concurrent Gunicorn workers cannot fork it. Verify with `python scripts/verify_integrity.py aegis.db [backup.db ...]` (read-only; exit 0 = intact, 1 = tamper evidence, 2 = unreadable).

Semantics and limits:

- editing a record, deleting one in the middle, reordering, or truncating the tail is reported (`record_hash_mismatch`, `sequence_gap`, `broken_link`, `head_mismatch`);
- retention/capacity pruning removes the oldest records legitimately: the first surviving record is the anchor and is reported as `pruned_before`;
- events stored before schema v6 are `unchained_legacy`: counted, never vouched for;
- the chain proves consistency, not authenticity: someone who can rewrite the whole database can rebuild it. Record `head_hash` off-host (e.g. with each backup) to detect that.

### Backups

Use SQLite's online backup API instead of copying a live WAL database directly:

```bash
docker compose --profile ops run --rm backup
```

Backups are written under `AEGIS_BACKUP_DIR` (default `/data/backups`) and rotated according to `AEGIS_BACKUP_KEEP`. The Compose backup service uses the shared `aegis-data` volume with `network_mode: none`, because it does not require network access. Completed files are atomically finalized with owner-only permissions; incomplete `.part` files are removed. Apply the same privacy, access-control and retention rules to backups as to the primary telemetry database. Test restoration periodically.

### Database schema migrations

The collector database carries a single schema version in SQLite `PRAGMA user_version`, shared by events, sessions, cases, alerts, correlation links and PCAP evidence metadata. Migrations live in `src/aegis_nexus/migrations.py`, are forward-only and run automatically at startup:

- each migration runs in its own `BEGIN IMMEDIATE` transaction together with the version bump and a row in the `schema_migrations` ledger; a failure rolls back completely and the previous version stays in place;
- before the first pending migration changes a non-empty on-disk database, the collector takes an online backup under `AEGIS_BACKUP_DIR`, named `aegis-pre-migration-v<from>-to-v<to>-<timestamp>.db`; the migration write lock keeps the source coherent, and a backup failure aborts startup before any schema change;
- concurrent first starts (for example several Gunicorn workers) serialize on the write lock, so every migration is applied exactly once;
- a database written by a **newer** release is refused with `SchemaVersionError` and left untouched. There are no down-migrations: to roll back the application, restore a backup taken before the upgrade;
- databases created before versioning (`user_version = 0`) are adopted by migration 1, which only creates missing tables/indexes and applies the historical column upgrades.

The authenticated `/api/v1/operations/status` response exposes `collector.database_schema` (current version, latest supported version and applied migrations); readiness is degraded if the schema is not current. The automatic pre-migration backup is a safety net; keep using `make backup` for scheduled/manual recovery points and test restores. `make verify-restore BACKUP=<file>` (or `python scripts/verify_restore.py <file>`) performs an automated restore verification: it copies the backup to a throwaway location (never touching the original), runs SQLite `integrity_check`, checks the schema version is supported and walks the event hash chain, printing a JSON report and exiting non-zero if any backup is unusable or shows tamper evidence.

CI exercises the complete upgrade matrix from unversioned schema `v0` and every earlier registered version to the current release. Each path must preserve a sentinel evidence record, produce the complete migration ledger and final table set, and retain a pre-migration backup at the original version. The matrix is derived from `LATEST_SCHEMA_VERSION`, so adding a migration automatically makes the formerly current version part of the required upgrade coverage.

To add a migration, append a `Migration(<next version>, "<name>", <function>)` to `MIGRATIONS`, never edit or reorder a released one, and keep the full upgrade matrix green.

---

## Italiano

AEGIS-NEXUS è progettato per mantenere la console operatore su un'interfaccia di management e i decoy sulle porte esposte. Il Compose predefinito pubblica il collector solo su `127.0.0.1:8600`: non esporre direttamente questa porta su Internet.

### Segreti

Genera valori indipendenti e ad alta entropia per ogni sensore e per l'accesso operatore:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Lo stack Compose predefinito usa valori distinti `AEGIS_SSH_SENSOR_API_KEY`, `AEGIS_WEB_SENSOR_API_KEY` e `AEGIS_LEGACY_SENSOR_API_KEY` e costruisce da questi l'allowlist del collector. Assegna inoltre CIDR esplicite `AEGIS_*_MGMT_SUBNET` e vincola ogni identità sensore built-in alla rete sorgente attesa; tali reti non possono accedere alla superficie operatore/UI. Configura `AEGIS_SURICATA_SENSOR_API_KEY` quando abiliti l'ingestione Suricata. `AEGIS_INGEST_API_KEY` è un fallback legacy/condiviso per deployment diretti e dovrebbe restare vuoto quando è attiva l'allowlist. Mantieni `AEGIS_OPERATOR_API_KEY` distinta da tutte le chiavi sensore e non committare mai il file `.env` risultante.

### Rotazione dei segreti senza downtime

I segreti di sensori e operatori si ruotano con una finestra di sovrapposizione, senza perdere telemetria né bloccare gli analisti. Solo il collector detiene più di una chiave; ogni sensore e ogni analista usa una sola chiave alla volta.

**Chiave sensore (per sensore, indipendente dagli altri)**

1. Genera un nuovo segreto e fornisci al collector entrambe le chiavi, la nuova per prima. `AEGIS_SENSOR_KEYS` accetta una lista JSON (max 4) al posto della stringa per qualunque sensore, ad es. `{"ssh-decoy-01":["<nuova>","<vecchia>"]}`. Con il Compose predefinito, fornisci l'intero valore di `AEGIS_SENSOR_KEYS` tramite un `docker-compose.override.yml`. Riavvia solo il collector; i sensori continuano a firmare con la vecchia chiave e vengono ancora accettati.
2. Aggiorna `AEGIS_SENSOR_API_KEY` del sensore con il nuovo segreto e riavvia quel sensore. Le richieste firmate usano la chiave corrispondente all'header `X-Aegis-Key`, quindi vecchi e nuovi sensori possono coesistere.
3. Verifica che il sensore riporti dati in `/api/v1/operations/status` (heartbeat/telemetria recenti), poi rimuovi la vecchia chiave dalla lista e riavvia il collector. Le richieste che usano ancora la vecchia chiave ricevono HTTP 401.

**Chiave operatore**

1. Imposta `AEGIS_OPERATOR_API_KEY` al nuovo valore e `AEGIS_OPERATOR_API_KEY_PREVIOUS` al vecchio; riavvia il collector. Entrambe le chiavi sono accettate.
2. Distribuisci la nuova chiave ad analisti e automazioni.
3. Svuota `AEGIS_OPERATOR_API_KEY_PREVIOUS` e riavvia il collector.

Per il fallback condiviso legacy vale lo stesso schema con `AEGIS_INGEST_API_KEY` e `AEGIS_INGEST_API_KEY_PREVIOUS` (solo quando non si usa `AEGIS_SENSOR_KEYS`).

Regole: mantieni la sovrapposizione il più breve possibile (raddoppia l'esposizione della credenziale per quel sensore); dopo un sospetto compromesso salta la sovrapposizione e sostituisci subito la chiave, accettando un breve buco di telemetria visibile come gap di sequenza; non riutilizzare mai una chiave ritirata; una nuova chiave non deve mai coincidere con quella di un altro sensore o dell'operatore. Tutte le chiavi accettate sono trattate come segreti e rimosse dagli export condivisibili. La protezione anti-replay dei nonce non è influenzata dalla rotazione.

### Telemetria firmata

La firma delle richieste sensore è obbligatoria per default (codice, compose e `.env.example` coincidono; imposta `AEGIS_REQUIRE_SENSOR_SIGNATURE=false` solo per un flusso fidato e isolato che non può firmare). Il sensore invia ID, timestamp Unix, un nonce casuale crittograficamente sicuro e URL-safe, e una firma HMAC-SHA256 calcolata su `timestamp + "." + nonce + "." + raw_body`. Il collector rifiuta firme non valide o scadute, nonce mancanti/non validi e ogni nonce già accettato per quel sensore nella finestra di skew. La prenotazione atomica in SQLite condivide la protezione tra tutti i worker Gunicorn e copre eventi, forwarding Suricata, heartbeat e upload in quarantena prima del processing applicativo.

La cache elimina le voci scadute e fallisce in modo chiuso al limite per sensore `AEGIS_SENSOR_REPLAY_MAX_NONCES_PER_SENSOR` (default 30000, circa 100 eventi firmati/s per sensore sostenuti sulla finestra di 300 s). Mantieni il limite superiore al numero legittimo di richieste firmate producibili durante `AEGIS_SENSOR_SIGNATURE_MAX_SKEW` e non disabilitare le firme su reti non fidate. HTTP 409 con `sensor_replay_rejected` indica nonce già usato o finestra bounded piena, non dimostra che l'evento sorgente sia duplicato.

Per file Suricata EVE JSON Lines:

```bash
export AEGIS_SURICATA_SENSOR_API_KEY='...'
python scripts/send_suricata_event.py --file /var/log/suricata/eve.json --sensor suricata-01
```

L'adapter Suricata genera un ID deterministico dal record EVE, quindi l'invio ripetuto dello stesso record viene rifiutato anziché contato due volte.

### Accesso operatore

Quando `AEGIS_OPERATOR_API_KEY` è configurata, le API analitiche richiedono `X-Aegis-Operator-Key`. La console web chiede la chiave e la conserva solo nel `sessionStorage` del browser. La chiusura della sessione del browser o il comando di blocco la rimuovono.

Non usare accesso operatore remoto senza TLS. L'esempio `deploy/nginx.conf.example` fornisce una base per terminazione TLS e rate limiting perimetrale, da adattare al proprio ambiente e alla gestione dei certificati.

#### Identità operatore nominali (chiavi per analista)

La singola `AEGIS_OPERATOR_API_KEY` è la modalità lab e continua a funzionare senza modifiche. Per deployment multi-analista puoi configurare in aggiunta `AEGIS_OPERATOR_KEYS` come oggetto JSON che mappa un nome di identità a una chiave (o a una lista di rotazione in cui la prima voce è la chiave corrente e le altre restano valide durante il cambio, massimo 4):

```
AEGIS_OPERATOR_KEYS={"alice":"segreto-casuale-lungo-alice","bob":["bob-nuova","bob-vecchia"]}
```

I nomi delle identità sono limitati a `[A-Za-z0-9._@-]` (massimo 64 caratteri) e ad al massimo 64 identità. Le chiavi nominali sono accettate **insieme** alla chiave singola, così puoi introdurre chiavi per analista senza interruzioni e ritirare la chiave condivisa in seguito. Se non è configurata alcuna identità nominale, la chiave singola/condivisa viene associata all'identità in `AEGIS_OPERATOR_IDENTITY` (predefinita `operator`).

L'identità autenticata è riportata da `GET /api/v1/operator/status` (come `operator`, con `operator_auth_mode` tra `named_identities`, `shared_key` o `unauthenticated_lab`) ed è mostrata nell'intestazione della console. L'identità è associata alla richiesta così che il futuro audit log e l'ownership dei casi possano attribuire le azioni a un operatore nominale. L'elenco non è mai esposto a chiamanti non autenticati e le chiavi operatore sono rimosse dagli export CTI condivisibili. Tutte le chiavi configurate sono confrontate a tempo costante senza uscita anticipata.

#### Registro di audit dell'operatore

I cambi di ciclo di vita degli alert, le modifiche ai casi, gli export e gli accessi a PCAP/artifact sono registrati in un registro di audit in sola aggiunta, attribuito all'identità operatore autenticata e all'IP sorgente della richiesta. Le righe sono immutabili (un trigger `BEFORE UPDATE` rifiuta le modifiche) e si rileggono via `GET /api/v1/audit` (filtri: `operator`, `action`, `target_type`, `target_id`, `limit`). La retention è limitata da `AEGIS_AUDIT_LOG_RETENTION_DAYS` (default 365) e `AEGIS_AUDIT_LOG_MAX_ROWS` (default 1000000), con potatura dei più vecchi registrata come perdita di evidenza. Vedi [`AUDIT_LOG.md`](AUDIT_LOG.md).

### Misure locali delle prestazioni

Esegui dalla radice del repository dopo aver installato le dipendenze.

```bash
PYTHONPATH=src python scripts/benchmark_dashboard.py --volumes 500 5000 --requests 24 --clients 8 --repeats 2
```

Il benchmark avvia su loopback due worker Gunicorn con quattro thread ciascuno. Per ogni corsa usa un database SQLite temporaneo e credenziali generate in memoria. Misura separatamente traffico dashboard, ingestione e carico misto. Ogni riga JSON riporta la mediana dei p95 per corsa, il throughput e la dimensione del database SQLite con il WAL. Confronta i checkout sulla stessa macchina. Questa misura diagnostica esclude TLS, trasporto dei sensori e traffico di produzione.

### Rate limit e limiti analitici

I limiti applicativi proteggono ingestione e API operatore, ma sono per-processo. Per un deployment esposto a Internet mantieni anche rate limiting indipendente su firewall/reverse proxy.

L'analisi della dashboard è limitata esplicitamente da `AEGIS_ANALYTICS_MAX_EVENTS`. Il caricamento investigativo di una singola sessione è limitato da `AEGIS_SESSION_MAX_EVENTS`, mentre il fallback temporale della correlazione usa `AEGIS_SESSION_GAP_MINUTES`. Il Compose predefinito inoltra tutte e tre le variabili dal file `.env`. Quando viene raggiunto un limite analitico la UI lo dichiara: restringi l'ambito prima di considerare completi i totali visualizzati.

### Readiness e ricezione telemetria

`GET /health` è un endpoint di readiness volutamente minimale. Restituisce soltanto `{"status":"ok"}` quando il database SQLite è raggiungibile e lo spazio libero è almeno `AEGIS_MIN_FREE_BYTES`; in caso contrario restituisce HTTP 503 con `{"status":"degraded"}`. I valori dettagliati del filesystem non vengono esposti pubblicamente.

Gli operatori autenticati possono usare `GET /api/v1/operations/status`. La risposta include readiness di database/storage e informazioni di **ricezione telemetria** per sensore basate su `received_at` generato dal collector.

`collector` riporta anche uno `state` deterministico della piattaforma — `healthy`, `degraded` o `critical` — e un blocco `storage` (`database_size_bytes` inclusi WAL/SHM, `event_count`, `max_events`, `capacity_used_fraction`, `retention_days`). `critical` significa che il collector non può operare in sicurezza (database irraggiungibile, schema non aggiornato, o disco libero sotto il minimo); `degraded` significa disco libero sotto il doppio del minimo oppure eventi memorizzati ≥90% della capacità; altrimenti `healthy`.

`GET /api/v1/metrics` (autenticato operatore) espone gli stessi segnali in **formato testo Prometheus** per lo scraping: `aegis_platform_state{state=...}`, `aegis_ready`, `aegis_database_ready`, `aegis_schema_current`, `aegis_storage_ready`, `aegis_storage_free_bytes`, `aegis_database_size_bytes`, `aegis_events_total`/`_max`/`_capacity_used_fraction`, `aegis_retention_days` gli aggregati sensore (`aegis_sensors_*`, `aegis_missing_sequenced_events`) e i gauge di normalizzazione/perdita di evidenza (`aegis_evidence_*`, calcolati su una finestra recente limitata). La console include anche una vista **Operations/Health** che mostra lo stato della piattaforma, storage/retention, salute per sensore, contatori operativi e segnali di perdita di evidenza (lo stato è indicato con colore e con un'etichetta testuale per l'accessibilità). Vengono esportati anche contatori operativi monotòni (`aegis_sensor_auth_failures_total`, `aegis_sensor_replay_rejections_total`, `aegis_ingest_validation_rejections_total`, `aegis_load_shed_events_total`), riflessi anche in `operations/status.counters`. Sotto pressione di storage il collector scarica l'ingest: quando il disco libero è sotto `AEGIS_MIN_FREE_BYTES` un nuovo evento è rifiutato con HTTP 503 e lo scarto è registrato come perdita di evidenza (`load_shed_events`); se il disco libero non è leggibile il collector non scarica, così l'evidenza non viene mai persa su una condizione ignota. Vengono emessi solo nomi di metrica fissi e un set fisso di label di stato — nessun valore controllato dall'attaccante diventa nome o label di metrica.

Impostando `AEGIS_LOG_FORMAT=json` i log applicativi passano a JSON strutturato (un oggetto per riga: `timestamp`, `level`, `logger`, `message`, opzionale `exception`). Il messaggio e tutti i valori sono codificati in JSON, così il contenuto controllato dall'attaccante che raggiunge una riga di log non può forgiare nuove righe né iniettare campi; il set di campi è fisso.

`GET /api/v1/sensors/health` (autenticato operatore) restituisce un modello di salute per sensore derivato da ricezione telemetria, heartbeat e gap di sequenza: `last_event_at`, `event_rate_per_hour`, `sequence_gaps` e uno stato `health`. Un sensore configurato senza telemetria recente **e** con heartbeat stale o assente è `silent` (l'alert di silenzio, esportato anche come metrica `aegis_sensors_silent`); gap di sequenza o heartbeat stale con eventi recenti sono `degraded`; altrimenti `healthy`. Il silenzio è un alert ad alto segnale ma non prova di per sé la causa (sensore down, rete, o semplicemente nessuna attività dell'attaccante).

`timestamp` e `received_at` hanno significati distinti:

- `timestamp`: tempo dell'evento dichiarato dal sensore/IDS e usato nelle timeline investigative;
- `received_at`: momento in cui il collector ha accettato l'evento, generato da AEGIS e usato per retention, ordinamento del limite di capacità e freschezza operativa.

I sensori inviano inoltre una heartbeat firmata a `POST /api/v1/sensors/heartbeat` su un canale operativo separato. Le heartbeat vengono conservate fuori dalle tabelle degli eventi/sessioni di attacco, quindi un sensore sano ma senza traffico non altera i conteggi SOC. `AEGIS_SENSOR_HEARTBEAT_INTERVAL_SECONDS` vale 60 secondi per default e il collector considera il contatto `stale` dopo `AEGIS_SENSOR_HEARTBEAT_STALE_SECONDS` (default 180 secondi).

Lo stato operatore distingue `healthy`, `stale` e `never`. La freschezza usa il tempo di ricezione controllato dal collector, non l'orologio dichiarato dal sensore. `stale` significa che il contatto autenticato è in ritardo: da solo non dimostra se la causa sia il processo sensore, il percorso di rete o la connettività verso il collector.

### Buchi di telemetria (numeri di sequenza dei sensori)

Ogni processo sensore integrato apre uno **stream** di consegna casuale e numera i propri eventi 1, 2, 3, … all'interno del payload firmato (`observed.sensor_sequence = {stream_id, sequence}`). Il numero viene assegnato prima di qualunque scarto locale, quindi un evento scartato dal sensore (troppo grande, collector irraggiungibile) o rifiutato dal collector (rate limit, errore di validazione) lascia comunque un buco. Le heartbeat riportano il numero più alto emesso finora (`event_sequence.last_sequence`), così diventano visibili anche le perdite in coda allo stream.

Il collector salva le sequenze ricevute come intervalli compattati nella stessa transazione dell'evento, quindi la consegna fuori ordine tra worker Gunicorn viene contata correttamente: `mancanti = sequenza più alta riportata − sequenze distinte ricevute`. `GET /api/v1/operations/status` espone per sensore `event_sequence` (`state` = `complete`, `gaps_detected` o `unsequenced`, `missing`, `duplicates`, lo stream corrente e fino a 10 `missing_ranges`) e i totali `sensors_with_sequence_gaps` e `missing_sequenced_events`; la barra laterale della console mostra lo stesso totale.

Interpretazione e limiti:

- un buco è **perdita di evidenze**, non comportamento dell'attaccante, e da solo non identifica la causa;
- un evento appena emesso può risultare mancante finché non arriva;
- un riavvio del sensore apre un nuovo stream e non viene mai segnalato come buco, ma gli eventi persi subito prima del riavvio e non ancora coperti da una heartbeat non possono essere contati;
- un numero di sequenza riusato con un nuovo ID evento viene salvato, contato in `duplicates` e non nasconde mai un buco;
- lo storage è limitato (32 stream per sensore, 256 intervalli per stream); quando il dettaglio degli intervalli è esaurito viene impostato `detail_truncated` e il conteggio prosegue senza rilevare duplicati per quello stream;
- i contatori sono indipendenti dalla retention degli eventi, e il forwarding Suricata (`unsequenced`) non porta sequenze;
- un sensore autenticato ma compromesso può comunque mentire sulla propria numerazione: le sequenze rilevano perdite in transito e al collector, non la compromissione del sensore.

### Hash chain degli eventi (evidenza di manomissione)

Ogni evento salvato ha `chain_seq`, `prev_hash` e `record_hash` (SHA-256 sulle colonne esattamente come salvate, inclusi i JSON observed/enrichment/derived/hypotheses/collector, più l'hash precedente). La testa della catena (`last_seq`, `last_hash`) avanza nella stessa transazione `BEGIN IMMEDIATE` dell'inserimento, quindi worker Gunicorn concorrenti non possono biforcarla. Verifica con `python scripts/verify_integrity.py aegis.db [backup.db ...]` (sola lettura; exit 0 = integro, 1 = manomissione rilevata, 2 = illeggibile).

Semantica e limiti:

- modifica di un record, cancellazione intermedia, riordino o troncamento della coda vengono segnalati (`record_hash_mismatch`, `sequence_gap`, `broken_link`, `head_mismatch`);
- la retention/capacity elimina legittimamente i record più vecchi: il primo superstite è l'àncora ed è riportato come `pruned_before`;
- gli eventi salvati prima dello schema v6 sono `unchained_legacy`: contati, mai garantiti;
- la catena prova la coerenza, non l'autenticità: chi può riscrivere l'intero database può ricostruirla. Registra `head_hash` fuori dall'host (es. a ogni backup) per rilevarlo.

### Backup

Usa l'API di backup online di SQLite invece di copiare direttamente un database WAL attivo:

```bash
docker compose --profile ops run --rm backup
```

I backup vengono salvati in `AEGIS_BACKUP_DIR` (default `/data/backups`) e ruotati secondo `AEGIS_BACKUP_KEEP`. Il servizio backup del Compose usa il volume condiviso `aegis-data` con `network_mode: none`, perché non necessita di accesso di rete. I file completati vengono finalizzati atomicamente con permessi riservati al proprietario; gli eventuali file `.part` incompleti vengono rimossi. Applica a backup e database primario le stesse regole di privacy, controllo accessi e retention. Verifica periodicamente il ripristino.

### Migrazioni dello schema del database

Il database del collector ha un'unica versione di schema in SQLite `PRAGMA user_version`, condivisa da eventi, sessioni, casi, alert, collegamenti di correlazione e metadati delle evidenze PCAP. Le migrazioni si trovano in `src/aegis_nexus/migrations.py`, sono solo in avanti e vengono eseguite automaticamente all'avvio:

- ogni migrazione gira in una propria transazione `BEGIN IMMEDIATE` insieme all'aggiornamento della versione e a una riga nel registro `schema_migrations`; in caso di errore tutto viene annullato e resta la versione precedente;
- prima che la prima migrazione pendente modifichi un database non vuoto su disco, il collector crea un backup online in `AEGIS_BACKUP_DIR`, chiamato `aegis-pre-migration-v<origine>-to-v<destinazione>-<timestamp>.db`; il lock di scrittura mantiene coerente la sorgente e un errore di backup interrompe l'avvio prima di qualsiasi modifica allo schema;
- avvii concorrenti (ad esempio più worker Gunicorn) si serializzano sul lock di scrittura, quindi ogni migrazione viene applicata una sola volta;
- un database scritto da una release **più recente** viene rifiutato con `SchemaVersionError` e lasciato intatto. Non esistono migrazioni all'indietro: per tornare a una versione precedente dell'applicazione ripristina un backup fatto prima dell'aggiornamento;
- i database creati prima del versionamento (`user_version = 0`) vengono adottati dalla migrazione 1, che crea solo tabelle/indici mancanti e applica gli aggiornamenti storici delle colonne.

La risposta autenticata di `/api/v1/operations/status` espone `collector.database_schema` (versione corrente, ultima versione supportata e migrazioni applicate); la readiness risulta degradata se lo schema non è aggiornato. Il backup automatico pre-migrazione è una rete di sicurezza: continua a usare `make backup` per i punti di ripristino manuali/programmati e verifica i restore. `make verify-restore BACKUP=<file>` (o `python scripts/verify_restore.py <file>`) esegue una verifica automatica del restore: copia il backup in una posizione usa-e-getta (senza toccare l'originale), esegue `integrity_check` di SQLite, controlla che la versione di schema sia supportata e percorre la hash-chain degli eventi, stampando un report JSON e uscendo con codice diverso da zero se un backup è inutilizzabile o mostra evidenze di manomissione.

La CI esegue la matrice completa di upgrade dallo schema non versionato `v0` e da ogni versione registrata precedente fino alla release corrente. Ogni percorso deve preservare un record-evidenza sentinella, produrre il registro completo delle migrazioni e il set finale di tabelle, oltre a conservare un backup pre-migrazione alla versione di origine. La matrice deriva da `LATEST_SCHEMA_VERSION`: aggiungere una migrazione rende automaticamente la versione fino a quel momento corrente parte della copertura obbligatoria.

Per aggiungere una migrazione, accoda `Migration(<versione successiva>, "<nome>", <funzione>)` a `MIGRATIONS`, non modificare né riordinare mai una migrazione già rilasciata e mantieni verde l'intera matrice di upgrade.
