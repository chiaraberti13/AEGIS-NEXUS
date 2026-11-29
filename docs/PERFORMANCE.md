# Performance baseline

Roadmap item **AN-04**. This is a measured baseline, not a target: it records
the costs the collector actually incurs on representative synthetic fixtures,
the environment they were taken in, and how to reproduce them, so that any
future index, aggregation or storage change is justified by numbers.

## How to reproduce

```bash
pip install -e '.[dev]'
python scripts/benchmark.py --json baseline.json
```

`scripts/benchmark.py` builds throwaway databases under a temp directory
(read-only w.r.t. the repo) and measures four surfaces: store-level ingest,
dashboard query, SQLite write contention, and end-to-end HTTP ingest. Latencies
are wall-clock milliseconds; percentiles use the nearest-rank method. Raise
`--volumes` for a capacity study. Results depend on CPU, filesystem and SQLite
build — always record the environment block the tool prints.

## Environment of record

| Field | Value |
|---|---|
| Date | 2026-11-29 |
| Python | 3.13.18 |
| SQLite | 3.53.1 |
| Platform | Linux 6.18 x86_64 (cloud container) |
| Journal | WAL, `synchronous=NORMAL`, `busy_timeout=5000` |
| Fixture | synthetic events, timestamps spread over the last 6 h, 254 source IPs, 3 services |

Hardware here is a shared cloud container; treat the absolute numbers as
order-of-magnitude and the *shape* (how cost scales with volume and
concurrency) as the durable result. Re-run on the target host before sizing a
deployment.

## Results

### Store ingest (raw persistence: write lock + row insert + hash chain + periodic maintenance)

| Events | p50 | p95 | p99 | max | throughput | disk/event |
|---:|---:|---:|---:|---:|---:|---:|
| 1 000 | 0.65 ms | 1.74 ms | 13.2 ms | 17 ms | 953 ev/s | 1 974 B |
| 10 000 | 0.83 ms | 1.94 ms | 16.2 ms | 62 ms | 792 ev/s | 1 547 B |
| 50 000 | 0.84 ms | 2.06 ms | 20.1 ms | 1 606 ms | 627 ev/s | 1 496 B |

Ingest is sub-millisecond at the median and scales gently with volume. Two tail
effects: p99 sits near 15–20 ms (a commit landing on a WAL auto-checkpoint), and
a single ~1.6 s outlier appears at 50 k — a full checkpoint stall. Disk settles
at ~1.5 KB/event including indexes and the hash chain.

#### Applied optimisation — `synchronous=NORMAL`

The previous configuration left SQLite's default `synchronous=FULL`, which
fsyncs on every commit. `commit` was ~49 % of ingest latency in a profile.
WAL's recommended companion is `synchronous=NORMAL`: no corruption on an
application crash or power loss, with the single relaxation that a power/OS
crash may lose the most recently committed, not-yet-checkpointed
transaction(s). Each AEGIS write commits the event row and its hash-chain head
update atomically, so a lost tail transaction drops a whole event, never a
half-chained one, and the chain stays valid. Measured on the same fixture
(4 000 events, warm):

| synchronous | p50 | p95 | throughput |
|---|---:|---:|---:|
| FULL (before) | 1.83 ms | 3.15 ms | 462 ev/s |
| **NORMAL (now)** | **0.84 ms** | **2.00 ms** | **791 ev/s** |

−54 % median latency, +71 % throughput, at no integrity cost. Set in
`enable_wal()` so every store connection inherits it.

### Dashboard query (24 h window)

| Events in window | p50 | p95 | p99 |
|---:|---:|---:|---:|
| 1 000 | 38 ms | 39 ms | 42 ms |
| 10 000 | 402 ms | 460 ms | 507 ms |
| 50 000 | 598 ms | 771 ms | 854 ms |

**This is the dominant scaling cost and the first thing to address for large
windows.** The dashboard reads every event in the window (capped at
`analytics_max_events = 20 000`) and aggregates in Python. A profile at 10 000
events attributes ~54 % of the time to `_decode` / `json.loads`: the five JSON
blob columns (`observed`, `enrichment`, `derived`, `hypotheses`, `collector`)
are decoded for *every* row on *every* dashboard call, because the rich
aggregations (credentials, commands, MITRE techniques, CVEs, IOCs) live inside
those blobs rather than in materialised columns.

**Applied first step:** the dashboard now decodes only the three blob columns
it actually reads (`observed`, `derived`, `collector`) via
`_decode_analytics_row`, skipping `enrichment` and `hypotheses`
(`hypotheses_in_analytics` is False, and country/asn/lat/lon come from
materialised columns). Output is byte-for-byte identical. On 10 000 events with
production-shaped enrichment/hypotheses blobs the dashboard p50 drops ~8 %
(473→435 ms) and p95 ~37 % (823→516 ms); with empty blobs the gain is ~3 %.

Further remediations, in increasing effort (tracked as AN-09, not yet
implemented): (a) a short-TTL cached dashboard payload, since the view refreshes
far more often than the data changes; (b) incremental rollups maintained on
ingest for the blob-derived aggregations. Indexing is **not** the lever here —
`idx_events_ts` already serves the window predicate; the residual cost is
per-row Python decoding of the two blobs the aggregations genuinely need, not
the row scan.

### SQLite write contention (concurrent writers, one database)

| Writers | ops | p50 | p95 | p99 | throughput | busy timeouts |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2 000 | 0.89 ms | 2.17 ms | 14.3 ms | 700 ev/s | 0 |
| 2 | 4 000 | 1.07 ms | 9.57 ms | 23.6 ms | 675 ev/s | 0 |
| 4 | 8 000 | 2.43 ms | 21.8 ms | 81.0 ms | 622 ev/s | 0 |
| 8 | 16 000 | 2.78 ms | 55.5 ms | 181 ms | 620 ev/s | 0 |

SQLite serialises writes (`BEGIN IMMEDIATE`). Adding writers does **not** raise
throughput — it stays ~620–700 ev/s — it only grows the tail: p99 climbs from
14 ms (1 writer) to 181 ms (8 writers). The 5 s `busy_timeout` absorbs the
contention, so no writes fail. Implication: a single collector is write-bound at
roughly 600–950 ev/s on this host; that is ample for a honeypot's event rate.
Needing materially higher *concurrent write* throughput — not just more
events — is the condition that would justify the PostgreSQL runtime tracked by
AN-05/ADR 0002, and only then.

### HTTP ingest (full pipeline: auth, clock validation, enrichment, threat context, store, detection, forwarding)

| Events | p50 | p95 | p99 | max | throughput |
|---:|---:|---:|---:|---:|---:|
| 500 | 2.65 ms | 8.30 ms | 17.3 ms | 27 ms | 310 ev/s |
| 2 000 | 2.13 ms | 7.71 ms | 16.4 ms | 58 ms | 358 ev/s |

The full ingest path is ~2–3× the raw store cost — the added work is
enrichment, threat-context tagging and synchronous detection evaluation per
event. Still single-digit-millisecond median end to end.

## Summary of findings

1. **Ingest** — sub-ms median, write-bound at ~600–950 ev/s single-process.
   `synchronous=NORMAL` applied (+71 % throughput, no integrity cost).
2. **Dashboard** — the real scaling bottleneck: O(events in window) Python-side
   JSON decoding, ~0.4–0.9 s at 10 k–50 k events. First step applied (decode
   only the blobs the analytics read: p50 −8 %, p95 −37 % on populated blobs,
   identical output); caching / rollups tracked as AN-09. Indexing is not the
   lever.
3. **Concurrency** — writes serialise; more writers add tail latency, not
   throughput. A different storage backend is justified only by a real
   concurrent-write requirement.
4. **Disk** — ~1.5 KB/event including indexes and hash chain.

---

## Italiano

Voce di roadmap **AN-04**. Baseline misurata, non un obiettivo: registra i costi
reali del collector su fixture sintetiche rappresentative, l'ambiente di misura
e come riprodurli, così che ogni futuro indice, aggregazione o cambio di storage
sia giustificato dai numeri.

### Come riprodurre

```bash
pip install -e '.[dev]'
python scripts/benchmark.py --json baseline.json
```

Lo strumento usa database usa-e-getta in una cartella temporanea (non tocca il
repo) e misura quattro superfici: ingest a livello di store, query dashboard,
contesa in scrittura di SQLite e ingest HTTP end-to-end. Le latenze sono in
millisecondi wall-clock; i percentili usano il metodo nearest-rank. I risultati
dipendono da CPU, filesystem e build di SQLite: registra sempre il blocco
ambiente stampato.

### Ambiente di riferimento

Data 2026-11-29 · Python 3.13.18 · SQLite 3.53.1 · Linux 6.18 x86_64 (container
cloud) · WAL con `synchronous=NORMAL` e `busy_timeout=5000` · fixture: eventi
sintetici con timestamp distribuiti nelle ultime 6 h, 254 IP sorgente, 3
servizi. L'hardware è un container condiviso: i valori assoluti vanno letti come
ordine di grandezza, mentre la *forma* (come il costo scala con volume e
concorrenza) è il risultato stabile. Rimisura sull'host di destinazione prima di
dimensionare un deployment.

### Risultati in sintesi

- **Ingest store**: p50 sotto il millisecondo, p95 ~2 ms, throughput 627–953
  ev/s; coda p99 ~15–20 ms per l'auto-checkpoint WAL, con un picco isolato di
  ~1,6 s a 50 k (stallo di checkpoint). ~1,5 KB/evento su disco.
- **Ottimizzazione applicata `synchronous=NORMAL`**: la configurazione
  precedente lasciava il default `FULL` (fsync a ogni commit, ~49 % della
  latenza di ingest in profilazione). In WAL, `NORMAL` è la scelta raccomandata:
  nessuna corruzione su crash dell'applicazione o perdita di alimentazione, con
  l'unica rinuncia che un crash OS/alimentazione può perdere le ultime
  transazioni non ancora sottoposte a checkpoint; riga evento e aggiornamento
  della hash chain sono nella stessa transazione, quindi la chain resta valida.
  Misurato (4 000 eventi, a caldo): p50 1,83→0,84 ms (−54 %), throughput
  462→791 ev/s (+71 %), senza costo di integrità. Impostato in `enable_wal()`.
- **Dashboard (finestra 24 h)**: è il costo dominante di scala — p50 38 ms
  (1 k) → 402 ms (10 k) → 598 ms (50 k). Il ~54 % del tempo è decodifica JSON
  per-riga (`observed`/`enrichment`/`derived`/`hypotheses`/`collector`
  decodificati per ogni evento a ogni chiamata, perché le aggregazioni ricche
  vivono nei blob). Il rimedio è cache a TTL breve e/o rollup incrementali, non
  un indice (`idx_events_ts` già serve il predicato di finestra). Tracciato come
  attività successiva.
- **Contesa in scrittura**: SQLite serializza le scritture; aggiungere scrittori
  non aumenta il throughput (~620–700 ev/s) ma allunga la coda (p99 14→181 ms da
  1 a 8 scrittori). Il `busy_timeout` di 5 s assorbe la contesa (nessun errore).
  Un backend diverso si giustifica solo con un reale requisito di scrittura
  concorrente (AN-05/ADR 0002).
- **Ingest HTTP (pipeline completo)**: p50 ~2–2,6 ms, p95 ~8 ms, ~310–358 ev/s;
  circa 2–3× il costo del solo store per enrichment, threat context e detection
  sincrona.
