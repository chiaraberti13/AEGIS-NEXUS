# Onboarding — first investigation

Roadmap item **AN-06**. A fresh honeypot console is empty until an attack
arrives, so a new operator has nothing to explore. The demo loader seeds a
*lab* collector with a coherent, schema-valid synthetic SSH intrusion so every
view — dashboard, Live Feed, Attack Map, relations graph, IOC workspace and the
case → redacted-report flow — has realistic data at once.

Everything the loader sends is lab-safe and unmistakably synthetic: source IPs
are in the RFC 5737 documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`),
hostnames are RFC 2606 `.example` names, and credentials are lab-only strings.
Nothing is real telemetry or a real indicator.

## Load the scenario

Start a lab collector, then point the loader at it with an allowlisted sensor
key (never run this against a production deployment):

```bash
AEGIS_SENSOR_API_KEY=<sensor-secret> python scripts/load_demo.py
```

To seed a collector that *also* holds real telemetry, keep the demo separable
with `--simulation` (it tags every event `derived.data_mode = "simulation"`):

```bash
AEGIS_SENSOR_API_KEY=<sensor-secret> python scripts/load_demo.py --simulation
```

Simulation-tagged data is excluded from the dashboard analytics by default;
turn on the **Simulation data** toggle in the console topbar to include it (the
choice is remembered per browser), or call the dashboard API with
`?include_simulation=true`. On a dedicated lab box, omit the flag and the
scenario appears in the default views.

## The guided path to a first case

1. **Dashboard** — see the volume timeline, severity and the Attack Map light
   up. The actor `203.0.113.66` dominates the top sources.
2. **Live Feed** — open the newest `command` event; the Event Investigation
   panel shows provenance classes (observed / enrichment / derived / collector)
   so you can tell captured facts from derived artifacts.
3. **Relations** — expand the correlated session to see the SSH brute force →
   accepted credential → reconnaissance → staging download chain, plus the
   cross-service HTTP probe from the same IP.
4. **IOC workspace** — the `wget`/`curl` commands yield derived URL/IP
   indicators (extracted by the collector, not asserted as malicious).
5. **Case** — from an event choose *create case*, link the event (and the
   session) as evidence, add a triage note.
6. **Report** — export the case report. The **shareable** profile masks source
   IPs to their network prefix and removes operator identities; the **internal**
   profile keeps them. Compare the two to see exactly what redaction removes.

The scenario is defined in `scripts/load_demo.py::demo_events()` and its flow to
a redacted report is covered by `tests/test_demo_loader.py`.

---

## Italiano

Voce di roadmap **AN-06**. Una console honeypot appena avviata è vuota finché
non arriva un attacco, quindi un nuovo operatore non ha nulla da esplorare. Il
loader demo popola un collector *di laboratorio* con un'intrusione SSH sintetica
coerente e valida rispetto allo schema, così che ogni vista — dashboard, Live
Feed, Attack Map, grafo delle relazioni, workspace IOC e il flusso caso →
report redatto — abbia subito dati realistici.

Tutto ciò che il loader invia è sicuro per il laboratorio e inequivocabilmente
sintetico: gli IP sorgente sono negli intervalli di documentazione RFC 5737
(`203.0.113.0/24`, `198.51.100.0/24`), i nomi host sono nomi RFC 2606
`.example` e le credenziali sono stringhe solo-lab. Nulla è telemetria reale o
un indicatore reale.

### Caricare lo scenario

Avvia un collector di laboratorio, poi punta il loader su di esso con una chiave
sensore in allowlist (non eseguirlo mai su un deployment di produzione):

```bash
AEGIS_SENSOR_API_KEY=<sensor-secret> python scripts/load_demo.py
```

Per popolare un collector che contiene *anche* telemetria reale, mantieni il
demo separabile con `--simulation` (tagga ogni evento
`derived.data_mode = "simulation"`):

```bash
AEGIS_SENSOR_API_KEY=<sensor-secret> python scripts/load_demo.py --simulation
```

I dati taggati come simulazione sono esclusi dalle analitiche della dashboard
per impostazione predefinita; attiva il toggle **Dati di simulazione** nella
barra superiore della console per includerli (la scelta è ricordata per
browser), oppure chiama l'API dashboard con `?include_simulation=true`. Su una
macchina dedicata al laboratorio, ometti il flag e lo scenario comparirà nelle
viste predefinite.

### Il percorso guidato al primo caso

1. **Dashboard** — osserva la timeline dei volumi, la severità e l'Attack Map
   attivarsi. L'attaccante `203.0.113.66` domina le sorgenti principali.
2. **Live Feed** — apri l'evento `command` più recente; il pannello Event
   Investigation mostra le classi di provenienza (observed / enrichment /
   derived / collector) per distinguere i fatti osservati dagli artefatti
   derivati.
3. **Relations** — espandi la sessione correlata per vedere la catena brute
   force SSH → credenziale accettata → ricognizione → download di staging, più
   la sonda HTTP dallo stesso IP.
4. **Workspace IOC** — i comandi `wget`/`curl` producono indicatori URL/IP
   derivati (estratti dal collector, non dichiarati malevoli).
5. **Caso** — da un evento scegli *crea caso*, collega l'evento (e la sessione)
   come evidenza, aggiungi una nota di triage.
6. **Report** — esporta il report del caso. Il profilo **shareable** maschera
   gli IP sorgente al prefisso di rete e rimuove le identità operatore; il
   profilo **internal** le conserva. Confronta i due per vedere esattamente cosa
   rimuove la redazione.

Lo scenario è definito in `scripts/load_demo.py::demo_events()` e il suo flusso
fino al report redatto è coperto da `tests/test_demo_loader.py`.
