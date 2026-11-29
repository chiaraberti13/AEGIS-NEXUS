# Roadmap AEGIS-NEXUS

Base di analisi: `4e8edad` su `main`. Progetto maturo come laboratorio SOC, con validazione di distribuzione da ripetere. Prospettive applicate: prodotto, architettura, sicurezza difensiva, privacy, storage, performance, Visual Design, UX, accessibilità, localizzazione e QA. Ruoli e responsabilità in [COMPETENZE.md](COMPETENZE.md).

## Evidenze e decisioni

| Area | Evidenza | Decisione |
| --- | --- | --- |
| Prodotto e funzionalità | Decoy isolati e collector con telemetria firmata. Console con triage, sessioni, IOC, casi, audit e report. Integrazioni optional per Suricata, SIEM e PCAP. | Investire sul percorso da evento a caso e condivisione. Usare fixture sintetiche per il primo avvio del laboratorio. |
| Architettura e qualità | Flask e Gunicorn, 12 blueprint, moduli SQLite per dominio, frontend a moduli ES. Il Dockerfile installa un wheel, mentre la CI Python installa in modalità editable. | Mantenere lo stack e i contratti esistenti. Verificare i confini con test di distribuzione e API. Estrarre nuovi moduli quando il codice lo richiede ([ADR 0003](adr/0003-modularization-strategy.md)). |
| Sicurezza e privacy | Autenticazione dei sensori e dell’operatore, isolamento Compose, retention, audit e bundle con hash. Il parser dei profili report ripiegava su `internal` con input invalido. | Priorità ai confini di condivisione, alla redazione e alla verifica di ripristino. |
| Prestazioni e scalabilità | SQLite è il runtime del collector. L’adattatore PostgreSQL è autonomo. Il test di normalizzazione copre il costo CPU, mentre dashboard, contesa tra worker e latenze end-to-end richiedono misure proprie. | Ottimizzare dopo profilazione. Estendere PostgreSQL al runtime solo se emerge una soglia operativa o un requisito di disponibilità che lo giustifica. |
| Visual Design, UX, accessibilità, lingue | Tema SOC, catalogo IT/EN, navigazione per viste, dialogo chiave operatore, filtri e mappa. I test browser esistenti coprono navigazione e rendering di dati ostili. | Conservare l’identità visiva. Intervenire su focus, gerarchia dei controlli, viewport stretti, formati locali e alternative testuali delle visualizzazioni. |
| Documentazione e release | README reciproci, guide operative e ADR. Workflow su push con controlli dipendenze, immagine e isolamento. Nessuna issue aperta restituita dalla ricerca iniziale. | Mantenere questa roadmap come riferimento canonico. Collegare ogni guida alle capacità verificabili e ripetere la verifica su checkout pulito. |

## Backlog

Le stime sono giorni di lavoro indicativi. L’ordine privilegia distribuzione, riservatezza e percorso investigativo.

| ID | Stato | Priorità, beneficio, impatto e stima | Dipendenze | Criterio di chiusura e verifica |
| --- | --- | --- | --- | --- |
| AN-01 | FEATURE_DONE | P0 · ripristina console e risorse da wheel · distribuzione · 0,5 g | — | Il wheel contiene template, CSS e JS. Da un ambiente esterno al checkout, `/`, `/health` e risorse rispondono 200. Ripetere con immagine CI. |
| AN-02 | FEATURE_DONE | P0 · evita esportazioni complete accidentali · API, privacy e report · 1 g | — | Profili invalidi respinti, formati condivisibili redatti, avvisi IT/EN e bundle esplicitamente interno. Verificare report di caso e riepiloghi, inclusi JSON, Markdown e PDF. |
| AN-03 | FEATURE_DONE | P1 · rende utilizzabile la console con tastiera · UX/UI · 1–2 g | AN-01 | Accesso, cambio lingua, filtri e navigazione utilizzabili con tastiera e focus visibile. Il gate operatore è un dialog modale (`role="dialog"`/`aria-modal`/`aria-labelledby`/`aria-describedby`) con focus trap e toggle lingua disponibile prima del login; skip-link al contenuto principale; la nav espone `aria-current="page"` sulla voce attiva (stato non solo cromatico); focus visibile via `:focus-visible`. Verificato dallo smoke di navigazione esteso (`tests/browser/nav_smoke.cjs`) e da un guard focalizzato sul focus-trap del dialog (`tests/browser/a11y_keyboard_smoke.cjs`), entrambi Node+Playwright. L'audit esteso di viewport stretti, zoom, contrasto e lettore di schermo resta tracciato in AN-07. |
| AN-04 | FEATURE_DONE | P1 · stabilisce capacità e colli di bottiglia · prestazioni e release · 2–3 g | AN-01 | Baseline misurata e documentata in [PERFORMANCE.md](PERFORMANCE.md), riproducibile con `scripts/benchmark.py`. Ingest store p50 sub-ms (627–953 ev/s, ~1,5 KB/evento); dashboard p50 38→402→598 ms a 1k/10k/50k (collo di bottiglia: decodifica JSON per-riga ~54 %, non un indice mancante); scritture serializzate (throughput piatto, coda p99 14→181 ms da 1 a 8 scrittori, nessun `busy_timeout`); ingest HTTP p50 ~2–2,6 ms. Ottimizzazione applicata e misurata: `synchronous=NORMAL` in WAL (−54 % p50, +71 % throughput, senza costo di integrità). Ambiente e metodologia registrati. Rimedio dashboard rinviato ad AN-09. |
| AN-09 | PARTIAL | P2 · riduce il costo dashboard su finestre grandi · prestazioni · 1–2 g | AN-04 | Ridurre il costo O(eventi-in-finestra) del dashboard documentato in PERFORMANCE.md. Primo passo applicato: il dashboard decodifica solo i blob effettivamente usati (`observed`/`derived`/`collector`, salta `enrichment`/`hypotheses`) con output identico — p50 −8 % e p95 −37 % a 10k eventi con blob popolati. Resta: cache del payload a TTL breve e/o rollup incrementali mantenuti all'ingest. Criterio: p50 dashboard a 10k eventi ridotto ulteriormente in modo misurabile (benchmark prima/dopo) mantenendo identici i campi di risposta e i test esistenti. |
| AN-05 | FEATURE_DONE | P1 · consolida equivalenza e privacy dello storage · integrazioni · 1–2 g | AN-02 | Contratto `StorageBackend` verificato su PostgreSQL 16 reale (suite cross-backend, 520 test verdi con `AEGIS_TEST_POSTGRES_DSN`). Ripristino e integrità dimostrati su fixture SQLite: backup → `verify_integrity` ok → `verify_restore` ok → la hash chain rileva una manomissione a riga singola (`record_hash_mismatch`) che `quick_check` non vede. Funzioni solo-SQLite ora esplicite: la hash-chain tamper-evident è SQLite-only e `PostgresBackend.verify_event_chain()` risponde `supported:false/ok:false` (ADR 0002), documentata in STORAGE.md IT/EN. Resta differita ad AN-08 la validazione del runtime PostgreSQL end-to-end e del deployment concorrente. |
| AN-06 | TODO | P2 · riduce il tempo al primo caso · onboarding e investigazione · 2–3 g | AN-02, AN-03 | Percorso guidato bilingue con fixture sintetiche già compatibili con lo schema, provenienza visibile e flusso fino al report redatto. Confrontare con l’onboarding attuale usando tempo e completamento del percorso. |
| AN-07 | TODO | P2 · rende leggibili dati e mappe a più utenti · visual e i18n · 2–3 g | AN-03, AN-04 | Alternative tabulari per visualizzazioni chiave, feedback per vuoto/errore/caricamento, formati IT/EN coerenti. Audit tastiera, contrasto, zoom, viewport stretti, movimento ridotto e lettore di schermo. |
| AN-08 | TODO | P1 · verifica un candidato stabile · release · 2–3 g | AN-01–AN-07 | Suite completa, smoke dell’immagine da checkout pulito, compatibilità PostgreSQL, isolamento ed egress su host Linux, backup/rollback, supply chain, audit accessibilità e doc IT/EN. Valutare controlli definitivi e tag solo dopo verifica positiva. |

## Supply chain

- Remediata `PYSEC-2026-2858` (paramiko `rsakey.py` ammetteva SHA-1): il pin runtime passa a `paramiko>=5,<6` e il lock con hash a `paramiko==5.1.0` (dipendenze transitive già soddisfatte dal lock, hash verificati contro PyPI). Rimossa la soppressione `--ignore-vuln PYSEC-2026-2858` dalla CI e aggiornata la triage in SUPPLY_CHAIN.md: `pip-audit --requirement requirements.lock` ora riporta «No known vulnerabilities found» e la suite resta verde (520 test con PostgreSQL). Contribuisce al percorso di sicurezza/supply chain di AN-08.

## Continuità

La [roadmap storica](https://github.com/chiaraberti13/AEGIS-NEXUS/blob/142f007/ROADMAP.md) resta consultabile nel commit precedente alla rimozione (`adfaf18`). I cicli Foundation, A–I, K, L e P risultano chiusi storicamente per implementazione o decisione, con evidenze e limiti nel documento originale. Il ciclo J Study Mode resta archiviato. La regola Sigma è rinviata dall’ADR 0001. Il layer servizi generalizzato è chiuso dall’ADR 0003. Zeek e fingerprint nativi seguono gli ADR 0004 e 0005. HASSH, passthrough JA4H e sidecar PCAP risultano presenti. La cattura live richiede verifica su un host adatto.

Baseline locale aggiornata (2026-11-28): 498 test superati e 21 saltati con il solo SQLite; con un PostgreSQL 16 effimero (`initdb` + `pg_ctl`, DSN `AEGIS_TEST_POSTGRES_DSN`) 520 superati e 1 saltato (solo IPv6 loopback non disponibile sul runner). Il ramo PostgreSQL della suite di compatibilità è quindi passato da saltato a verde su database reale. Verifiche di igiene nella stessa sessione: `ruff` e `mypy` puliti; `bandit -r src --baseline .bandit-baseline.json` senza nuovi problemi (exit 0); i due smoke browser (Node + Playwright, XSS e navigazione) eseguiti e verdi in questo ambiente (la nota storica «Playwright mancante» non si applica qui); smoke di avvio della console verde (`/health`, `/`, `/static/app.js`, `/static/styles.css`, `/static/i18n.js` → HTTP 200 via `create_app` + test client). Baseline storica precedente: 494 test superati, 21 saltati (PostgreSQL e pypdf), 2 smoke browser interrotti dall’eseguibile Playwright mancante. Misura locale su SQLite con 5.000 eventi sintetici e un solo scrittore: ingest p50 0,28 ms, p95 0,86 ms, p99 1,53 ms e dashboard mediana 93,80 ms su 10 chiamate. La misura esclude HTTP, detection e concorrenza. Il lock generato con Python 3.13 ometteva una dipendenza condizionale di aiohttp richiesta dal runtime Python 3.12. Il confronto dei wheel ha confermato che il pacchetto precedente ometteva template e risorse statiche. Installazione con hash verificati in un ambiente pulito e smoke da wheel superati: HTTP 200 su /health, /, app.js e styles.css. Verifica mirata report e contratto API: 29 test superati, incluso PDF con pypdf. Nessun audit di rilascio concluso.


## Ripresa da `06a6660`

- AN-03. Chromium ha verificato accesso con chiave, errore bilingue, cambio lingua prima dell’accesso, focus, navigazione e dialogo a 390 px. Contrast test, zoom e lettore di schermo rimangono in AN-07.
- AN-04. La console evita richieste periodiche fuori dalle viste che le usano, non sovrappone refresh e mantiene la paginazione storica. La mappa segue la cadenza del proprio controllo live. Lo smoke di navigazione verifica richieste in uscita e righe conservate.
- AN-04. Prova HTTP su loopback, Gunicorn con 2 worker × 4 thread, SQLite temporaneo, 80 richieste alternate ingest/dashboard con 8 client. A 500 eventi iniziali: 75,6 richieste/s, p95 ingest 332 ms e dashboard 257 ms, circa 3,9 MB su disco. A 5.000 eventi: 13,3 richieste/s, p95 ingest 1.797 ms e dashboard 2.092 ms, circa 9,9 MB. Tutte le risposte HTTP 200/201. Una corsa per volume, inclusi effetti di avvio e concorrenza. Ripetere su più corse e separare saturazione CPU, latenza di lettura e attese SQLite prima di cambiare storage o schema.
- Suite locale: 500 superati, 21 saltati per DSN PostgreSQL assente. Due smoke Chromium ripetuti dopo il caso mobile, entrambi verdi. Ruff, mypy e build wheel superati.
- Punto di ripresa: completare la profilazione AN-04 con più corse e carichi separati, quindi verificare AN-06 e AN-07. Nel gate AN-08 ripetere le prove da immagine su host Docker/Linux e i controlli di release. L’applicazione usa SQLite, mentre il contratto standalone PostgreSQL va verificato separatamente.

- AN-06. README IT/EN con percorso dalla telemetria locale al caso. Il nuovo download Markdown usa il profilo condivisibile del server, con nome file esplicito. Lo smoke Chromium attraversa evento sintetico, creazione del caso, collegamento all’evidenza e download redatto. Rimane il confronto dei tempi di completamento con operatori.
- AN-07. Durante un aggiornamento periodico le righe del feed con focus conservano il focus. Lo smoke verifica anche l’azione da tastiera dopo un refresh. Restano alternative testuali per timeline/heatmap e audit manuale.
- La revisione delle guide ha corretto la descrizione delle porte: la console si associa al loopback per default, i sensori hanno porte pubblicate sull’host. La raggiungibilità effettiva dipende da firewall e rete.

## Ripresa da `4a3592e`

- AN-07. Timeline eventi, timeline IP unici e heatmap dispongono ora di tabelle apribili da tastiera, con intervalli UTC e intestazioni IT/EN. Lo smoke Chromium verifica apertura e conteggi. Verifica manuale con lettore di schermo, contrasto e zoom ancora da completare.
- Verifiche locali della tranche: 500 test superati, 21 saltati per DSN PostgreSQL assente. Ruff e mypy superati.
- AN-04. La dashboard legge soltanto le colonne che usa. Il profilo su 5.000 eventi sintetici ha contato 15.000 decodifiche JSON contro le precedenti 25.000. Due misure seriali hanno dato mediane di 86,84 → 83,37 ms (15 chiamate per versione) e 97,55 → 61,64 ms (12 chiamate per versione, ordine alternato). La variabilità impedisce di trasferire queste percentuali al p95 HTTP. Verificata uguaglianza dell’intera risposta su quattro varianti (base, ricerca, filtro, inclusione simulazioni).
- Wheel installato fuori dal checkout con cinque risposte HTTP 200, incluse console, risorse statiche, health e API dashboard.
- AN-04. Confronto a 4 thread nello stesso processo, 5.000 eventi iniziali per database temporaneo e 3 corse da 40 operazioni per versione e scenario. Mediana dei p95 per corsa: sole letture dashboard 2.904 → 1.997 ms, carico misto dashboard/ingest 2.386 → 1.798 ms per le letture, sole scritture 14,11 → 14,47 ms. La replica da 12 operazioni ha mostrato la stessa direzione per le letture. È un test del livello storage, senza HTTP né processi Gunicorn separati. AN-04 resta PARTIAL fino alla ripetizione HTTP a più volumi con la separazione delle attese SQLite dal costo di aggregazione.
- Punto di ripresa: ripetere il confronto HTTP con Gunicorn e SQLite su dati sintetici a più volumi, separando letture, scritture e carico misto. In parallelo, AN-06 richiede il confronto del tempo al primo caso e AN-07 richiede l’audit manuale.


## Ripresa da `91a7747`

AN-04. Il [benchmark HTTP](../scripts/benchmark_dashboard.py) riproduce il carico su loopback con 2 worker Gunicorn, 4 thread per worker, 8 client e 24 richieste per corsa. Confronto tra `7137d5c` e `91a7747`, due corse per versione e scenario. Tutte le richieste hanno restituito il codice previsto.

| Eventi iniziali | Carico | p95 dashboard prima → dopo | p95 ingest prima → dopo | Richieste/s prima → dopo | SQLite + WAL dopo |
| --- | --- | ---: | ---: | ---: | ---: |
| 500 | Lettura | 366 → 256 ms | — | 53,5 → 59,2 | 0,96 MB |
| 500 | Scrittura | — | 241 → 208 ms | 62,9 → 65,4 | 2,48 MB |
| 500 | Misto | 303 → 190 ms | 354 → 295 ms | 49,9 → 66,3 | 1,54 MB |
| 5.000 | Lettura | 1.998 → 2.200 ms | — | 6,0 → 6,9 | 7,17 MB |
| 5.000 | Scrittura | — | 722 → 494 ms | 23,1 → 27,5 | 8,66 MB |
| 5.000 | Misto | 1.848 → 1.375 ms | 487 → 1.082 ms | 10,0 → 14,8 | 8,07 MB |

Misura separata su 5.000 eventi, 3 corse da 24 operazioni in un processo, timing di `BEGIN IMMEDIATE`. Le mediane del p95 per acquisizione transazione e ingest totale sono state rispettivamente <0,01 / 0,93 ms con uno scrittore, 18,94 / 21,43 ms con 4 thread in sola scrittura e 2,81 / 25,51 ms in carico misto. Il costo di acquisizione cresce sotto scritture concorrenti. La latenza mista comprende anche esecuzione concorrente e altri costi applicativi, quindi la misura del lock non spiega da sola il p95 HTTP.

AN-04 è completata funzionalmente per la baseline richiesta. Le due corse per scenario non definiscono una capacità produttiva. Il p95 HTTP a 5.000 eventi in sola lettura e il p95 ingest in carico misto sono saliti. Nessuna raccomandazione di sostituzione dello storage sulla base di questo campione. AN-08 deve ripetere la matrice sull’immagine candidata con retention, firme e carico sostenuto per validare i margini.

AN-07. La console annuncia i caricamenti espliciti e i fallimenti di aggiornamento in italiano e inglese. Dopo un errore mantiene i dati precedenti e rimuove l’avviso alla prima risposta valida. Lo smoke Chromium forza un HTTP 503 e verifica comparsa e rimozione del messaggio. Rimangono contrasto, zoom e lettore di schermo.

Verifiche della tranche: 500 test superati, 21 saltati per DSN PostgreSQL assente. Ruff, mypy, sintassi JS, build wheel e smoke d’installazione con cinque risposte HTTP 200 superati.

Punto di ripresa: completare l’audit manuale AN-07 e il confronto del tempo al primo caso AN-06. Per AN-08 verificare immagine Docker/Linux e contratto PostgreSQL, quindi ripetere backup/rollback e benchmark sostenuto sull’immagine candidata.
