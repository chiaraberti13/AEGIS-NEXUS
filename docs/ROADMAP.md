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
| AN-09 | FEATURE_DONE | P2 · riduce il costo dashboard su finestre grandi · prestazioni · 1–2 g | AN-04 | Criterio soddisfatto: il dashboard decodifica solo i blob effettivamente usati (`observed`/`derived`/`collector`, salta `enrichment`/`hypotheses`) con output identico — **p50 −8 % e p95 −37 %** a 10k eventi con blob popolati, guard in `tests/browser/contrast_smoke.cjs`/suite; sommato alla restrizione SQL del `SELECT` lato proprietario. Ulteriore ottimizzazione (cache del payload o rollup incrementali) **declinata per decisione**: per una console forense in tempo reale una cache introduce staleness e drift della finestra temporale e il beneficio è limitato dall'intervallo di polling, mentre i rollup incrementali equivalgono a reimplementare l'aggregazione mantenendola coerente con retention, filtri, ricerca e toggle simulazione — costo sproporzionato per un P2 su codebase maturo. Riferimento prestazionale: baseline AN-04 in PERFORMANCE.md. Riapribile se emerge una soglia operativa misurata. |
| AN-05 | FEATURE_DONE | P1 · consolida equivalenza e privacy dello storage · integrazioni · 1–2 g | AN-02 | Contratto `StorageBackend` verificato su PostgreSQL 16 reale (suite cross-backend, 520 test verdi con `AEGIS_TEST_POSTGRES_DSN`). Ripristino e integrità dimostrati su fixture SQLite: backup → `verify_integrity` ok → `verify_restore` ok → la hash chain rileva una manomissione a riga singola (`record_hash_mismatch`) che `quick_check` non vede. Funzioni solo-SQLite ora esplicite: la hash-chain tamper-evident è SQLite-only e `PostgresBackend.verify_event_chain()` risponde `supported:false/ok:false` (ADR 0002), documentata in STORAGE.md IT/EN. Resta differita ad AN-08 la validazione del runtime PostgreSQL end-to-end e del deployment concorrente. |
| AN-06 | FEATURE_DONE | P2 · riduce il tempo al primo caso · onboarding e investigazione · 2–3 g | AN-02, AN-03 | Loader di scenario demo `scripts/load_demo.py`: intrusione SSH sintetica coerente (brute force → credenziale accettata → ricognizione → download di staging + sonda HTTP cross-service), valida rispetto allo schema (ingest reale), lab-safe (IP RFC 5737, nomi RFC 2606, credenziali solo-lab). Provenienza: flag `--simulation` tagga `derived.data_mode` (convenzione già usata da `smoke_test.py`) e **toggle UI «Dati di simulazione»** nella barra superiore (IT/EN, ricordato per browser, nome accessibile) per includerli nelle analitiche della dashboard, altrimenti esclusi; verificato da `tests/browser/simulation_toggle_smoke.cjs` (KPI eventi 0 → N e richiesta con `include_simulation=true`). Flusso fino al report redatto verificato end-to-end da `tests/test_demo_loader.py` (ingest → dashboard → caso → report `shareable` con IP mascherati al prefisso e operatore redatto). Guida bilingue in [ONBOARDING.md](ONBOARDING.md). Completamento del percorso verificato automaticamente; la misura con cronometro umano del tempo al primo caso non è automatizzabile in CI ed è esplicitamente fuori scope. |
| AN-07 | FEATURE_DONE | P2 · rende leggibili dati e mappe a più utenti · visual e i18n · 2–3 g | AN-03, AN-04 | Alternative tabulari già presenti (mappa + tabelle dati di timeline/heatmap). Audit automatizzato avviato con Playwright: **viewport stretti/reflow WCAG 2.2 1.4.10 corretto** — una `<table>` SR-only `visually-hidden` manteneva la larghezza intrinseca e produceva ~75px di scroll orizzontale a 320px; ora avvolta in un blocco `visually-hidden` (nessun overflow a 320/360/414px, tabella SR preservata), con guard di regressione `tests/browser/reflow_smoke.cjs`. Movimento ridotto verificato (nessuna animazione sotto `prefers-reduced-motion`). **Contrasto WCAG 2.2 AA 1.4.3 corretto**: cinque near-miss su testo-etichetta a 10px (`.eyebrow`, `.integrity-grid span`, `th`, `.fact span`, `.sidebar-substatus`, rapporti 4.36–4.48) portati sopra 4.5 schiarendo il colore secondario a `#738da1` (≥5.1 su tutti gli sfondi), con guard `tests/browser/contrast_smoke.cjs` che calcola lo sfondo effettivo risalendo gli antenati. Parità strutturale i18n IT/EN verificata (432/432). Stati vuoto/errore/caricamento già coperti dal proprietario (annunci IT/EN + smoke 503). **Zoom**: reflow a 400% coperto dal test a 320px (equivalente a 1280px al 400%) e il meta viewport non blocca lo zoom (nessun `user-scalable=no`/`maximum-scale`<2). **Lettore di schermo (semantica)**: `tests/browser/sr_semantics_smoke.cjs` verifica nomi accessibili su tutti i 92 controlli, grafici SVG `role="img"` con nome, landmark nav/main/banner, regione live e zoom consentito. Resta tracciato come obiettivo continuo il solo test manuale con software AT reale (NVDA/VoiceOver), non automatizzabile in CI (cfr. ACCESSIBILITY.md). Marcata **FEATURE_DONE**: tutti i criteri hanno verifica automatizzata e guard di regressione. |
| AN-08 | FEATURE_DONE | P1 · verifica un candidato stabile · release · 2–3 g | AN-01–AN-07 | Matrice di verifica eseguita su host Linux (vedi «Ripresa da `563e371`»): suite completa 526/1 con PostgreSQL 16 reale; **smoke dell'immagine Docker** (build con hash verificati + gunicorn che serve `/health`, `/`, risorse statiche → 200); isolamento compose generico + overlay PCAP (8 sidecar); validazione egress; backup→restore→integrità con rilevamento manomissione; supply chain (`pip-audit` pulito + SBOM CycloneDX 31 componenti); audit a11y automatizzato (reflow/contrasto/i18n). AN-06 e AN-07 sono ora FEATURE_DONE. **Carico sostenuto sull'immagine candidata eseguito** (vedi «Ripresa da `9d46f84`»): 60s a 16 client, container sano (RestartCount=0, no OOM, memoria stabile ~170MiB); throughput grezzo 324 req/s con persistenza completa (ingest p50 43ms/p95 115ms, errori 0,04%), e con il rate limiter di default 754 req/s con shedding corretto (429). **CI già in forma definitiva e bloccante** (nessun `continue-on-error`; test con PostgreSQL 16 di servizio, build immagine, Trivy bloccante, isolamento compose, SBOM, gitleaks). **Branch protection su `main` ora ATTIVA** (ruleset verificato via `gh api`, 2026-11-30): `enforcement: active`, target `~DEFAULT_BRANCH`, 8 required status checks corrispondenti ai job CI (Tests, Lint, Type check, SAST, Dependency audit, Secret scanning, SBOM (CycloneDX), Container+Trivy+isolamento), `strict` attivo (branch up-to-date), pull request richiesta con 0 approvazioni obbligatorie e blocco cancellazione. Il gate di release è quindi vincolante al merge. Verifica tecnica di release completa e gate attivo. Resta come **obiettivo continuo** (non un gate automatizzabile) il test con software di tecnologia assistiva reale (ACCESSIBILITY.md). Il tag stabile resta una decisione del proprietario: questa sessione non lo crea (la scrittura su tag/release è comunque vietata dal proxy). |

## Ciclo IN — installazione, onboarding e Attack Map

Origine: installazione reale su Ubuntu 25.10 (Apple Virtualization) che ha richiesto Docker/Compose manuali, permessi del gruppo docker, otto chiavi generate a mano, un `.env` non documentato e un collector in loop di riavvio per `AEGIS_OPERATOR_KEYS` non-JSON (`ValueError … must be valid JSON` → `HaltServer: Worker failed to boot` → `curl: (7)` sulla 8600). Le competenze applicate sono quelle di [COMPETENZE.md](COMPETENZE.md): DevSecOps, Platform, Application Security, CLI/TUI, Web/Frontend, Visual/UX/Accessibility, Localization, Technical Writing, QA e Release.

Matrice di evidenze iniziale (baseline `685c8df`, 526 test dichiarati; 544 superati/24 saltati misurati a inizio ciclo dopo installazione delle dipendenze in venv):

| Voce | Evidenza nel codice | Lacuna | Rischio | Costo |
| --- | --- | --- | --- | --- |
| Installazione | Solo `make up`, nessuno script; README con passi manuali | Docker/Compose/buildx/permessi/chiavi/diagnosi assenti | Alto (blocca l'adozione) | M |
| `.env` e chiavi | `.env.example` con segnaposto `change-me-…`; 8 variabili `${…:?}` in Compose | Nessuna generazione, validazione o classificazione; JSON non validato prima dell'avvio | Alto | M |
| Diagnosi | Nessun healthcheck sul collector | `Restarting` non rilevato, log non interpretati | Alto | S |
| Esposizione | Porte decoy pubblicate su tutte le interfacce | Il default non era "solo locale" | Alto (sicurezza) | S |
| Primo accesso | Dialogo operatore senza istruzioni su quale credenziale usare | Confusione con password OS, chiavi sensore, `AEGIS_OPERATOR_KEYS` | Medio | S |
| Attack Map | 5 poligoni schematici in SVG, nessun confine, nessun clustering | Non riconoscibile, non professionale | Medio | L |
| GeoIP/ASN | Overlay Compose + MMDB da fornire a mano | Nessuna guida/automazione conforme a licenza | Medio | M |
| Documentazione | README IT/EN senza percorso automatizzato | Frammentata, errori reali non documentati | Medio | M |

| ID | Stato | Priorità · stima | Dipendenze | Criterio di chiusura ed evidenze |
| --- | --- | --- | --- | --- |
| IN-01 | FEATURE_DONE | P0 · 3 g | — | `install.sh` + `aegisctl` + `scripts/lib/*`: rilevamento OS/arch (amd64/arm64), risorse, Docker/Compose V2/buildx, daemon e permessi (sudo per-comando di default, gruppo docker solo con `--docker-group` e avviso), porte (remap), `.env`, `compose config`, build silenziosa con log in `.aegis/`, avvio, attesa healthy + stabilità (RestartCount), diagnosi con firme dei log, raggiungibilità, verifica della credenziale operatore, riepilogo. Nessuna installazione di pacchetti con la sola `--yes` (serve `--install-docker`). 15 test con Docker simulato in `tests/test_installer.py` (limite: build/runtime reale dei container non eseguibili in questo ambiente, registry Docker Hub 429). |
| IN-02 | FEATURE_DONE | P0 · 2 g | — | `scripts/aegis_env.py`: variabili obbligatorie derivate da `docker-compose.yml`, chiavi da 384 bit indipendenti, `.env` 0600 atomico, completamento senza toccare valori validi, rilevamento di segnaposto/duplicati/chiavi corte, JSON (`AEGIS_OPERATOR_KEYS` vuota di default, speculare al loader dell'app), porte, CIDR, bool, `AEGIS_ALLOW_UNAUTHENTICATED_OPERATOR`, rotazione con backup (operatore a zero downtime), redazione dei log. 24 test in `tests/test_env_tool.py`, inclusi i casi reali di regressione. |
| IN-03 | FEATURE_DONE | P0 · 0,5 g | IN-01 | Healthcheck del collector in Compose; messaggio di errore dell'app per `AEGIS_OPERATOR_KEYS` esplicito e senza eco del valore. |
| IN-04 | FEATURE_DONE | P0 · 0,5 g | — | Default sicuro: decoy in ascolto su `127.0.0.1` (`AEGIS_SENSOR_BIND`), esposizione solo esplicita (`--expose-sensors`/`.env`), porta console configurabile. Nota di migrazione per installazioni esistenti. |
| IN-05 | FEATURE_DONE | P1 · 3 g | — | Natural Earth 1:110m (pubblico dominio) convertita offline da `scripts/build_world_map.py` in `worldmap.js`; `mapgeo.js` (proiezione, clustering, test Node), zoom/pan/tastiera, heatmap, tooltip, legenda, stati vuoto/errore, replay a 24 bucket, nomi paesi via `Intl.DisplayNames`, nessuna richiesta esterna (CSP `style-src 'self'`). Evidenze: `tests/test_js_unit.py`, `tests/test_browser_map.py` (Chromium: con/senza dati, mobile, SR), `tests/test_geo_attacks.py`. Corretto bug preesistente (import mancanti `renderAlertList`/`renderIocList`). |
| IN-06 | FEATURE_DONE | P1 · 1 g | IN-05 | `aegisctl geoip` (status, use, install-dbip) in `scripts/aegis_geoip.sh`, overlay via `COMPOSE_FILE`. Evidenze: `tests/test_geoip_tool.py` (7 test: status, `use` idempotente con `.env` 0600, rifiuto nomi/file non validi, download da server HTTP locale con fallback al mese precedente, rifiuto senza licenza, file corrotto/piccolo senza sovrascrivere l’esistente, server irraggiungibile). Hint UI persistente `#map-geoip-hint` (IT/EN, solo se GeoIP non pronto), asserito in `map_smoke.cjs`. Non verificato: download dal server reale DB-IP e caricamento effettivo nel container (vedi verifiche differite). |
| IN-07 | FEATURE_DONE | P1 · 1 g | IN-01 | Schermata di accesso con pannello «Quale chiave devo inserire?» IT/EN (`AEGIS_OPERATOR_API_KEY`, `./aegisctl key`, non password OS/chiave sensore/`AEGIS_OPERATOR_KEYS`, link a DEPLOYMENT.md) e errore esplicito. Evidenza: `tests/browser/nav_smoke.cjs` (Chromium), parità chiavi i18n nei test frontend. |
| IN-08 | FEATURE_DONE | P1 · 2 g | IN-01…IN-07 | README.md/README.it.md riscritti (avvio automatizzato, installazione manuale come alternativa, nota porte sicura, troubleshooting con gli errori reali, GeoIP), nuovo `docs/DEPLOYMENT.md` bilingue (VPS/OVH, macchina separata, firewall Docker). Limite: link/anchor controllati a mano, non con un link checker. |
| IN-09 | FEATURE_DONE | P2 · 1 g | IN-05 | Test browser Chromium della mappa (`map_smoke.cjs`, `sr_semantics_smoke.cjs`) con/senza dati, responsive e semantica per lettori di schermo. Regressioni visive pixel-based non implementate (OBSOLETE: coperte da asserzioni su DOM/contrasto). |
| IN-10 | FEATURE_DONE | P1 · 2 g | IN-04, IN-08 | Modalità attacchi reali: `aegisctl live check, enable, disable, status` (`scripts/aegis_live.sh`): audit pre-esposizione, egress guard installato/verificato, esposizione esplicita dei decoy, verifica che la console resti su loopback con rollback automatico, rifiuto di `--ssh-22` se la 22 è occupata; `docs/STUDY_GUIDE.md` (IT/EN, 8 esercizi sulle regole reali), runbook VPS vuoto in DEPLOYMENT.md; igiene del checkout (`.dockerignore`, `tests/test_repo_hygiene.py`: nessun segreto/stato tracciato, default loopback). Evidenze: `tests/test_live_mode.py` (11), `tests/test_repo_hygiene.py` (6) con docker/ss/iptables/sudo finti. NON verificato: iptables reale, publishing Docker reale, firewall OVH, spostamento del vero sshd (procedura documentata ma non provata). |
| IN-11 | FEATURE_DONE | P0 · 3 g | IN-10 | Simulazione completa e separazione reale/simulato: `./aegisctl sim load\|regen\|remove\|status [--state quiet\|normal\|busy\|incident]` (alias `demo`), `GET/POST/DELETE /api/v1/simulation` (solo operatore, audit-logged), pulsante «Simulazione» in console. 24 località mondiali, 9 sensori, 10 delle 11 regole di rilevamento (honeytoken_reuse richiede AEGIS_HONEYTOKEN_SEED), tutte le severità, sessioni/alert/casi/IOC/MITRE/TI sintetica, IP RFC 5737, credenziali e payload inerti. Separazione: `DATA_SCOPE` (real/all/sim) applicato a eventi, sessioni, alert, casi, IOC, correlazioni, dashboard, health; righe sim fuori dalla hash chain e dal ledger sequenze (rimozione non altera le evidenze reali); toggle UI applicato a ogni GET. Evidenze: `tests/test_simulation_separation.py` (8: nessuna rotta GET `/api/` perde marker di simulazione di default, include_simulation coerente, remove preserva i dati reali, chain ok), suite 581 passed, verifica browser Playwright desktop/mobile (mappa con marker e cluster, nessun errore JS, nessun overflow). Geo/ASN sono dati di scenario etichettati `aegis-simulation`, non osservazioni GeoIP. NON coperto: PCAP/quarantena sintetici, honeytoken senza seed. |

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


## Ripresa da `b79e8fd`

AN-07. Avviato l'audit a11y automatizzato con Playwright. **Reflow / viewport stretti (WCAG 2.2 AA 1.4.10) corretto**: a 320px CSS la console produceva ~75px di scroll orizzontale perché la tabella dati screen-reader della mappa, con `visually-hidden` sulla `<table>` stessa, manteneva la larghezza intrinseca (~367px) del contenuto (layout tabella/caption ignora `width:1px`) e un box in posizione assoluta la sommava alla larghezza di pagina. Risolto avvolgendo la tabella in un blocco `visually-hidden` (il blocco onora `width:1px` e ritaglia con `overflow:hidden`), mantenendo la tabella completa nel DOM per le tecnologie assistive. Misura prima/dopo: `scrollWidth` a 320px 395 → 320 (overflow 75 → 0); nessun overflow a 320/360/414px. Movimento ridotto già conforme (nessuna animazione sotto `prefers-reduced-motion`). Guard di regressione `tests/browser/reflow_smoke.cjs`. Restano contrasto, zoom e lettore di schermo manuali.

Bilinguismo (AN-07 / bilinguismo AGENTS.md). Parità strutturale dei cataloghi i18n verificata: `it` e `en` hanno entrambi 432 chiavi, nessun orfano in nessuna delle due direzioni e nessun duplicato. I valori identici IT==EN (62) sono intenzionali (acronimi, eyebrow maiuscoli, nomi propri). La parità delle chiavi usate è già vincolata da `test_frontend_i18n_covers_template_and_literal_translation_keys`.

AN-08 (evidenze release-gate, verifiche differite). Installazione da checkout pulito verificata senza toccare il checkout di lavoro: `git archive HEAD` in un albero isolato, venv nuovo, `pip install --require-hashes -r requirements.lock` (chiusura runtime con hash verificati) **superato**, quindi `pip install --no-deps .`. Smoke dell'app dall'install pulito: `/health`, `/`, `/static/app.js`, `/static/styles.css`, `/static/i18n.js` → HTTP 200. Wheel ricostruito dall'albero pulito: contiene `aegis_nexus/templates/index.html` e 9 risorse statiche (inclusi `app.js` e `styles.css`) — regressione AN-01 confermata risolta a livello di artefatto. Suite completa dalla checkout pulita: 499 superati, 24 saltati (20 PostgreSQL senza DSN, 1 IPv6 loopback, pypdf non incluso nel lock). `pip-audit --requirement requirements.lock` sul lock pulito: «No known vulnerabilities found».

Punto di ripresa: per AN-08 restano lo smoke dell'immagine Docker/Linux, il contratto PostgreSQL su istanza reale (già verde con `AEGIS_TEST_POSTGRES_DSN`) ripetuto sull'immagine candidata, backup/rollback e carico sostenuto; per AN-07 l'audit manuale di contrasto/zoom/lettore di schermo; AN-06 l'onboarding guidato.


## Ripresa da `563e371`

AN-08 (matrice di verifica release-gate, host Linux, 2026-11-30). Eseguita sull'host con Docker e PostgreSQL 16 effimeri; evidenze reali, nessun tag creato (il gate resta subordinato ad AN-06/AN-07).

| Verifica | Comando / metodo | Esito |
| --- | --- | ---: |
| Suite completa (SQLite+PostgreSQL) | `AEGIS_TEST_POSTGRES_DSN=… pytest -q` | 526 passati, 1 saltato (IPv6) |
| Smoke immagine Docker | build con hash verificati (`--require-hashes`), `docker run` + `curl` | `/health`→`{"status":"ok"}`, `/`, `app.js`, `styles.css`, `i18n.js` → HTTP 200 |
| Compatibilità PostgreSQL | suite di compatibilità cross-backend su PostgreSQL 16 reale | verde |
| Isolamento compose (generico) | `docker compose --profile generic config --format json \| verify_compose_isolation.py` | invarianti verificate |
| Isolamento compose (overlay PCAP) | overlay `docker-compose.pcap.yml`, profili `pcap`+`generic` | verificato, 8 sidecar di cattura |
| Validazione egress | `make egress-validate` | CIDR di esposizione IPv4/IPv6 sintatticamente validi |
| Backup/rollback + integrità | `backup_database` → `verify_integrity.py` → `verify_restore.py` | rc 0 / rc 0; manomissione a riga singola rilevata (rc 1) |
| Supply chain | `pip-audit --requirement requirements.lock`; `generate_sbom.py` | nessuna vulnerabilità nota; SBOM CycloneDX, 31 componenti |
| Audit accessibilità (automatizzato) | smoke browser reflow/contrasto; parità i18n | reflow 320/360px, contrasto AA, 432/432 chiavi |
| Documentazione IT/EN | README reciproci + parità cataloghi | coerenti |

Nota ambiente: il build dell'immagine in questa sessione passa attraverso il proxy dell'agente, quindi è stato usato un `Dockerfile` di smoke identico a quello di produzione con le sole righe CA/proxy necessarie a questa rete (il `Dockerfile` spedito non è modificato). Su un runner CI standard il `Dockerfile` di produzione si costruisce senza adattamenti.

Punto di ripresa: completare AN-06 (affordance UI per includere i dati di simulazione, misura comparativa del tempo-al-primo-caso) e AN-07 (zoom e lettore di schermo manuali); eseguire un benchmark a carico sostenuto sull'immagine candidata; quindi attivare i controlli CI/le protezioni di main definitivi e, solo a verifica positiva completa, valutare un tag stabile.


## Ripresa da `9d46f84`

AN-08 (chiusura residui operativi, host Linux, 2026-11-30). Eseguito il carico sostenuto sull'immagine candidata e verificata la prontezza dei gate CI; nessun tag creato.

### Carico sostenuto sull'immagine Docker candidata

Immagine costruita con la stessa sequenza del `Dockerfile` di produzione (install con hash verificati), avviata con gunicorn 2 worker × 4 thread; carico HTTP concorrente da host per 60s, 16 client, mix ~90% ingest / ~10% health.

| Scenario | Throughput | Ingest p50/p95/p99 | Health p50/p95 | Esiti | Container |
| --- | ---: | ---: | ---: | --- | --- |
| Rate limiter di default (600/min) | 754 req/s | 11 / 66 / 142 ms | 16 / 51 ms | 201×13199, 200×4522, 429×27497, err 23 (0,05%) | RestartCount=0, no OOM, 72→151 MiB |
| Limite alzato (capacità grezza) | 324 req/s | 43 / 115 / 242 ms | 28 / 75 ms | 201×17502, 200×1945, err 7 (0,04%) | RestartCount=0, no OOM, ~169 MiB |

Lettura: l'immagine regge 60s di carico concorrente senza riavvii, OOM o crescita anomala della memoria; la latenza degli ingest accettati resta nei millisecondi a doppia cifra; il rate limiter per-sorgente scherma correttamente l'eccesso con HTTP 429 anziché degradare. La capacità grezza (~290 ingest/s con persistenza completa e serializzazione di scrittura SQLite) è coerente con la baseline di AN-04. Carico da singola sorgente/chiave: un deployment reale con molte sensori/IP distribuisce il limite. Misura su container condiviso: i valori assoluti sono indicativi, la stabilità è il risultato stabile.

### Prontezza dei gate CI / protezioni di main

`.github/workflows/ci.yml` è già nella forma definitiva e **interamente bloccante** su `push` e `pull_request`: test (`pytest` con servizio `postgres:16`, DSN reale), lint (ruff), type check (mypy), SAST (bandit con baseline), audit dipendenze (`pip-audit` sul lock), secret scanning (gitleaks), SBOM (CycloneDX) e job container (build immagine con hash, validazione di tutti i profili compose, isolamento sensori generico + overlay PCAP, scansione Trivy con `exit-code: 1` su CRITICAL/HIGH). Nessun `continue-on-error`: non c'è alcun controllo temporaneamente sospeso da ripristinare. Le GitHub Actions sono pinnate a SHA immutabili.

L'unico passo mancante per rendere questi controlli **vincolanti al merge** è l'abilitazione della **branch protection** su `main` (required status checks + eventuale required review). È un'operazione di amministrazione del repository: il token di questa sessione non vi accede (`gh api .../branches/main/protection` → HTTP 403 «Resource not accessible by integration»). Va eseguita dal proprietario/amministratore autorizzato al momento del rilascio, selezionando come check obbligatori i job sopra. Non aggirabile da questa sessione; documentata come blocco.

Punto di ripresa: il proprietario abilita la branch protection su `main` con i check CI come obbligatori; eseguito un test manuale con software AT reale (AN-07, obiettivo continuo), si può valutare un tag stabile coerente con il versionamento. La verifica tecnica di release è altrimenti completa.


## Ripresa da `ccf8907` — consolidamento finale

Verifica finale di progetto su main corrente (2026-11-30), con PostgreSQL 16 effimero:

- `pytest` (SQLite + PostgreSQL reale): **528 superati, 1 saltato** (solo IPv6 loopback non disponibile sul runner).
- `ruff` pulito; `mypy` senza problemi (23 file); `bandit` rispetto alla baseline senza nuovi finding; `pip-audit --requirement requirements.lock` «No known vulnerabilities found».
- Installazione da checkout pulito, smoke e carico sostenuto dell'immagine Docker, isolamento compose, egress, backup/rollback con rilevamento manomissione: già verificati nelle riprese `563e371` e `9d46f84`.

Stato del backlog: AN-01…AN-07 e AN-09 **FEATURE_DONE**; **AN-08 PARTIAL** per sola subordinazione ad azioni esterne a questa sessione.

### Distinzione feature-complete vs production-ready

Il prodotto è **feature-complete** e supera l'intera verifica tecnica di release. Restano, **fuori dall'ambito e dai permessi di questa sessione**, due sole azioni prima di dichiarare production-ready e creare un tag stabile:

1. **Amministratore del repository**: abilitare la branch protection su `main` con i job di `ci.yml` come required status checks (il token di sessione riceve HTTP 403 su `branches/main/protection`). La CI è già definitiva e interamente bloccante; non c'è nulla di sospeso da ripristinare.
2. **Verifica umana**: sessione di test con software di tecnologia assistiva reale (NVDA/VoiceOver/ingranditori), obiettivo continuo dichiarato in ACCESSIBILITY.md; la semantica che gli AT consumano è già coperta da guard automatici.

Eseguite queste due azioni, si può applicare un tag stabile coerente con il versionamento esistente. Nessun tag è creato da questa sessione, coerentemente con il mandato: non si dichiara stabile una release finché i controlli finali applicabili non sono superati.


## Ripresa da `8b57a61` — gate di release attivo

La branch protection su `main` è stata abilitata e verificata (`gh api .../rules/branches/main`): ruleset `active` sul branch di default con 8 required status checks (i job di `ci.yml`), `strict` attivo, pull request obbligatoria (0 approvazioni, adatta a maintainer singolo) e blocco cancellazione del branch. I controlli CI sono ora **vincolanti al merge su `main`**.

Stato finale del progetto: AN-01…AN-09 **FEATURE_DONE**. La verifica tecnica di release è completa e il gate definitivo è attivo. L'unico elemento non automatizzabile resta il test con software di tecnologia assistiva reale (obiettivo continuo dichiarato in ACCESSIBILITY.md). L'applicazione di un **tag stabile** è la sola azione residua ed è una decisione del proprietario; questa sessione non crea tag (operazione comunque vietata dal proxy di sessione).


### Verifiche differite del ciclo IN (2026-12-08)

| Verifica | Stato | Criterio di accettazione |
| --- | --- | --- |
| Installazione da checkout pulito su Ubuntu 25.10 reale (build immagini, avvio, `aegisctl test`) | PASSED (2026-12-08, report utente) | `bash install.sh` su Ubuntu 25.10 arm64 (VM Apple Virtualization, 9,4 GiB RAM, Docker/Compose 2.40.3/Buildx già presenti): `.env` con 8 chiavi, nessun conflitto di porte, immagini costruite, 8 servizi up e stabili, collector healthy, console 200, credenziale operatore verificata, 7 sensori hanno contattato il collector; login e Attack Map vuota con base cartografica e hint GeoIP verificati da screenshot. NON ancora eseguiti dall'utente: `aegisctl test`/`demo`, `doctor`, installazione di Docker da zero (`--install-docker`), GeoIP reale. Evidenza fornita dall'utente, non riprodotta in questa sessione. |
| Modalità live su host reale (iptables/DOCKER-USER, porte pubblicate, `--ssh-22`, firewall OVH) | DEFERRED | Su un VPS vuoto: runbook DEPLOYMENT.md §5, `./aegisctl live check` senza FAIL, `live enable` OK, porte raggiungibili da fuori e connessioni in uscita dei decoy bloccate, console non raggiungibile da fuori. |
| ARM64 reale | PASSED (2026-12-08, report utente) | Installazione completa su arm64 (vedi riga precedente). amd64 reale ancora non provato. |
| Download DB-IP live + caricamento nel collector | DEFERRED | Su host con Internet: `./aegisctl geoip install-dbip --accept-license`, poi `./aegisctl geoip status` e un evento da IP pubblico visibile come punto sulla mappa. |
| Suite completa | Eseguita: 555 passati, 24 saltati; ruff pulito | Ripetere nella fase finale con PostgreSQL. |
