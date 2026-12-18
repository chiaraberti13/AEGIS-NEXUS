# AEGIS-NEXUS — Elenco dei comandi

Generato da `src/aegis_nexus/static/commands.json` (stessa fonte della pagina «Guida comandi» nella console). Non modificare a mano: `python3 scripts/gen_commands_doc.py`.

I comandi da terminale si eseguono nella cartella del progetto (`cd ~/AEGIS-NEXUS`). Dove indicato «Interfaccia» la stessa operazione è nella console.

## Avvio, stato e accesso

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `./aegisctl start` | **Avviare l’app.** Avvia (o ricrea) tutti i servizi. | Dopo un riavvio della macchina o dopo ./aegisctl stop. |  Ferma l’esposizione reale prima di avviare o riavviare. |
| Terminale | `./aegisctl stop` | **Fermare l’app.** Ferma e rimuove i container; dati e chiavi restano. | Manutenzione o spegnimento. Fermando tutto si perde anche la console: per sospendere solo la raccolta usa «Metti in pausa» in dashboard. |  |
| Terminale | `./aegisctl restart` | **Riavviare e applicare .env.** Riconcilia i servizi e applica le modifiche a .env (usa docker compose up -d). | Dopo aver modificato .env. Può non riavviare container invariati. Per un solo servizio: ./aegisctl restart collector. |  Ferma l’esposizione reale prima di avviare o riavviare. |
| Interfaccia | Pagina «Dashboard» | **Mettere in pausa / riprendere la raccolta.** I pulsanti «Metti in pausa» e «Avvia acquisizione» in dashboard fermano o riprendono l’accettazione degli eventi dei sensori. | Quando vuoi congelare i numeri senza spegnere nulla. In pausa i sensori ricevono un 503 temporaneo e gli eventi in arrivo NON vengono salvati. |  |
| Entrambi | `./aegisctl status`<br>Pagina «Stato» | **Stato dei servizi.** Mostra servizi, console e sensori. In console: pagina Stato. | Per un controllo rapido. |  |
| Terminale | `./aegisctl login` | **Aprire la console senza digitare la chiave.** Crea un codice monouso (15 minuti) e apre il browser autenticato quando disponibile. In un terminale interattivo senza browser mostra il link; --no-open lo mostra esplicitamente. | Quando non vuoi copiare la chiave. Su un server remoto apri prima un tunnel SSH. | Non condividere l’indirizzo generato. |

## Credenziali e configurazione

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `./aegisctl key` | **Mostrare la chiave operatore.** Mostra AEGIS_OPERATOR_API_KEY, il valore del campo «Accesso operatore». | Se non usi ./aegisctl login. Con output non interattivo serve --raw. | È un segreto: non condividerla. Non è la password di Ubuntu. |
| Terminale | `./aegisctl rotate-keys operator` | **Ruotare le chiavi.** Rigenera la chiave operatore (o sensors / all) con backup di .env. | Se sospetti che una chiave sia trapelata. Poi ./aegisctl restart. | La chiave operatore precedente resta valida finché non la rimuovi da .env. |
| Terminale | `./aegisctl env-check` | **Verificare .env.** Valida il file .env prima dell’avvio. | Dopo averlo modificato a mano. |  |
| Terminale | `./aegisctl env-fix` | **Riparare .env.** Fa un backup, genera le chiavi mancanti e corregge JSON non valido. | Se l’app non parte per colpa di .env. |  |
| Terminale | `./aegisctl ports --remap` | **Controllare o riassegnare le porte.** Verifica le porte; con --remap assegna porte libere (cambia solo AEGIS_*_PORT). | Errore «address already in use». |  |
| Interfaccia | Pagina «Credenziali e configurazione» | **Posizioni di laboratorio sulla mappa.** In «Credenziali e configurazione» dichiari dove si trovano gli IP privati dei tuoi test (equivale ad AEGIS_LAB_GEO). Si applica subito. | Per vedere sulla mappa il traffico di prova locale. | Sono posizioni dichiarate da te, non GeoIP. |

## Test, simulazione e demo

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Entrambi | `./aegisctl test`<br>Pagina «Test e demo» | **Test reale locale.** Invia richieste vere al decoy web locale. In console: «Test e demo → Test reale locale». | Per verificare la catena sensore → collector → console. | Gli eventi sono reali; con l’acquisizione in pausa vengono rifiutati. |
| Terminale | `./aegisctl test --watch 5` | **Test reale continuo.** Genera traffico ogni N secondi finché premi Ctrl-C. In console: «Avvia test continuo» e «Termina test». | Per vedere mappa e contatori muoversi. |  |
| Entrambi | `./aegisctl ips`<br>Pagina «Test e demo» | **Chi ha contattato le esche.** Riepiloga gli IP sorgente degli ultimi 500 eventi reali. In console: tabella in «Test e demo». | Per capire se un IP sarà posizionato sulla mappa. |  |
| Entrambi | `./aegisctl sim load --state incident`<br>Pagina «Test e demo» | **Caricare una simulazione.** Carica dati sintetici etichettati. Stati: quiet, normal, busy, incident. In console: «Test e demo → Simulazione». | Per provare dashboard e regole senza attacchi reali. | Sostituisce la simulazione precedente. Non è telemetria reale. |
| Entrambi | `./aegisctl sim live --interval 5`<br>Pagina «Test e demo» | **Simulazione continua.** Aggiunge nuovi eventi sintetici ogni N secondi. In console: «Avvia simulazione live» e «Ferma simulazione live». | Per una demo animata. |  |
| Entrambi | `./aegisctl sim remove`<br>Pagina «Test e demo» | **Rimuovere la simulazione.** Toglie solo i dati simulati; la telemetria reale resta. | Quando finisci la demo. |  |
| Entrambi | `./aegisctl demo`<br>Pagina «Test e demo» | **Demo.** Carica lo scenario d’incidente e mostra i dati simulati. In console: «Test e demo → Avvia la demo». | Per presentare il prodotto. |  |
| Interfaccia | Pagina «Dashboard» | **Scegliere quali dati vedere.** Il selettore «Dati mostrati» in dashboard: solo reali, reali + simulati, solo simulati. | Per non confondere dati di prova e dati di lavoro. |  |

## Dati e backup

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Interfaccia | Pagina «Dati e controllo» | **Esportare i dati.** «Dati e controllo → Scarica archivio» crea uno snapshot SQLite consistente con SHA-256. | Prima di aggiornare, migrare o azzerare. | Contiene prove sensibili: proteggilo come il database. |
| Interfaccia | Pagina «Dati e controllo» | **Importare dati salvati.** «Dati e controllo → Importa»: prima «Verifica file», poi ripristino digitando la parola di conferma. | Per ripristinare un archivio esportato. | Sostituisce TUTTI i dati attuali; viene creato un backup di sicurezza. |
| Interfaccia | Pagina «Dati e controllo» | **Azzerare tutto.** «Dati e controllo → Azzera tutti i dati» cancella eventi, sessioni, alert e casi. | Per ripartire da zero. | Irreversibile (esiste un backup di sicurezza). Restano registro operatori e chiavi. |
| Terminale | `./aegisctl backup` | **Backup del database.** Crea un backup online del database nel volume dati. | Prima di un aggiornamento. |  |

## Diagnosi e log

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `./aegisctl doctor` | **Diagnosi completa.** Controlla Docker, .env, porte, container, console e credenziali e suggerisce le soluzioni. | Quando qualcosa non funziona: è il primo comando da lanciare. |  |
| Terminale | `./aegisctl logs collector` | **Leggere i log.** Segue i log in tempo reale con i segreti oscurati. Servizi: collector, ssh-decoy, web-decoy, legacy-decoy, smtp-decoy, redis-decoy, mysql-decoy, smb-decoy. | Per capire un errore. Ctrl-C esce senza fermare l’app. |  |
| Interfaccia | Pagina «Audit» | **Registro operatori.** La pagina Audit elenca le azioni eseguite dalla console (export, reset, pausa, …). | Per sapere chi ha fatto cosa. |  |

## Modalità LIVE (attacchi reali)

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Entrambi | `./aegisctl live check`<br>Pagina «Dashboard» | **Controllo prima dell’esposizione.** Verifica configurazione, servizi, API, sensori, egress guard, console privata e porte. | Prima di live enable da terminale; la dashboard esegue i controlli automaticamente. |  |
| Entrambi | `./aegisctl live enable`<br>Pagina «Dashboard» | **Attivare LIVE (telemetria reale dei decoy).** Esegue le verifiche, installa l’egress guard e attiva l’esposizione solo se i controlli obbligatori sono superati. Con --yes senza conferme, con --ssh-22 richiede la porta 22 libera. | Solo su una macchina isolata e protetta. | Con --ssh-22 sposta prima il vero SSH di amministrazione e verifica l’accesso. |
| Terminale | `./aegisctl live status` | **Stato LIVE.** Mostra porte, indirizzi di ascolto, stato dell’egress guard e bind effettivo dei container. | Per sapere cosa è esposto. |  |
| Entrambi | `./aegisctl live disable`<br>Pagina «Dashboard» | **Disattivare LIVE.** Chiude l’esposizione pubblica dei sensori e ripristina la policy di riavvio locale. | Quando finisci lo studio. | Non rimuovere l’egress guard mentre i sensori sono esposti. |
| Terminale | `sudo ./aegisctl control-agent install` | **Abilitare «Avvia cattura reale» dalla console.** Installa un piccolo agente sull’host (systemd) che esegue solo tre azioni fisse — verifica, avvio, ritorno a locale — richieste dalla console. Rimozione: control-agent remove; stato: control-agent status. | Lo installa normalmente install.sh su Linux con systemd (salvo --no-control-agent); serve per installarlo manualmente o reinstallarlo. | L’agente gira come root: la console non può eseguire altro che quelle tre azioni, con gli stessi controlli di ./aegisctl live. La cartella del progetto deve essere modificabile soltanto da amministratori fidati. |

## GeoIP, ASN e mappa

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Entrambi | `./aegisctl geoip status`<br>Pagina «Stato» | **Stato GeoIP/ASN.** Verifica i database geografici. In console: pagina Stato e mappa. | Se la mappa non mostra punti. |  |
| Terminale | `./aegisctl geoip install-dbip` | **Installare GeoIP (DB-IP).** Scarica i database DB-IP (con --accept-license accetti la licenza). | Per posizionare sulla mappa gli IP pubblici. | Riguarda solo gli eventi acquisiti dopo l’attivazione; gli IP privati non si geolocalizzano. |
| Terminale | `./aegisctl geoip use City.mmdb ASN.mmdb` | **Usare database GeoIP propri.** Importa file .mmdb locali (City e, opzionale, ASN). | Se hai già MaxMind o DB-IP. |  |

## Aggiornamenti e qualità (solo terminale)

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `./aegisctl update` | **Aggiornare da GitHub.** Fa git pull --ff-only e ricostruisce l’immagine conservando i dati. | Per avere le novità; se segnala modifiche locali, controlla git status e salvale o annullale consapevolmente. | Ferma l’esposizione reale prima di aggiornare. |
| Terminale | `./aegisctl audit --bootstrap` | **Audit QA completo.** Test, simulazione, API e browser con report. Opzioni: --bootstrap-browser, --skip-browser, --skip-tests, --report, --evidence-dir, --workdir. | Prima di una release o per verificare un’installazione. |  |
| Terminale | `bash scripts/aegis_remote_audit_macos.sh ubuntu@IP --out ~/Downloads/AEGIS-audit.zip` | **Audit remoto da macOS.** Esegue l’audit sulla VM Ubuntu e scarica uno ZIP sul Mac. Opzioni: --dir, --out, --skip-browser. | Per raccogliere le evidenze da una VM. | Richiede SSH non interattivo. |
| Terminale | `./aegisctl --lang it help` | **Aiuto del terminale.** Mostra tutti i comandi nella lingua scelta (--lang it|en). Alias: help, --help, -h. | Per ricordare un comando. |  |

## Installazione

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `./install.sh --install-docker --lang it` | **Installazione guidata.** Installa Docker se manca e avvia AEGIS-NEXUS in modalità locale con esposizione reale disattivata. Apre la console autenticata se il browser è disponibile. | Prima installazione. | --docker-group equivale a dare privilegi di root sull’host. |
| Terminale | `./install.sh --help` | **Opzioni dell’installer.** --install-docker, --docker-group, --yes (senza domande), --check (solo controlli), --no-start, --no-open, --sim / --no-sim, --demo, --geoip / --no-geoip, --no-control-agent, --show-key, --lang it|en, --verbose. L’opzione precedente --expose-sensors è rifiutata: usa la cattura reale dopo l’installazione. | Per personalizzare l’installazione. | L’installazione non attiva la cattura reale. --no-start prepara e valida la configurazione senza avviare i servizi. |

## Sviluppo e sicurezza (Makefile)

| Dove | Comando / pagina | Cosa fa | Quando usarlo | Attenzione |
|---|---|---|---|---|
| Terminale | `make test` | **Eseguire i test.** Esegue la suite pytest. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make lint` | **Analisi del codice.** Ruff sul codice. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make sast` | **Analisi di sicurezza statica.** Bandit. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make audit` | **Vulnerabilità delle dipendenze.** pip-audit. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make sbom OUT=sbom.json` | **Generare la SBOM.** Software Bill of Materials. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make verify-restore BACKUP=/percorso/backup` | **Verificare un backup.** Controlla che un backup sia ripristinabile. | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make egress-status` | **Stato egress guard.** Mostra le regole di protezione del traffico in uscita (anche egress-validate, egress-guard, egress-remove). | Per chi sviluppa o verifica il progetto. |  |
| Terminale | `make run` | **Avvio di sviluppo.** Avvia Flask in locale (anche make install, make up, make down, make ps, make smoke, make logs, make backup, make typecheck, make pcap-smoke). | Per chi sviluppa o verifica il progetto. |  |
