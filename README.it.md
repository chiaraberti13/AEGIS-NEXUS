<p align="center">
  <img src="assets/banner.svg" alt="AEGIS-NEXUS — Honeypot, analisi SOC, threat research e laboratorio di apprendimento della cybersecurity" width="100%">
</p>

<p align="center"><a href="README.md">🇬🇧 English</a> · <a href="README.it.md">🇮🇹 Italiano</a></p>

<p align="center">
  <img src="https://github.com/chiaraberti13/AEGIS-NEXUS/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/stato-attivo-F2C94C?style=flat-square" alt="Stato del progetto: attivo">
  <img src="https://img.shields.io/badge/categoria-HONEYPOT%20%2B%20SOC-22D3EE?style=flat-square" alt="Honeypot e SOC">
  <img src="https://img.shields.io/badge/stack-Python%20%2B%20Flask-8B949E?style=flat-square" alt="Python e Flask">
  <img src="https://img.shields.io/badge/lingue-EN%20%7C%20IT-8B5CF6?style=flat-square" alt="Inglese e Italiano">
  <img src="https://img.shields.io/badge/licenza-GPL--3.0-2EA043?style=flat-square" alt="GPL-3.0">
</p>

> Una piattaforma bilingue honeypot e di analisi SOC "evidence-first" per monitoraggio degli attacchi, investigazione, threat research e apprendimento della cybersecurity.

<p align="center"><a href="SECURITY.md">Sicurezza</a> · <a href="docs/THREAT_MODEL.md">Modello di minaccia</a> · <a href="docs/DATA_PROVENANCE.md">Provenienza dei dati</a> · <a href="docs/NETWORK_EVIDENCE.md">Evidenza di rete</a> · <a href="docs/PRIVACY.md">Privacy e retention</a> · <a href="docs/INVESTIGATION.md">Investigazione</a> · <a href="docs/ONBOARDING.md">Onboarding</a> · <a href="docs/OPERATIONS.md">Operations</a> · <a href="docs/PERFORMANCE.md">Performance</a> · <a href="LICENSE">Licenza</a></p>

> [!IMPORTANT]
> Esponi i sensori honeypot solo su infrastruttura di tua proprietà o che sei esplicitamente autorizzato a monitorare. La console si associa al loopback. Per impostazione predefinita anche i sensori sono legati a `127.0.0.1` (`AEGIS_SENSOR_BIND`): l'esposizione è una scelta esplicita. Prima di esporre qualcosa su Internet, leggi la documentazione su sicurezza, privacy e isolamento.

---

## 🌱 Sei alle prime armi? Leggi prima questo

**Cos'è un honeypot?** Un honeypot è un servizio finto e volutamente debole (un finto login SSH, un finto sito web, …) il cui unico scopo è *farsi attaccare*. Nessun utente reale dovrebbe mai usarlo, quindi **ogni connessione che riceve è sospetta** — ed è proprio questo a renderlo una fonte pulita di dati sugli attacchi.

**Cosa fa AEGIS-NEXUS?** Avvia diversi di questi servizi finti (i "decoy"), registra in sicurezza ciò che gli attaccanti provano — gli username e le password che indovinano, i comandi che digitano, le richieste che inviano — e ti offre una dashboard web (una mini "console SOC") per esplorare e investigare quell'attività. Fondamentale: **non esegue mai i comandi dell'attaccante**; li registra soltanto.

**A chi serve?**
- 🎓 Chi **studia** cybersecurity e vuole dati d'attacco realistici su cui esercitarsi.
- 🛡️ **Blue team / analisti SOC** che vogliono un piccolo laboratorio autonomo per monitorare e investigare.
- 🔬 **Ricercatori** che studiano il comportamento degli attaccanti.

**Cosa espone la configurazione locale?** Con le impostazioni predefinite la console è locale, la raggiungibilità dei sensori dipende da firewall e rete dell’host, i container operano con privilegi ridotti e i decoy emulano le interazioni senza eseguire i comandi raccolti. Tratta i dati acquisiti come sensibili e custodisci la chiave operatore.

👉 **Vuoi solo provarlo?** Vai all'[avvio rapido in 5 minuti](#-avvio-rapido-in-5-minuti). Nuovo con i termini? Vedi [Parole in parole semplici](#-parole-in-parole-semplici).

## ⏱️ Avvio rapido (automatizzato, ~5 minuti)

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git
cd AEGIS-NEXUS
./install.sh
```

L'installer controlla il sistema (Linux amd64/arm64, macOS con Docker), Docker + Compose V2 + buildx, daemon e permessi, porte e disco, **genera da solo tutte le otto chiavi di sicurezza** (più un seme casuale per i file esca e l'honeytoken), crea un `.env` privato, lo valida *prima* di avviare qualsiasi cosa, compila, avvia, attende che ogni container sia sano e stabile e mostra l'indirizzo della console. Si può rieseguire senza rischi: `.env`, chiavi e dati vengono conservati.

1. Apri **http://127.0.0.1:8600**.
2. Nel campo **«Accesso operatore»** incolla il valore di **`AEGIS_OPERATOR_API_KEY`**. Mostralo in modo sicuro con `./aegisctl key`. **Non** è la password di Ubuntu, **non** è una chiave sensore e **non** è `AEGIS_OPERATOR_KEYS`.
3. Genera la prima telemetria: `./aegisctl test` (evento **reale** tramite il decoy web) oppure `./aegisctl demo` (scenario di **simulazione**; attiva «Dati di simulazione» nella console).

Opzioni: `--yes` (non interattivo), `--check` (solo verifiche), `--no-start`, `--install-docker` (consente di installare Docker/Compose con apt+sudo su Debian/Ubuntu), `--docker-group`, `--expose-sensors`, `--sim` / `--no-sim`, `--demo`, `--geoip` / `--no-geoip`, `--no-control-agent`, `--show-key`, `--lang it|en`, `--verbose`. Salvo `--no-control-agent`, l'installer configura anche il piccolo agente sull'host (systemd) che abilita il pulsante *Avvia cattura reale* della console con un clic, installando `iptables` se manca; **non viene esposto nulla finché non clicchi** (o esegui `./aegisctl live enable`). Nulla di privilegiato avviene senza il tuo consenso: di default Docker è usato con `sudo` comando per comando; aggiungere l'utente al gruppo `docker` (equivale a root sull'host) è solo su richiesta.

Uso quotidiano: `./aegisctl status | logs | restart | stop | update | backup | doctor | login | key | test | demo`.
Dove installarlo e a cosa fare attenzione (macchina separata, VPS come OVH): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

**Studio con attacchi reali:** clicca **Avvia cattura reale** nella Dashboard della console (oppure `./aegisctl live check` → `./aegisctl live enable`): egress guard, console privata, decoy portati sulle porte standard (22/80/21/23/25 se libere) e rollback automatico. Poi segui la [Guida allo studio](docs/STUDY_GUIDE.md) (con esercizi) e il *runbook per VPS vuoto* in DEPLOYMENT.md.

> Bloccata? Esegui `./aegisctl doctor` oppure vedi [Problemi comuni](#-problemi-comuni-troubleshooting).

> **Mappa in tempo reale per i tuoi test:** gli IP privati (LAN/Docker/il tuo PC) non sono geolocalizzabili. Imposta in `.env` `AEGIS_LAB_GEO="192.168.1.0/24=45.46,9.19,Lab"` per mostrarli in tempo reale (etichettati *lab mapping*, non GeoIP). La simulazione sintetica è opzionale (`./install.sh --sim` o `./aegisctl sim load`) e non genera eventi da sola a meno di `AEGIS_SIMULATION_STREAM=1`.

## 🧩 Parole in parole semplici

| Termine | Cosa significa qui |
|---|---|
| **Decoy / sensore honeypot** | Un servizio finto (SSH, web, FTP, Telnet, SMTP, Redis, MySQL, SMB) che esiste solo per essere attaccato e registrare il tentativo. |
| **Esca (honeytoken / honeyfile)** | Una credenziale finta e file finti (`passwords.txt`, `.env`, …) piantati nei decoy. Nessuno di legittimo li tocca mai, quindi leggerne uno genera un alert. |
| **Collector** | Il servizio centrale che riceve ciò che i decoy registrano, lo controlla e lo memorizza. |
| **Console SOC** | La dashboard web che apri nel browser per osservare e investigare l'attività. ("SOC" = Security Operations Centre.) |
| **Telemetria** | I dati che i decoy catturano su una connessione (chi si è connesso, cosa ha provato). |
| **Evento** | Una singola cosa registrata — un tentativo di login, un comando, una richiesta web. |
| **Sessione** | Un gruppo di eventi correlati dallo stesso visitatore, ricuciti insieme. |
| **Provenienza** | *Da dove proviene un'informazione.* AEGIS tiene sempre separato "ciò che è stato osservato" da "ciò che abbiamo ipotizzato". |
| **Enrichment** | Contesto aggiuntivo aggiunto in seguito, es. il Paese/rete a cui appartiene un IP. È contesto, **non** la prova di chi sia stato. |
| **IOC** | "Indicatore di compromissione" — un artefatto riutilizzabile come un URL, un dominio o l'hash di un file visto nell'attacco. |
| **Suricata** | Un diffuso strumento di rilevamento intrusioni di rete da cui AEGIS può opzionalmente leggere dati. |

## 📖 Cos'è AEGIS-NEXUS (la versione lunga)

AEGIS-NEXUS è un **Honeypot + analisi SOC + threat research + laboratorio di apprendimento della cybersecurity**. Espone decoy SSH, web, FTP, Telnet, SMTP, Redis, MySQL e SMB volutamente limitati, raccoglie telemetria ostile tramite canali sensore autenticati e la trasforma in un flusso di investigazione senza mai eseguire comandi o payload forniti dall'attaccante.

La regola di design centrale è la provenienza: **dati osservati, enrichment esterno, analisi derivata e ipotesi restano separati**, mentre i metadati di normalizzazione controllati dal collector dichiarano esplicitamente troncamenti, redazioni e altre trasformazioni. GeoIP, ASN, match di threat-context locale, estrazione IOC, mapping MITRE ATT&CK e riferimenti CVE non sono mai presentati come fatti a meno che l'evidenza memorizzata non li sostenga.

## ✨ Capacità principali

- Decoy SSH, web, FTP, Telnet, SMTP, Redis, MySQL e SMB isolati con segreti per-sensore, telemetria firmata e nonce di richiesta monouso.
- Collector Flask/Gunicorn con ingestione JSON bounded, rate limit, validazione dell'input ostile e persistenza SQLite. È disponibile un adattatore PostgreSQL autonomo per integrazioni di storage e test del contratto. Vedi la [documentazione dello storage](docs/STORAGE.md).
- Correlazione di sessione tramite ID di connessione espliciti del decoy o identità di flow Suricata quando disponibile, con fallback temporale.
- Dashboard SOC con ricerca e filtri globali, Live Feed, attacchi nel tempo, IP unici, Paesi, ASN, porte, protocolli, servizi, honeypot, credenziali, comandi, payload, alert IDS, IOC, MITRE/CVE e heatmap temporali.
- Esche attive di default: una credenziale honeytoken specifica del deployment più honeyfile (`~/passwords.txt`, `~/.aws/credentials`, `/.env`, …). Leggere un file esca genera `honeyfile_access`, riusare il token genera `honeytoken_reuse` (vedi [docs/SENSORS.md](docs/SENSORS.md)).
- Cattura reale con un clic dalla console (agente sull'host, egress guard, porte standard, rollback).
- Mappa degli attacchi interattiva basata solo sull'enrichment di geolocalizzazione memorizzato.
- Flusso di investigazione evento → IP → sessione → timeline → evidenza → enrichment → relazioni → caso → report.
- Gestione dei casi SOC che preserva l'evidenza, con note analista, tag, audit trail e report JSON/CSV/Markdown.
- Enrichment GeoIP/ASN offline da file MaxMind MMDB forniti dall'operatore.
- Threat context offline a corrispondenza esatta da un feed JSON fornito dall'operatore; gli indicatori catturati non vengono mai inviati a servizi di terze parti.
- Estrazione deterministica di IOC/artefatti da comandi e payload osservati, senza etichettare automaticamente i valori come malevoli.
- Ingestione nativa di Suricata EVE JSON (inclusi i valori di fingerprint JA3/JA3S/JA4 e JA4H, conservati come evidenza osservata).
- Fingerprint HASSH del client SSH e offer-list KEXINIT catturati come indizi operativi osservati e bounded — mai come identità.
- Evidenza di rete versionata con provenienza socket/HTTP/Suricata, durata/contatori di flow, metadati HTTP bounded, evidenza TLS/DNS e un pannello di investigazione.
- Evidenza PCAP opzionale bounded e solo-operatore, più un pattern opt-in di sidecar di cattura pacchetti dedicato (vedi [`docs/PCAP_CAPTURE.md`](docs/PCAP_CAPTURE.md)); i privilegi di cattura elevati restano disabilitati per default.
- Interfaccia bilingue IT/EN tramite dizionari i18n centrali.
- Container hardened: runtime non-root, filesystem read-only, capability droppate, `no-new-privileges`, limiti di risorse e reti di management separate.
- Binding CIDR di management per-sensore: le identità dei decoy integrati sono accettate solo dalla subnet interna attesa, mentre le zone di fiducia dei sensori non possono raggiungere le API operatore/UI.
- Egress guard lato host Linux (`DOCKER-USER`) che blocca nuove connessioni iniziate dai decoy preservando il traffico di risposta per le porte honeypot pubblicate.
- Evidence Integrity con metadati collector separati, indicatori di troncamento/redazione e fingerprint delle credenziali calcolati dal valore originale prima dei limiti di storage.
- Retention per tempo/capacità, backup SQLite online, readiness check e paginazione storica bounded.

## 🗺️ Diagramma dell'architettura

> Alla prima lettura puoi tranquillamente saltare questa immagine — mostra come i pezzi si collegano una volta avviato tutto.

```mermaid
flowchart LR
    traffic["🌐 Internet / traffico di test autorizzato"]
    operator["🧑‍💻 Operatore SOC"]
    suricata["🛡️ Forwarder Suricata<br/>opzionale · host/sorgente autorizzata"]

    subgraph exposure["Reti di esposizione dei sensori · bridge Docker ordinari"]
        sx["ssh_exposure"]
        wx["web_exposure"]
        lx["legacy_exposure"]
        mx["esposizione smtp / redis / mysql / smb"]
    end

    subgraph traps["Decoy pubblicati"]
        ssh["🔐 Decoy SSH<br/>container :2222"]
        web["🌐 Decoy Web<br/>container :8080"]
        legacy["📟 Decoy Legacy<br/>FTP :2121 · Telnet :2323"]
        more["📨 Decoy SMTP :2525 · Redis :6379<br/>MySQL :3306 · SMB :445"]
    end

    subgraph mgmt["Reti di management per-sensore · internal:true"]
        sm["ssh_mgmt"]
        wm["web_mgmt"]
        lm["legacy_mgmt"]
        mm["management smtp / redis / mysql / smb"]
    end

    collector["📥 Collector + Console SOC<br/>Gunicorn / Flask · container :8600<br/>auth · firme · normalizzazione · rate limit"]
    data[("🗄️ volume aegis-data<br/>SQLite eventi · sessioni · casi<br/>/data/backups")]
    geo["🗺️ GeoIP / ASN MMDB<br/>bind mount opzionale read-only"]
    threat["🔎 Threat Context locale JSON<br/>bind mount opzionale read-only"]
    backup["💾 Servizio di backup<br/>profilo ops · network_mode:none"]

    subgraph soc["Layer SOC / Investigazione"]
        dashboard["Dashboard · Live Feed · Mappa attacchi"]
        investigation["Evento · IP · Sessione · Timeline"]
        analysis["IOC · Threat Context · MITRE/CVE · Relazioni"]
        cases["Casi · Report"]
    end

    traffic --> sx --> ssh
    traffic --> wx --> web
    traffic --> lx --> legacy
    traffic --> mx --> more

    ssh -->|"JSON firmato"| sm --> collector
    web -->|"JSON firmato"| wm --> collector
    legacy -->|"JSON firmato"| lm --> collector
    more -->|"JSON firmato"| mm --> collector

    suricata -->|"POST firmato /api/v1/integrations/suricata/eve"| collector
    operator -->|"127.0.0.1:8600 + chiave operatore"| collector

    geo -. "enrichment locale" .-> collector
    threat -. "contesto esterno a match esatto" .-> collector

    collector --> data
    backup -->|"backup SQLite online"| data
    collector --> dashboard --> investigation --> analysis --> cases

    classDef trap fill:#302527,stroke:#b98282,color:#f4f7f8;
    classDef core fill:#23313a,stroke:#7193a7,color:#f4f7f8;
    classDef storage fill:#2b3035,stroke:#8b959e,color:#f4f7f8;
    class ssh,web,legacy,more trap;
    class collector,dashboard,investigation,analysis,cases core;
    class data,geo,threat,backup storage;
```

Il diagramma riflette la topologia Compose predefinita. I decoy **non** condividono una rete di management laterale (SMTP, Redis, MySQL e SMB sono disegnati come un unico riquadro per leggibilità; in Compose ognuno ha la propria coppia): ogni sensore ha la propria rete di esposizione e la propria rete di management `internal: true` collegata al collector. Le reti di esposizione sono normali bridge Docker, quindi **non sono un confine di controllo egress**; i deployment esposti su Internet devono limitare il traffico in uscita con il firewall host/VLAN.

La console SOC è pubblicata solo su `127.0.0.1:8600` per default. I decoy sono legati a `127.0.0.1` per default; se li esponi (`AEGIS_SENSOR_BIND=0.0.0.0`) la raggiungibilità reale da Internet dipende anche da host Docker, firewall e NAT (Docker aggira ufw: vedi docs/DEPLOYMENT.md). Il forwarder Suricata opzionale punta all'endpoint di ingestione del collector; l'inoltro remoto dovrebbe passare per un percorso autorizzato protetto da TLS, non esporre direttamente la console operatore.

Il servizio di backup condivide solo il volume persistente `aegis-data` e gira con `network_mode: none`.

**Flusso dei dati:** `traffico attaccante/test → rete di esposizione → decoy → evento normalizzato firmato → rete di management interna → collector → validazione/correlazione/enrichment → SQLite → dashboard/investigazione/casi/report`.

## 🧭 Modello di investigazione

AEGIS tiene distinte quattro classi di provenienza — è il cuore del progetto:

1. **Observed (osservato)** — fatti catturati direttamente da un decoy o IDS.
2. **Enrichment** — contesto esterno/locale con provenienza di sorgente e timestamp.
3. **Derived (derivato)** — artefatti, IOC, analisi MITRE o CVE sostenuti da evidenza.
4. **Hypotheses (ipotesi)** — interpretazione dell'analista, che deve restare visibilmente separata dai fatti.

Il flusso tipico dell'analista è:

`Dashboard → evento → IP → sessione → timeline → credenziali/comandi/payload → Threat Intelligence/enrichment → MITRE/CVE/IOC → relazioni → caso → report`

Vedi il [Flusso di investigazione](docs/INVESTIGATION.md) per il modello di evidenza completo.

## 🚀 Installazione completa (alternativa manuale)

Usa questo percorso solo se non puoi eseguire `./install.sh` (ad esempio su un OS non supportato). Esegue a mano gli stessi passi.

### 1. Prerequisiti e compatibilità

| Voce | Requisito |
|---|---|
| OS | Linux (percorso testato Ubuntu/Debian; altre distro: installa Docker a mano), macOS con Docker Desktop/OrbStack/Colima, WSL2 |
| CPU | amd64 o arm64 (le immagini si compilano localmente) |
| Risorse | ≥ 2 GiB RAM, ≈ 3 GiB di disco libero per la build |
| Software | Docker Engine, **Docker Compose v2** (`docker compose version`), Docker Buildx (evita l'avviso «legacy builder is deprecated»), python3 |

Ubuntu/Debian: `sudo apt update && sudo apt install -y docker.io docker-compose-v2 docker-buildx` (il solo pacchetto `docker.io` non include Compose v2).

### 2. Clona e crea `.env`

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS
python3 scripts/aegis_env.py init        # crea .env (permessi 600) con 8 chiavi casuali; conserva i valori validi
python3 scripts/aegis_env.py validate    # gli stessi controlli dell'installer
```

Preferisci chiavi del tutto manuali? `cp .env.example .env`, poi sostituisci ogni `change-me-...` con un valore indipendente da `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` (il validatore rifiuta segnaposto, duplicati e chiavi sotto 32 caratteri).

### 3. Riferimento `.env` — cosa devi, puoi e non devi impostare

`python3 scripts/aegis_env.py describe` stampa questa classificazione leggendo il file Compose.

| Classe | Variabili | Regola |
|---|---|---|
| **Obbligatorie, generate automaticamente** | `AEGIS_SSH_SENSOR_API_KEY`, `AEGIS_WEB_SENSOR_API_KEY`, `AEGIS_LEGACY_SENSOR_API_KEY`, `AEGIS_SMTP_SENSOR_API_KEY`, `AEGIS_REDIS_SENSOR_API_KEY`, `AEGIS_MYSQL_SENSOR_API_KEY`, `AEGIS_SMB_SENSOR_API_KEY`, `AEGIS_OPERATOR_API_KEY` | un valore casuale indipendente ciascuna (≥ 32 caratteri). **`AEGIS_OPERATOR_API_KEY` è la credenziale della console.** |
| **Da lasciare vuote** (installazione standard) | `AEGIS_OPERATOR_KEYS`, `AEGIS_OPERATOR_API_KEY_PREVIOUS`, `AEGIS_INGEST_API_KEY` | `AEGIS_OPERATOR_KEYS` è una mappa JSON per la modalità multi-analista; un valore non-JSON ferma il collector. Non incollarci mai la chiave della console. |
| **Funzioni facoltative** | `AEGIS_GENERIC_SENSOR_API_KEY` (profilo TCP generico), `AEGIS_SURICATA_SENSOR_API_KEY`, `AEGIS_GEOIP_*`, `AEGIS_THREAT_CONTEXT_*`, `AEGIS_FORWARD_*`, `AEGIS_PCAP_*` | lascia vuote/commentate finché non attivi la funzione |
| **Valori JSON** | `AEGIS_OPERATOR_KEYS`, `AEGIS_DECOY_PERSONA_JSON`, `AEGIS_DETECTION_RULES_JSON`, `AEGIS_THREAT_CONTEXT_ADAPTER_JSON` | un oggetto JSON, oppure vuote |
| **Default personalizzabili** | `AEGIS_CONSOLE_PORT` (8600), `AEGIS_PUBLIC_*_PORT`, `AEGIS_SENSOR_BIND` (127.0.0.1), `AEGIS_RETENTION_DAYS`, `*_SUBNET`, … | cambia solo se serve |

Esempio multi-operatore (facoltativo): `AEGIS_OPERATOR_KEYS={"alice":"una-chiave-lunga-casuale","bob":"un-altra-chiave-lunga"}`.

### 4. Avvio

```bash
docker compose config -q          # pre-verifica: fallisce subito se la configurazione è errata
docker compose up -d --build
docker compose ps                 # il collector deve essere "healthy"
curl -fsS http://127.0.0.1:8600/health
```

### 5. Primo accesso alla console

**Senza digitare la chiave:** esegui `./aegisctl login` (lo fa già l'installer alla fine). Stampa/apre un URL con un **codice monouso** (valido 15 minuti, usabile una volta, salvato solo come hash) che autentica il browser; il codice sparisce subito dalla barra degli indirizzi. Su una VM remota (es. OVH) aprilo tramite tunnel SSH (`ssh -L 8600:127.0.0.1:8600 utente@host`). Non ancora verificato su una VM Docker reale.

In alternativa apri **http://127.0.0.1:8600** e incolla il valore di `AEGIS_OPERATOR_API_KEY` in **Accesso operatore** (`./aegisctl key` oppure `python3 scripts/aegis_env.py show-key`). Il browser lo tiene solo in `sessionStorage`. Chiavi per analista, audit log e rotazione: [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md).

**Dati reali, di test e simulati.** Gli eventi *reali* arrivano dai decoy (se esposti, da Internet). `./aegisctl test` invia *una richiesta reale dalla tua macchina* al decoy web: telemetria genuina del tuo test. `./aegisctl demo` carica uno *scenario sintetico con tag `data_mode=simulation`* (IP RFC 5737); si vede solo con «Dati di simulazione» attivo.

## 🔌 Porte predefinite

| Componente | Endpoint host | Scopo |
|---|---:|---|
| Decoy SSH | `host:2222` (live: 22) | Interazione SSH emulata e telemetria dei comandi |
| Decoy Web | `http://host:8080` (live: 80) | Telemetria di login, richieste e payload |
| Decoy FTP | `host:2121` (live: 21) · dati `2122` | Telemetria legacy delle credenziali |
| Decoy Telnet | `host:2323` (live: 23) | Telemetria legacy delle credenziali |
| Decoy SMTP | `host:2525` (live: 25) | Telemetria delle sessioni di posta |
| Decoy Redis | `host:6379` | Telemetria dei comandi Redis |
| Decoy MySQL | `host:3306` | Telemetria di handshake/credenziali MySQL |
| Decoy SMB | `host:445` | Telemetria di negoziazione SMB |
| Console SOC | `http://127.0.0.1:8600` | Dashboard e API solo-operatore |

Le porte in tabella sono i default di laboratorio (loopback). Quando avvii la cattura reale, `./aegisctl live enable` porta SSH, web, FTP, Telnet e SMTP sulle porte standard *live* indicate tra parentesi — solo quelle ancora ai default e solo se la porta standard è libera (un vero `sshd` sulla 22 lascia il decoy SSH sulla 2222: inoltra la 22 esterna → 2222) — e *Ferma* le ripristina. Le porte si cambiano con le variabili `AEGIS_PUBLIC_*_PORT`; una scelta esplicita non viene mai sovrascritta. **Default sicuro:** i decoy sono legati a `127.0.0.1` (`AEGIS_SENSOR_BIND`), quindi una nuova installazione è raggiungibile solo dalla macchina stessa. Esporli a LAN/Internet è una scelta esplicita (`./install.sh --expose-sensors` oppure `AEGIS_SENSOR_BIND=0.0.0.0`): leggi prima [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). *Aggiornando da una versione precedente:* i decoy ascoltavano su tutte le interfacce; per mantenerlo imposta `AEGIS_SENSOR_BIND=0.0.0.0` in `.env`. Tieni privata la console; per l'accesso remoto usa un tunnel SSH o TLS e controlli perimetrali come `deploy/nginx.conf.example`.

## 🧪 Simulazione e audit QA

```bash
./aegisctl sim load --state incident   # simulazione completa etichettata (mappa mondiale, tutti i sensori, regole, casi)
./aegisctl sim remove                  # rimuove SOLO i dati di simulazione; telemetria reale intatta
./aegisctl audit --bootstrap           # QA isolato: test + simulazione + API + screenshot browser + report
```

I dati di simulazione sono nascosti per impostazione predefinita e si mostrano con la casella **Dati di simulazione**.
Dettagli, garanzie di separazione e limiti dell'audit: [docs/QA.md](docs/QA.md).

### Compatibilità Ubuntu

L'installer usa solo pacchetti della distribuzione e un preflight sensibile alla versione: Ubuntu **22.04, 24.04, 25.04, 25.10,
26.04** e successive (una release più recente dell'ultima verificata è accettata con una nota; sotto la 22.04 c'è un avviso).
Verificato: 25.10 su hardware reale (tuo test) e prova manuale rapida su OVH con Ubuntu 26 (riferita dall'utente: installazione, console, esporta/importa dati) e tutte le release elencate con test di preflight su `os-release` simulato
(`tests/test_installer.py`); installazioni reali sulle altre release non eseguite. Se Compose V2 non è pacchettizzato per la tua
release l'installer indica come aggiungere il repository APT ufficiale Docker; `iptables` (richiesto da `./aegisctl live enable`)
è controllato con un suggerimento di installazione.

## 🎮 Provalo

### Genera telemetria di test locale e sicura

Usa solo credenziali e dati di test. **Non digitare mai password reali in un honeypot.**

SSH:

```bash
ssh -p 2222 demo@127.0.0.1
# nella shell emulata prova: pwd, ls, uname -a
```

Web:

```bash
curl http://127.0.0.1:8080/
curl -X POST http://127.0.0.1:8080/login -d "username=demo&password=demo"
curl "http://127.0.0.1:8080/internal-db?q=status"
```

FTP/Telnet con `nc`:

```bash
printf "USER demo\r\nPASS demo\r\nQUIT\r\n" | nc 127.0.0.1 2121
printf "demo\r\ndemo\r\n" | nc 127.0.0.1 2323
```

Esche (default dell'installer): `curl http://127.0.0.1:8080/.env`, oppure `cat passwords.txt` nella shell SSH, genera un alert `honeyfile_access`.

Gli eventi risultanti compaiono nel Live Feed e diventano disponibili per ricerca, correlazione di sessione, grafo delle relazioni, casi e report.

### Investiga un evento

1. Apri la **Dashboard** e usa la finestra temporale, la barra di ricerca o i grafici analitici per restringere il dataset.
2. Seleziona un elemento nel **Live Feed** o sulla **Mappa attacchi**.
3. Ispeziona i quattro blocchi di provenienza: Observed, Enrichment, Derived e Hypotheses.
4. Apri il **profilo IP** sorgente e la **sessione** correlata.
5. Esamina timeline, credenziali, comandi, payload, alert IDS, IOC, contesto di Threat Intelligence e mapping MITRE/CVE sostenuti da evidenza.
6. Apri **Relazioni** per ispezionare i collegamenti tra eventi, sessioni, IP, porte, ASN, credenziali, payload, IOC e mapping.
7. Crea o aggiorna un **Caso**, allega evidenza di evento/sessione e aggiungi note analista.
8. Per l’esercizio, seleziona un evento generato dalla richiesta web locale, apri **Crea caso da evento**, assegna un titolo e salva. Verifica che il riferimento compaia tra le evidenze.
9. Scarica **Markdown con dati mascherati**. Il profilo maschera gli IP sorgente e rimuove nomi utente e identità operatore. Controlla note e testo libero prima di condividere. La [guida ai report](docs/REPORTING.md) indica i profili disponibili per ogni formato.

### Investigazione storica

Il Live Feed mostra la telemetria recente. Nella vista di Investigazione usa **Carica eventi più vecchi** per aggiungere eventi precedenti corrispondenti senza perdere l'ambito di ricerca/filtro corrente. La paginazione usa cursori opachi stabili invece di offset.

## 🆘 Problemi comuni (troubleshooting)

Parti da `./aegisctl doctor`: controlla Docker, `.env`, porte, ogni container (Restarting/Exited/Unhealthy), raggiungibilità della console e il tuo accesso, e indica la soluzione. Le prime righe sono errori reali di un'installazione su Ubuntu 25.10.

| Sintomo / messaggio | Causa e soluzione |
|---|---|
| I servizi sono sani ma `curl http://127.0.0.1:8600/health` va in timeout o reset (`doctor`: «sano DENTRO il container») | Un firewall dell'host blocca il bridge Docker — tipicamente ufw con *default deny outgoing* o le regole di egress di un altro honeypot. Consenti solo la rete della console: `sudo ufw insert 1 allow out to 172.31.109.0/24` e `sudo ufw insert 1 allow in from 172.31.109.0/24` (se ufw risponde «Omesso l'inserimento di regola esistente», prima esegui `sudo ufw delete allow out to 172.31.109.0/24`; ufw applica le regole in ordine: una regola aggiunta dopo un `DENY OUT 172.16.0.0/12` non scatta mai, quindi va inserita in posizione 1) (vedi `AEGIS_CONSOLE_SUBNET`), poi `./aegisctl doctor`. `doctor` stampa questi comandi esatti; non modifica nulla da solo. |
| `ValueError: AEGIS_OPERATOR_KEYS must be valid JSON` poi `gunicorn.errors.HaltServer: Worker failed to boot.` | `AEGIS_OPERATOR_KEYS` contiene un valore non-JSON (tipicamente una chiave incollata nella riga sbagliata). Per un solo operatore lasciala **vuota**. Soluzione: `./aegisctl env-fix` (backup di `.env` e svuotamento), poi `./aegisctl restart`. L'installer ora rifiuta di avviare con questo errore. |
| `curl: (7) Failed to connect to 127.0.0.1 port 8600` | Il collector non è in esecuzione (di solito per l'errore sopra) o la 8600 è occupata. `./aegisctl doctor` mostra `Restarting`/`Exited` e la causa; `./aegisctl ports --remap` risolve una porta occupata. |
| Container «avviato» ma in continuo riavvio | `docker compose ps` non basta: `./aegisctl status` segnala Restarting/Exited/Unhealthy e `./aegisctl logs collector` mostra i log con segreti oscurati. |
| «DEPRECATED: The legacy builder is deprecated … install buildx» | Manca Docker Buildx. `./install.sh --install-docker` lo installa, oppure `sudo apt install docker-buildx`. Innocuo ma rumoroso. |
| `docker compose` non trovato / Compose v1 | Installa Compose v2 (`docker-compose-v2`). Installer: `./install.sh --install-docker`. |
| `permission denied … /var/run/docker.sock` | L'utente non è nel gruppo `docker`. L'installer usa `sudo docker` in automatico. Entrare nel gruppo (`./install.sh --docker-group`) equivale a root sull'host e richiede un nuovo login. |
| `Cannot connect to the Docker daemon` | Avvialo: `sudo systemctl enable --now docker` (l'installer lo propone). |
| `port is already allocated` / `address already in use` | `./aegisctl ports --remap` assegna porte libere (cambia solo `AEGIS_*_PORT` in `.env`). |
| La console rifiuta la chiave | Il campo vuole `AEGIS_OPERATOR_API_KEY` (`./aegisctl key`) — non la password di Ubuntu, non una chiave sensore, non `AEGIS_OPERATOR_KEYS`. |
| `set AEGIS_..._API_KEY in .env` | Una chiave obbligatoria è vuota. `./aegisctl env-fix` genera quelle mancanti. |
| `Pool overlaps with other one on this address space` | Una subnet Docker collide con la tua rete: cambia i valori `AEGIS_*_SUBNET` in `.env`. |
| La mappa mostra «GeoIP disattivato» / nessun punto | Normale finché GeoIP/ASN non è configurato e gli attacchi non arrivano da IP pubblici: vedi [GeoIP/ASN](#-opzionale-enrichment-geoip--asn-locale-alimenta-la-attack-map). |
| Nessun dato | `./aegisctl test`; gli eventi compaiono in pochi secondi. |

Log: `./aegisctl logs [servizio]` (segreti oscurati) e `.aegis/install.log`. Ancora bloccata? [Segnala un problema](https://github.com/chiaraberti13/AEGIS-NEXUS/issues/new/choose) (non incollare mai `.env`).

## 🌍 Opzionale: enrichment GeoIP / ASN locale (alimenta la Attack Map)

La Attack Map mostra sempre una vera mappa del mondo, offline (Natural Earth, pubblico dominio). I punti compaiono solo se gli eventi hanno **enrichment GeoIP**, locale e offline: nessun IP viene inviato a servizi esterni.

```bash
./aegisctl geoip status
./aegisctl geoip install-dbip             # DB-IP Lite (CC BY 4.0, attribuzione richiesta), scaricato da QUESTO host
./aegisctl geoip use City.mmdb ASN.mmdb   # oppure i tuoi file MaxMind GeoLite2 (account/licenza MaxMind)
```

Abilita `docker-compose.geoip.yml` tramite `COMPOSE_FILE` in `.env` e ricrea il collector. L'enrichment vale per gli eventi acquisiti dopo; gli IP privati e di documentazione restano «non mappati». Una posizione GeoIP è contesto infrastrutturale approssimato, non identità né attribuzione. Limite: il download di `install-dbip` è testato su un server locale, non sul sito DB-IP reale. Vedi [Enrichment locale](docs/ENRICHMENT.md).

## 🔎 Opzionale: threat context locale

AEGIS può fare match esatto di IP osservati e artefatti URL/dominio/hash derivati contro un feed JSON locale. I match restano contesto esterno e non cambiano automaticamente la severità, non creano CVE/mapping MITRE e non attribuiscono un actor.

```bash
mkdir -p threat-context
# metti feed.json in ./threat-context
docker compose -f docker-compose.yml -f docker-compose.threat-context.yml up -d --build
```

Vedi [Threat context locale](docs/THREAT_CONTEXT.md) per lo schema del feed.

Entrambi gli overlay opzionali possono essere abilitati insieme:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.geoip.yml \
  -f docker-compose.threat-context.yml \
  up -d --build
```

## 🛡️ Opzionale: ingestione Suricata

Imposta un `AEGIS_SURICATA_SENSOR_API_KEY` indipendente in `.env`. L'helper incluso è un'utility Python lato host: installa prima il pacchetto (`python -m pip install -e .`), poi inoltra i record EVE JSON:

```bash
export AEGIS_SURICATA_SENSOR_API_KEY="<segreto-suricata-configurato-in-.env>"
python scripts/send_suricata_event.py --file /var/log/suricata/eve.json --sensor suricata-01
```

Gli alert Suricata sono memorizzati come telemetria IDS osservata. AEGIS non inventa mapping MITRE o CVE dalla sola firma. I *valori* di fingerprint TLS (JA3/JA3S/JA4) e HTTP (JA4H) calcolati da Suricata/Zeek sono conservati come evidenza osservata — AEGIS non calcola mai quei fingerprint proprietari (vedi [`docs/NETWORK_EVIDENCE.md`](docs/NETWORK_EVIDENCE.md)).

## 🧭 Pagine della console per principianti

- **Test e demo** — tre schede: test reale locale (`POST /api/v1/lab/test` invia 8 richieste vere al decoy web indicato in `AEGIS_LAB_TEST_URL`), simulazione e scenario demo a un clic.
- **Credenziali e configurazione** — mostra come è configurato l'accesso (mai le chiavi) e permette di impostare subito le posizioni di laboratorio sulla mappa (`PUT /api/v1/settings/lab-geo`); le chiavi si leggono/ruotano da terminale.
- **Guida comandi** — elenco con ricerca di tutti i comandi da interfaccia e terminale (IT/EN): [docs/COMANDI.md](docs/COMANDI.md) · [docs/COMMANDS.md](docs/COMMANDS.md). Start/stop/restart, update, audit e install restano solo da terminale; la cattura reale si avvia dalla Dashboard (vedi sotto).

## 🎛️ Dati e controllo (console web)

La vista **Dati e controllo** (menu a sinistra) permette di gestire i dati senza terminale:

| Comando | Cosa fa |
|---|---|
| **Barra di controllo in dashboard** (Metti in pausa · Avvia acquisizione · stato e pulsante della cattura reale · ambito dati · filtri) | Sempre visibile in dashboard. *Metti in pausa* ferma l'accettazione degli eventi dai sensori (`503 ingest_paused`; gli heartbeat restano accettati) e il flusso sintetico; *Avvia acquisizione* riprende. Il badge e il pulsante accanto mostrano se i decoy sono esposti e avviano/fermano la cattura reale (sotto). L'azzeramento dei dati si fa in questa vista (*Azzera*, sotto), dopo conferma e con backup di sicurezza automatico. I container delle esche restano accesi: si fermano con `./aegisctl stop`; la console non tocca `docker.sock`. |
| **Esporta** | Scarica uno snapshot SQLite consistente (`.sqlite`) con SHA-256. Va trattato come sensibile: contiene dati di attaccanti catturati. |
| **Importa** | Prima valida l'archivio (**Solo verifica** = prova a secco: formato, schema, integrità, catena di hash), poi lo ripristina dopo aver digitato `RIPRISTINA`. Prima di sostituire, una copia di sicurezza del database attuale viene salvata in `pre-restore` (backup directory). |
| **Azzera** | Cancella eventi, sessioni, alert e casi. Conferma digitando `AZZERA`; un backup automatico finisce in `pre-reset` salvo deselezione. Log di audit operatore, soppressioni di detection e registro anti-replay dei sensori vengono conservati. |

Le stesse operazioni sono disponibili via API (`/api/v1/data/status|ingest|export|import|reset`, serve la chiave operatore).

**Cattura reale dalla console.** il pulsante *Avvia cattura reale* / *Ferma cattura reale* nella barra di acquisizione della **Dashboard** può esporre i decoy ad attacchi reali (e riportarli a solo locale) senza terminale, con **un clic** (non parte mai da solo), ma solo tramite un piccolo **agente sull'host** che `./install.sh` installa di default (`--no-control-agent` per saltarlo; reinstallazione con `./aegisctl control-agent install`). All'avvio i decoy passano dalle porte da laboratorio alle **porte standard 22/80/21/23/25** quando sono libere (se il tuo vero SSH occupa la 22 il decoy SSH resta sulla 2222 e inoltri la 22 esterna → 2222); *Ferma* rimette tutto a posto. La console resta senza privilegi (niente socket Docker, niente accesso al firewall): deposita solo una richiesta per una di tre azioni fisse — *verifica*, *avvio*, *ritorno a locale* — che l'agente esegue con lo stesso flusso protetto di `./aegisctl live` (prima l'egress guard, console mantenuta su `127.0.0.1`, rollback automatico se la verifica fallisce). Ogni richiesta è registrata nell'audit e `--ssh-22` (spostare il tuo vero SSH) resta solo da terminale. Rimozione: `sudo ./aegisctl control-agent remove`. Ricorda di aprire sul firewall del provider le porte dei decoy (mai quella della console). Non ancora verificato su una VM reale.

Dopo aver scaricato una nuova versione esegui `./aegisctl update` per ricostruire l'immagine con il codice nuovo.

## 🚀 Guida alla produzione (VPS / OVH / Ubuntu 22.04–26.04)

1. **Installa**: `git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS && ./install.sh` (aggiungi `--install-docker` se manca Docker). L'installer genera tutte le chiavi; la chiave operatore si mostra con `./aegisctl key`.
2. **Console privata**: ascolta su `127.0.0.1:8600`. Dal tuo PC usa un tunnel SSH: `ssh -L 8600:127.0.0.1:8600 utente@server`, poi apri `http://127.0.0.1:8600`. Per una console pubblica metti TLS davanti (`deploy/nginx.conf.example`).
3. **Esponi le esche solo quando sei pronto**: clicca **Avvia cattura reale** nella Dashboard, oppure esegui `./aegisctl live check` (verifica le salvaguardie: egress guard, console privata) poi `./aegisctl live enable`. Apri il firewall (firewall di rete OVH / `ufw`) solo per le porte esca volute, mai per la 8600.
4. **Geolocalizzazione reale**: `./aegisctl geoip install-dbip` (oppure `geoip use PATH...` con file MaxMind/DB-IP tuoi). Gli attaccanti pubblici compaiono sulla mappa; `AEGIS_LAB_GEO` serve solo per IP privati di test.
5. **Verifica**: `./aegisctl doctor`, `./aegisctl test` (telemetria reale dall'esca web locale), `./aegisctl ips` (IP sorgente reali visti).
6. **Backup e aggiornamento**: `./aegisctl backup`; `./aegisctl update` (se segnala modifiche locali: `git checkout -- src/aegis_nexus.egg-info`); `./aegisctl restart` applica le modifiche a `.env`.
7. **Audit**: `./aegisctl audit --bootstrap` (con `--bootstrap-browser` installa Playwright per lo stadio browser). Da Mac: `scripts/aegis_remote_audit_macos.sh`. Le evidenze vanno in `--evidence-dir`; vedi [docs/QA.md](docs/QA.md).

Riepilogo comandi: `start|stop|restart [svc]`, `status`, `logs [svc]`, `doctor`, `key`, `rotate-keys`, `env-check|env-fix`, `ports --remap`, `test [--watch s]`, `ips`, `login`, `sim load|remove|status`, `backup`, `update`, `live`, `control-agent`, `geoip`, `audit`. Lingua: `--lang it|en`.

> Limiti dichiarati: i protocolli dei sensori sono coperti end-to-end con processi reali (`tests/test_sensors_e2e.py`) e un soak di 15 minuti su una sandbox a 4 core ha mostrato descrittori di file stabili e memoria in plateau, ma restano aperti: cattura pacchetti reale e binario Suricata, soak di almeno 1 ora sull'immagine Docker, firma dell'immagine e dello SBOM (la CI scansiona già l'immagine con Trivy e genera uno SBOM CycloneDX), verifica su host reale della cattura reale con un clic e delle esche, revisione manuale con lettore di schermo e zoom, PostgreSQL come store di produzione (oggi è solo un contratto di storage testato, ADR 0002). La release è completa nelle funzioni, non dichiarata pronta per la produzione.

## ⚙️ Operations

Vedi i log del collector:

```bash
docker compose logs -f collector
```

Riavvia il collector:

```bash
docker compose restart collector
```

Crea un backup SQLite online:

```bash
docker compose --profile ops run --rm backup
```

Ferma lo stack senza eliminare il volume del database:

```bash
docker compose down
```

Elimina i container **e tutti i dati persistenti di AEGIS**:

```bash
docker compose down -v
```

> ⚠️ `docker compose down -v` rimuove definitivamente il volume `aegis-data`. Esporta o fai un backup di ciò che ti serve prima.

Per dettagli operativi, readiness, retention, chiavi e indicazioni TLS vedi [Operations](docs/OPERATIONS.md).

## 🧪 Sviluppo locale

```bash
python -m pip install -e ".[dev]"
pytest -q
AEGIS_DATABASE_PATH=./data/aegis.db \
AEGIS_OPERATOR_API_KEY="sostituisci-con-un-segreto-lungo-e-casuale" \
flask --app aegis_nexus.app run --host 127.0.0.1 --port 8600
```

Il deployment Docker completo è consigliato quando testi i decoy, perché applica la separazione di rete e l'hardening dei container definiti dal progetto.

## 📦 Struttura del repository

```text
AEGIS-NEXUS/
├── docker-compose.yml                  stack hardened predefinito
├── docker-compose.geoip.yml            mount GeoIP/ASN locale opzionale
├── docker-compose.threat-context.yml   mount feed threat locale opzionale
├── docker-compose.pcap.yml             sidecar di cattura PCAP dedicati opzionali
├── deploy/                             esempio di reverse proxy
├── install.sh · aegisctl               installer e riga di comando quotidiana
├── docs/                               doc di sicurezza, privacy, operations e investigazione
├── scripts/                            modalità live, agente di controllo, backup, forwarding Suricata, utility
├── src/aegis_nexus/
│   ├── app.py                          API del collector e console SOC
│   ├── store.py                        persistenza SQLite, analytics e casi
│   ├── model.py                        normalizzazione dell'input ostile
│   ├── correlation.py                  correlazione di sessione
│   ├── derivation.py                   estrazione deterministica di artefatti
│   ├── enrichment.py                   GeoIP/ASN locale
│   ├── threat_context.py               threat context locale a match esatto
│   ├── reporting.py                    report di investigazione sicuri
│   ├── sensors/                        decoy SSH, web, FTP/Telnet, SMTP, Redis, MySQL, SMB
│   ├── honeytokens.py · honeyfiles.py  credenziale esca e file esca
│   ├── api_live.py · control_queue.py  cattura reale con un clic (lato console)
│   ├── static/                         JS della dashboard, i18n e CSS
│   └── templates/                      template della console SOC
└── tests/                              test di regressione e di sicurezza
```

## 🔒 Sicurezza, privacy e attribuzione

La telemetria honeypot può contenere indirizzi IP, credenziali e payload controllati dall'attaccante. Definisci una finalità lecita e un periodo di retention, proteggi l'accesso operatore e non pubblicare dati personali o segreti catturati.

GeoIP, ASN e match di threat-context descrivono infrastruttura o contesto esterno. VPN, proxy, gateway NAT, provider di hosting e sistemi compromessi possono mascherare l'origine reale. AEGIS-NEXUS non identifica automaticamente una persona, un threat actor, una famiglia di malware o una campagna.

I deployment esposti su Internet dovrebbero usare una VM/VLAN dedicata, negare le rotte verso le reti di produzione, limitare l'egress dei sensori sul firewall host/di rete e usare TLS per l'accesso remoto dell'operatore.

Leggi [Sicurezza](SECURITY.md), [Modello di minaccia](docs/THREAT_MODEL.md), [Privacy e retention](docs/PRIVACY.md) e [Isolamento dei sensori](docs/SENSOR_ISOLATION.md) prima di esporre i decoy su Internet.

## 📄 Licenza e uso responsabile

Rilasciato sotto la [licenza GNU GPL-3.0](LICENSE). Usa AEGIS-NEXUS solo su infrastruttura di tua proprietà o che sei esplicitamente autorizzato a monitorare. Non usarlo per contrattaccare, accedere a sistemi di terzi o pubblicare credenziali/dati personali catturati.

---

<p align="center">
  <sub>Realizzato con 🛡️ da <a href="https://github.com/chiaraberti13">chiaraberti13</a> · © 2026 Chiara Berti</sub>
</p>

---

## Community e collaborazione

- [Linee guida per contribuire](CONTRIBUTING.md)
- [Codice di condotta](CODE_OF_CONDUCT.md)
- [Segnalazioni di sicurezza](SECURITY.md)
- [Accessibilità e limiti di verifica](ACCESSIBILITY.md)
- [Segnala un problema o proponi un miglioramento](https://github.com/chiaraberti13/AEGIS-NEXUS/issues/new/choose)
- [Licenza del progetto](LICENSE)
