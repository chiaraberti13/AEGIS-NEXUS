
<p align="center">
  <img src="assets/banner.svg" alt="AEGIS-NEXUS — Honeypot, SOC Analysis, Threat Research and Cybersecurity Learning Lab" width="100%">
</p>

<p align="center"><a href="README.md">🇬🇧 English</a> · <a href="README.it.md">🇮🇹 Italiano</a></p>

<p align="center">
  <img src="https://github.com/chiaraberti13/AEGIS-NEXUS/actions/workflows/ci.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/badge/status-active-F2C94C?style=flat-square" alt="Project status: active">
  <img src="https://img.shields.io/badge/category-HONEYPOT%20%2B%20SOC-22D3EE?style=flat-square" alt="Honeypot and SOC">
  <img src="https://img.shields.io/badge/stack-Python%20%2B%20Flask-8B949E?style=flat-square" alt="Python and Flask">
  <img src="https://img.shields.io/badge/languages-EN%20%7C%20IT-8B5CF6?style=flat-square" alt="English and Italian">
  <img src="https://img.shields.io/badge/licence-GPL--3.0-2EA043?style=flat-square" alt="GPL-3.0">
</p>

> An evidence-first bilingual honeypot and SOC analysis platform for attack monitoring, investigation, threat research and cybersecurity learning.

<p align="center"><a href="SECURITY.md">Security</a> · <a href="docs/THREAT_MODEL.md">Threat model</a> · <a href="docs/DATA_PROVENANCE.md">Data provenance</a> · <a href="docs/NETWORK_EVIDENCE.md">Network evidence</a> · <a href="docs/PRIVACY.md">Privacy &amp; retention</a> · <a href="docs/INVESTIGATION.md">Investigation</a> · <a href="docs/ONBOARDING.md">Onboarding</a> · <a href="docs/OPERATIONS.md">Operations</a> · <a href="docs/PERFORMANCE.md">Performance</a> · <a href="LICENSE">Licence</a></p>

> [!IMPORTANT]
> Deploy honeypot sensors only on infrastructure you own or are explicitly authorized to monitor. The console binds to loopback. By default the sensors are bound to `127.0.0.1` too (`AEGIS_SENSOR_BIND`): exposure is an explicit choice. Before exposing anything to the Internet, read the security, privacy and isolation documentation.

---

## 🌱 New here? Read this first

**What is a honeypot?** A honeypot is a fake, deliberately weak service (a fake SSH login, a fake website, …) whose only job is to *get attacked*. Nobody real should ever use it, so **every connection it receives is suspicious** — and that is exactly what makes it a clean source of attack data.

**What does AEGIS-NEXUS do?** It runs several of these fake services ("decoys"), safely records what attackers try — the usernames and passwords they guess, the commands they type, the requests they send — and gives you a web dashboard (a mini "SOC console") to explore and investigate that activity. Crucially, it **never runs the attacker's commands**; it only records them.

**Who is it for?**
- 🎓 People **learning** cybersecurity who want real-looking attack data to practice on.
- 🛡️ **Blue teams / SOC analysts** who want a small, self-contained lab to monitor and investigate.
- 🔬 **Researchers** studying attacker behaviour.

**What does the local setup expose?** By default the console binds locally, sensor reachability depends on host firewall and network settings, and containers run with restricted privileges, and the decoys emulate interactions without running captured commands. Treat captured data as sensitive and keep the operator key private.

👉 **Just want to try it?** Jump to the [automated quick start](#-quick-start-automated). New to the vocabulary? See [Words in plain English](#-words-in-plain-english).

## ⏱️ Quick start (automated)

AEGIS-NEXUS supports two installation methods: **automatic** (recommended, using `install.sh`) or [manual](#-full-installation-manual-alternative) (configure Docker and the stack yourself). Both begin in local-only mode. Installation time depends on the first image builds and optional downloads.

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git
cd AEGIS-NEXUS
./install.sh
```

The installer checks your system (Linux amd64/arm64, macOS with Docker), Docker + Compose V2, daemon and permissions, ports and disk; generates eight security keys (plus a random seed for the bait files and honeytoken); creates a private `.env`; validates it before building and starting; checks service health, web endpoint and authenticated operator API; and prints the console address. If those access checks fail, setup stops instead of opening the browser (services remain local-only). Use `./install.sh --install-docker` on Ubuntu/Debian if Docker is missing. Valid keys and data are preserved on re-run. Stop live exposure first with `./aegisctl live disable` before reinstalling.

1. On a supported graphical desktop, the installer opens the console at **http://127.0.0.1:8600** (or your configured port) and signs you in with a single-use setup code. On a headless server, an interactive terminal displays the private sign-in link; use an SSH tunnel to reach the console. For non-interactive output without a browser, the installer does not print the secret link automatically; run `./aegisctl login --no-open` explicitly in a private terminal when ready. If needed, run `./aegisctl login` again. Never share a setup link.
2. If automatic sign-in is unavailable, use **Operator access** and paste the value of **`AEGIS_OPERATOR_API_KEY`**, obtained safely with `./aegisctl key`. It is not your OS password, a sensor key or `AEGIS_OPERATOR_KEYS`.
3. The dashboard starts with live exposure **off**. For a first local test, use `./aegisctl test` (a real event through your local web decoy), or `./aegisctl demo` (a simulation; turn on “Simulation data” in the console).

Installer options: `--yes` (non-interactive), `--check` (read-only checks; validates existing configuration and Compose if Docker is available), `--no-start` (prepare and validate configuration without building or starting the stack), `--no-open` (skip automatic browser opening), `--install-docker` (allow installation via apt+sudo on Debian/Ubuntu), `--docker-group`, `--sim` / `--no-sim`, `--demo`, `--geoip` / `--no-geoip`, `--no-control-agent`, `--show-key`, `--lang it|en`, `--verbose`. On supported Linux hosts with systemd, the installer normally sets up the privileged host control agent for the dashboard's *Start real capture* button; `--no-control-agent` skips it. Docker may be used through `sudo`; adding a user to the `docker` group (root-equivalent) is opt-in. The old `--expose-sensors` installer option is no longer accepted: start live capture only after setup.

Day-to-day: `./aegisctl status | logs | restart | stop | update | backup | doctor | login | key | test | demo`.
Where to run it and what to watch out for (separate machine, VPS such as OVH): [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

**Study with real attacks:** on a dedicated, isolated Linux Docker host, click **Start real capture** in the Dashboard. It runs the guarded preflight and starts only if the required checks pass; follow the status and diagnostics in the dashboard. The terminal alternative is `./aegisctl live check` → `./aegisctl live enable`. Read the [Study guide](docs/STUDY_GUIDE.md) and [deployment runbook](docs/DEPLOYMENT.md) first; no preflight can verify a remote provider firewall or grant authorization to monitor a network.

> Stuck? Run `./aegisctl doctor`, or see [Common problems](#-common-problems-troubleshooting).

> **Real-time map for your own tests:** private IPs (LAN/Docker/your machine) are not geolocatable. Set `AEGIS_LAB_GEO="192.168.1.0/24=45.46,9.19,Lab"` in `.env` to plot them live (labelled *lab mapping*, not GeoIP). The synthetic simulation is opt-in (`./install.sh --sim` or `./aegisctl sim load`) and never streams by itself unless `AEGIS_SIMULATION_STREAM=1`.

## 🧩 Words in plain English

| Term | What it means here |
|---|---|
| **Decoy / honeypot sensor** | A fake service (SSH, web, FTP, Telnet, SMTP, Redis, MySQL, SMB) that exists only to be attacked and record the attempt. |
| **Bait (honeytoken / honeyfile)** | A fake credential and fake files (`passwords.txt`, `.env`, …) planted in the decoys. Nobody legitimate ever touches them, so reading one raises an alert. |
| **Collector** | The central service that receives what the decoys record, checks it and stores it. |
| **SOC console** | The web dashboard you open in the browser to look at and investigate the activity. ("SOC" = Security Operations Centre.) |
| **Telemetry** | The data the decoys capture about a connection (who connected, what they tried). |
| **Event** | One recorded thing that happened — a login attempt, a command, a web request. |
| **Session** | A group of related events from the same visitor, stitched together. |
| **Provenance** | *Where a piece of information comes from.* AEGIS always keeps "what was observed" separate from "what we guessed". |
| **Enrichment** | Extra context added later, e.g. the country/network an IP belongs to. It's context, **not** proof of who did it. |
| **IOC** | "Indicator of Compromise" — a reusable artefact like a URL, domain or file hash seen in the attack. |
| **Suricata** | A popular network-intrusion detection tool AEGIS can optionally read data from. |

## 📖 What AEGIS-NEXUS is (the longer version)

AEGIS-NEXUS is a **Honeypot + SOC Analysis + Threat Research + Cybersecurity Learning Lab**. It exposes deliberately limited SSH, web, FTP, Telnet, SMTP, Redis, MySQL and SMB decoys, collects hostile telemetry through authenticated sensor channels and turns it into an investigation workflow without executing attacker-supplied commands or payloads.

The central design rule is provenance: **observed data, external enrichment, derived analysis and hypotheses remain separate**, while collector-controlled normalization metadata explicitly discloses truncation, redaction and other transformations. GeoIP, ASN, local threat-context matches, IOC extraction, MITRE ATT&CK mappings and CVE references are never presented as facts unless the stored evidence supports them.

## ✨ Key capabilities

- Isolated SSH, web, FTP, Telnet, SMTP, Redis, MySQL and SMB decoys with per-sensor secrets, signed telemetry and single-use request nonces.
- Flask/Gunicorn collector with bounded JSON ingestion, rate limits, hostile-input validation and SQLite persistence. A standalone PostgreSQL adapter is available for storage integration and contract testing. See [storage](docs/STORAGE.md).
- Session correlation using explicit decoy connection IDs or Suricata flow identity when available, with temporal fallback.
- SOC dashboard with global search and filters, Live Feed, attacks over time, unique IPs, countries, ASN, ports, protocols, services, honeypots, credentials, commands, payloads, IDS alerts, IOC, MITRE/CVE and temporal heatmaps.
- Bait on by default: a deployment-specific honeytoken credential plus honeyfiles (`~/passwords.txt`, `~/.aws/credentials`, `/.env`, …). Reading a bait file raises `honeyfile_access`, reusing the token raises `honeytoken_reuse` (see [docs/SENSORS.md](docs/SENSORS.md)).
- One-click real capture from the console (host agent, egress guard, standard ports, rollback).
- Interactive Attack Map based on stored geolocation enrichment or declared lab mapping, with separate provenance.
- Event → IP → session → timeline → evidence → enrichment → relations → case → report investigation flow.
- Evidence-preserving SOC case management with analyst notes, tags, audit trail and JSON/CSV/Markdown reports.
- Offline GeoIP/ASN enrichment from operator-supplied MaxMind MMDB files.
- Offline exact-match threat context from an operator-supplied JSON feed; captured indicators are never sent to third-party services.
- Deterministic IOC/artifact extraction from observed commands and payloads without automatically labelling values as malicious.
- Native Suricata EVE JSON ingestion (incl. JA3/JA3S/JA4 and JA4H fingerprint values passed through as observed evidence).
- SSH client HASSH fingerprint and KEXINIT offer lists captured as bounded, observed tooling hints — never identity.
- Versioned network evidence with socket/HTTP/Suricata provenance, flow duration/counters, bounded HTTP metadata, TLS/DNS evidence and an investigation panel.
- Optional operator-only bounded PCAP evidence, plus an opt-in dedicated packet-capture sidecar pattern (see [`docs/PCAP_CAPTURE.md`](docs/PCAP_CAPTURE.md)); elevated capture privileges remain disabled by default.
- Bilingual IT/EN interface through central i18n dictionaries.
- Hardened containers: non-root runtime, read-only filesystems, dropped capabilities, `no-new-privileges`, resource limits and separate management networks.
- Per-sensor management CIDR binding: built-in decoy identities are accepted only from their expected internal subnet, while sensor trust zones cannot reach operator/UI APIs.
- Linux host-side `DOCKER-USER` egress guard that blocks new decoy-initiated connections while preserving reply traffic for published honeypot ports.
- Evidence Integrity with separate collector metadata, truncation/redaction indicators and credential fingerprints computed from the original value before storage bounds.
- Time/capacity retention, online SQLite backups, readiness checks and bounded historical pagination.

## 🗺️ Architecture diagram

> You can safely skip this picture on a first read — it shows how the pieces connect once everything is running.

```mermaid
flowchart LR
    traffic["🌐 Internet / authorized test traffic"]
    operator["🧑‍💻 SOC Operator"]
    suricata["🛡️ Suricata forwarder<br/>optional · host/authorized source"]

    subgraph exposure["Sensor exposure networks · ordinary Docker bridges"]
        sx["ssh_exposure"]
        wx["web_exposure"]
        lx["legacy_exposure"]
        mx["smtp / redis / mysql / smb exposure"]
    end

    subgraph traps["Published decoys"]
        ssh["🔐 SSH Decoy<br/>container :2222"]
        web["🌐 Web Decoy<br/>container :8080"]
        legacy["📟 Legacy Decoy<br/>FTP :2121 · Telnet :2323"]
        more["📨 SMTP :2525 · Redis :6379<br/>MySQL :3306 · SMB :445 decoys"]
    end

    subgraph mgmt["Per-sensor management networks · internal:true"]
        sm["ssh_mgmt"]
        wm["web_mgmt"]
        lm["legacy_mgmt"]
        mm["smtp / redis / mysql / smb mgmt"]
    end

    collector["📥 Collector + SOC Console<br/>Gunicorn / Flask · container :8600<br/>auth · signatures · normalization · rate limits"]
    data[("🗄️ aegis-data volume<br/>SQLite events · sessions · cases<br/>/data/backups")]
    geo["🗺️ GeoIP / ASN MMDB<br/>optional read-only bind mount"]
    threat["🔎 Local Threat Context JSON<br/>optional read-only bind mount"]
    backup["💾 Backup service<br/>ops profile · network_mode:none"]

    subgraph soc["SOC / Investigation layer"]
        dashboard["Dashboard · Live Feed · Attack Map"]
        investigation["Event · IP · Session · Timeline"]
        analysis["IOC · Threat Context · MITRE/CVE · Relations"]
        cases["Cases · Reports"]
    end

    traffic --> sx --> ssh
    traffic --> wx --> web
    traffic --> lx --> legacy
    traffic --> mx --> more

    ssh -->|"signed JSON"| sm --> collector
    web -->|"signed JSON"| wm --> collector
    legacy -->|"signed JSON"| lm --> collector
    more -->|"signed JSON"| mm --> collector

    suricata -->|"signed POST /api/v1/integrations/suricata/eve"| collector
    operator -->|"127.0.0.1:8600 + operator key"| collector

    geo -. "local enrichment" .-> collector
    threat -. "exact-match external context" .-> collector

    collector --> data
    backup -->|"SQLite online backup"| data
    collector --> dashboard --> investigation --> analysis --> cases

    classDef trap fill:#302527,stroke:#b98282,color:#f4f7f8;
    classDef core fill:#23313a,stroke:#7193a7,color:#f4f7f8;
    classDef storage fill:#2b3035,stroke:#8b959e,color:#f4f7f8;
    class ssh,web,legacy,more trap;
    class collector,dashboard,investigation,analysis,cases core;
    class data,geo,threat,backup storage;
```

The diagram reflects the default Compose topology. The decoys do **not** share a lateral management network (SMTP, Redis, MySQL and SMB are drawn as one box to keep the picture readable; in Compose each has its own pair): each sensor has its own exposure network and its own `internal: true` management network connected to the collector. The exposure networks are ordinary Docker bridge networks, so they are **not an egress-control boundary**; Internet-facing deployments must restrict outbound traffic with the host/VLAN firewall.

The SOC console is published only on `127.0.0.1:8600` by default. Decoys are bound to `127.0.0.1` by default; if you expose them (`AEGIS_SENSOR_BIND=0.0.0.0`) real Internet reachability also depends on the Docker host, firewall and NAT (Docker bypasses ufw: see docs/DEPLOYMENT.md). The optional Suricata helper targets the collector ingestion endpoint; remote forwarding should go through an authorized TLS-protected path rather than exposing the operator console directly.

The backup service shares only the persistent `aegis-data` volume and runs with `network_mode: none`.

**Data flow:** `attacker/test traffic → exposure network → decoy → signed normalized event → internal management network → collector → validation/correlation/enrichment → SQLite → dashboard/investigation/cases/reports`.

## 🧭 Investigation model

AEGIS keeps four provenance classes distinct — this is the heart of the project:

1. **Observed** — facts captured directly by a decoy or IDS.
2. **Enrichment** — external/local context with source and timestamp provenance.
3. **Derived** — evidence-backed artifacts, IOC, MITRE or CVE analysis.
4. **Hypotheses** — analyst interpretation that must remain visibly separate from facts.

The normal analyst flow is:

`Dashboard → event → IP → session → timeline → credentials/commands/payload → Threat Intelligence/enrichment → MITRE/CVE/IOC → relations → case → report`

See [Investigation workflow](docs/INVESTIGATION.md) for the complete evidence model.

## 🚀 Full installation (manual alternative)

Choose this alternative if you prefer to manage each step yourself. Docker must already be installed; administrative access is required if you install its packages or the optional host control agent. Keep `AEGIS_SENSOR_BIND=127.0.0.1` and do not manually expose ports.

### 1. Prerequisites and compatibility

| Item | Requirement |
|---|---|
| OS | Linux (Ubuntu/Debian is the tested path; other distros: install Docker by hand), macOS with Docker Desktop/OrbStack/Colima, WSL2 |
| CPU | amd64 or arm64 (images are built locally) |
| Resources | ≥ 2 GiB RAM, ≈ 3 GiB free disk for the build |
| Software | Docker Engine, **Docker Compose v2** (`docker compose version`), Docker Buildx (avoids the “legacy builder is deprecated” warning), python3 |

Ubuntu/Debian: `sudo apt update && sudo apt install -y docker.io docker-compose-v2 docker-buildx` (where available; the `docker.io` package alone has no Compose v2). Install `git`, `python3`, `curl` and `iproute2` if missing. The live host agent also requires systemd, iptables and a compatible Linux Docker Engine. If packages are unavailable, install Docker from the appropriate distribution or Docker repository.

### 2. Clone and create `.env`

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS
python3 scripts/aegis_env.py init        # creates .env (mode 600) with 8 random keys; keeps valid values on re-run
python3 scripts/aegis_env.py validate    # same checks the installer runs
```

Prefer fully manual keys? `cp .env.example .env && chmod 600 .env`, then replace every `change-me-...` with an independent value from `python3 -c "import secrets; print(secrets.token_urlsafe(48))"` (the validator rejects placeholders, duplicates and keys shorter than 32 characters).

### 3. `.env` reference — what you must, may and must not set

`python3 scripts/aegis_env.py describe` prints this classification from the Compose file itself.

| Class | Variables | Rule |
|---|---|---|
| **Required, auto-generated** | `AEGIS_SSH_SENSOR_API_KEY`, `AEGIS_WEB_SENSOR_API_KEY`, `AEGIS_LEGACY_SENSOR_API_KEY`, `AEGIS_SMTP_SENSOR_API_KEY`, `AEGIS_REDIS_SENSOR_API_KEY`, `AEGIS_MYSQL_SENSOR_API_KEY`, `AEGIS_SMB_SENSOR_API_KEY`, `AEGIS_OPERATOR_API_KEY` | one independent random value each (≥ 32 chars). **`AEGIS_OPERATOR_API_KEY` is the console login.** |
| **Must stay empty** (standard install) | `AEGIS_OPERATOR_KEYS`, `AEGIS_OPERATOR_API_KEY_PREVIOUS`, `AEGIS_INGEST_API_KEY` | `AEGIS_OPERATOR_KEYS` is a JSON map for multi-analyst mode; a non-JSON value stops the collector. Never paste your console key here. |
| **Optional features** | `AEGIS_GENERIC_SENSOR_API_KEY` (generic TCP profile), `AEGIS_SURICATA_SENSOR_API_KEY`, `AEGIS_GEOIP_*`, `AEGIS_THREAT_CONTEXT_*`, `AEGIS_FORWARD_*`, `AEGIS_PCAP_*` | leave empty/commented unless you enable the feature |
| **JSON values** | `AEGIS_OPERATOR_KEYS`, `AEGIS_DECOY_PERSONA_JSON`, `AEGIS_DETECTION_RULES_JSON`, `AEGIS_THREAT_CONTEXT_ADAPTER_JSON` | a JSON object, or empty |
| **Customisable defaults** | `AEGIS_CONSOLE_PORT` (8600), `AEGIS_PUBLIC_*_PORT`, `AEGIS_SENSOR_BIND` (127.0.0.1, managed by live mode), `AEGIS_RETENTION_DAYS`, `*_SUBNET`, … | change only if needed |

Multi-operator example (optional): `AEGIS_OPERATOR_KEYS={"alice":"REPLACE_WITH_RANDOM_KEY_1","bob":"REPLACE_WITH_RANDOM_KEY_2"}`. Replace both placeholders with independently generated keys of at least 32 characters.

### 4. Start

```bash
python3 scripts/aegis_env.py validate  # only after completing the previous step
docker compose config -q               # pre-flight: fails early on a bad configuration
docker compose build
./aegisctl start                       # validates the resolved local-only configuration before starting
docker compose ps                 # collector should be "healthy"
curl -fsS http://127.0.0.1:8600/health
```

If your user cannot access Docker, use `sudo docker compose` for the Docker commands rather than granting unrestricted group access. Keep the stack local. On a supported Linux host with systemd, enable dashboard-controlled live mode by installing the agent (this does not activate capture):

```bash
sudo ./aegisctl control-agent install
```

### 5. First access to the console

**No key typing needed:** run `./aegisctl login` (the installer does it for you at the end). It opens the browser if possible or provides local sign-in instructions using a **one-time code** (valid 15 minutes, single use, stored only as a hash); the code is removed from the URL fragment before sign-in. Never share that address. On a remote VM (e.g. OVH) open it through an SSH tunnel (`ssh -L 8600:127.0.0.1:8600 user@host`). Not yet verified on a real Docker VM.

Alternatively, open **http://127.0.0.1:8600** and paste the value of `AEGIS_OPERATOR_API_KEY` in **Operator access** (`./aegisctl key` or `python3 scripts/aegis_env.py show-key`). The browser keeps it only in `sessionStorage`. Per-analyst keys, audit log and rotation: [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/AUDIT_LOG.md](docs/AUDIT_LOG.md).

**Real, test and simulated data.** *Real* events come from the decoys (once exposed, from the Internet). `./aegisctl test` sends *one real request from your own machine* to the web decoy: genuine telemetry about your test. `./aegisctl demo` loads a *synthetic scenario tagged `data_mode=simulation`* (RFC 5737 IPs); it only shows when “Simulation data” is on.

## 🔌 Default ports

| Component | Host endpoint | Purpose |
|---|---:|---|
| SSH decoy | `host:2222` (live: 22) | Emulated SSH interaction and command telemetry |
| Web decoy | `http://host:8080` (live: 80) | Login, request and payload telemetry |
| FTP decoy | `host:2121` (live: 21) · data `2122` | Legacy credential telemetry |
| Telnet decoy | `host:2323` (live: 23) | Legacy credential telemetry |
| SMTP decoy | `host:2525` (live: 25) | Mail-session telemetry |
| Redis decoy | `host:6379` | Redis command telemetry |
| MySQL decoy | `host:3306` | MySQL handshake/credential telemetry |
| SMB decoy | `host:445` | SMB negotiation telemetry |
| SOC console | `http://127.0.0.1:8600` | Operator-only dashboard and API |

The ports in the table are the lab defaults (loopback). When you start real capture, `./aegisctl live enable` moves SSH, web, FTP, Telnet and SMTP to the *live* standard ports in brackets — only those still at their defaults and only if the standard port is free (a real `sshd` on 22 keeps the SSH decoy on 2222: forward external 22 → 2222) — and *Stop* restores them. The ports can be changed with `AEGIS_PUBLIC_*_PORT` variables; an explicit choice is never overridden. **Secure default:** decoys are bound to `127.0.0.1` (`AEGIS_SENSOR_BIND`), so a fresh install is reachable only from the machine itself. Exposing them to a LAN/Internet is a deliberate operation through *Start real capture* or `./aegisctl live enable` after reading [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). Do not bypass the preflight by editing the bind address manually. If upgrading an exposed deployment, return to local-only mode first. Keep the operator console private; for remote access use an SSH tunnel or TLS and perimeter controls such as `deploy/nginx.conf.example`.

## 🧪 Simulation and QA audit

```bash
./aegisctl sim load --state incident   # complete labelled simulation (worldwide map, all sensors, rules, cases)
./aegisctl sim remove                  # removes ONLY simulation data; real telemetry untouched
./aegisctl audit --bootstrap           # isolated QA run: tests + simulation + API + browser screenshots + report
```

Simulation data is hidden by default and shown with the console **Simulation data** toggle. Full details, separation
guarantees and the limits of the audit: [docs/QA.md](docs/QA.md).

### Ubuntu compatibility

The installer uses only distribution packages and a version-aware preflight: Ubuntu **22.04, 24.04, 25.04, 25.10, 26.04**
and newer releases (a release newer than the last verified one is accepted with a note; releases older than 22.04 get a
warning). Verified: 25.10 on real hardware (user run) and a quick manual run on OVH with Ubuntu 26 (user-reported: install, console, data export/import) and every listed release through simulated `os-release` preflight tests
(`tests/test_installer.py`); real installs on the other releases have not been run. If Compose V2 is not packaged for your
release the installer prints how to add the official Docker APT repository; `iptables` (needed by `./aegisctl live enable`)
is checked with an install hint.

## 🎮 Try it out

### Generate safe local telemetry

Use only test credentials and test data. **Never type real passwords into a honeypot.**

SSH:

```bash
ssh -p 2222 demo@127.0.0.1
# inside the emulated shell try: pwd, ls, uname -a
```

Web:

```bash
curl http://127.0.0.1:8080/
curl -X POST http://127.0.0.1:8080/login -d "username=demo&password=demo"
curl "http://127.0.0.1:8080/internal-db?q=status"
```

FTP/Telnet with `nc`:

```bash
printf "USER demo\r\nPASS demo\r\nQUIT\r\n" | nc 127.0.0.1 2121
printf "demo\r\ndemo\r\n" | nc 127.0.0.1 2323
```

Bait (installer default): `curl http://127.0.0.1:8080/.env`, or `cat passwords.txt` inside the SSH shell, raises a `honeyfile_access` alert.

The resulting events appear in the Live Feed and become available to search, session correlation, the relationship graph, cases and reports.

### Investigate an event

1. Open **Dashboard** and use the time window, search bar or analytical charts to narrow the dataset.
2. Select an item in **Live Feed** or on the **Attack Map**.
3. Inspect the four provenance blocks: Observed, Enrichment, Derived and Hypotheses.
4. Open the source **IP profile** and correlated **session**.
5. Review timeline, credentials, commands, payloads, IDS alerts, IOC, Threat Intelligence context and evidence-backed MITRE/CVE mappings.
6. Open **Relations** to inspect connections among events, sessions, IPs, ports, ASN, credentials, payloads, IOC and mappings.
7. Create or update a **Case**, attach event/session evidence and add analyst notes.
8. For the exercise, select an event generated by the local web request, choose **Create case from event**, enter a title and save. Check that the reference appears in the evidence list.
9. Download the **Redacted Markdown report**. The profile masks source IPs and removes usernames and operator identities. Review notes and free text before sharing. The [reporting guide](docs/REPORTING.md) lists the profiles available for each format.

### Historical investigation

The Live Feed shows recent telemetry. In the Investigation view use **Load older events** to append previous matching events without losing the current search/filter scope. Pagination uses stable opaque cursors rather than offsets.

## 🆘 Common problems (troubleshooting)

Start with `./aegisctl doctor`: it checks Docker, `.env`, ports, every container (Restarting/Exited/Unhealthy), console reachability and your login, and prints the fix. The first rows are real errors from an Ubuntu 25.10 install.

| Symptom / message | Cause and fix |
|---|---|
| Services are healthy but `curl http://127.0.0.1:8600/health` times out or resets (`doctor`: “healthy INSIDE the container”) | A host firewall blocks the Docker bridge — typically ufw with *default deny outgoing* or another honeypot's egress rules. Allow only the console network: `sudo ufw insert 1 allow out to 172.31.109.0/24` and `sudo ufw insert 1 allow in from 172.31.109.0/24` (if ufw answers “Skipping inserting existing rule”, first run `sudo ufw delete allow out to 172.31.109.0/24`; ufw applies rules in order: a rule appended after a `DENY OUT 172.16.0.0/12` never matches, so it must be inserted at position 1) (see `AEGIS_CONSOLE_SUBNET`), then `./aegisctl doctor`. `doctor` prints these exact commands; nothing is changed automatically. |
| `ValueError: AEGIS_OPERATOR_KEYS must be valid JSON` then `gunicorn.errors.HaltServer: Worker failed to boot.` | `AEGIS_OPERATOR_KEYS` holds a non-JSON value (typically a key pasted in the wrong line). Leave it **empty** for a single operator. Fix: `./aegisctl env-fix` (backs up `.env`, empties it), then `./aegisctl restart`. The installer now refuses to start with this error. |
| `curl: (7) Failed to connect to 127.0.0.1 port 8600` | The collector is not running (usually the crash above) or port 8600 is taken. `./aegisctl doctor` shows `Restarting`/`Exited` and the cause; `./aegisctl ports --remap` fixes a busy port. |
| Container “started” but keeps restarting | `docker compose ps` is not enough: `./aegisctl status` flags Restarting/Exited/Unhealthy and `./aegisctl logs collector` shows redacted logs. |
| “DEPRECATED: The legacy builder is deprecated … install buildx” | Docker Buildx is missing. `./install.sh --install-docker` installs it, or `sudo apt install docker-buildx`. Harmless but noisy. |
| `docker compose` not found / Compose v1 | Install Compose v2 (`docker-compose-v2`). Installer: `./install.sh --install-docker`. |
| `permission denied … /var/run/docker.sock` | Your user is not in the `docker` group. The installer uses `sudo docker` automatically. Joining the group (`./install.sh --docker-group`) is root-equivalent on the host and needs a new login. |
| `Cannot connect to the Docker daemon` | Start it: `sudo systemctl enable --now docker` (the installer offers it). |
| `port is already allocated` / `address already in use` | `./aegisctl ports --remap` assigns free ports (only changes `AEGIS_*_PORT` in `.env`). |
| Installer refuses because sensors are exposed | Stop live exposure with `./aegisctl live disable` before reinstalling; review `./aegisctl live status`. |
| Browser does not open / setup code expires | Run `./aegisctl login` again, or use `./aegisctl key` and enter it manually. On a remote or headless server, use an SSH tunnel. Do not copy setup links into logs or reports. |
| Capture button unavailable / preflight fails | Check `./aegisctl control-agent status`, inspect `./aegisctl live check` and `./aegisctl doctor`, correct the reported cause; live capture requires a compatible Linux host with systemd and egress guard. |
| Console rejects the key | The field expects `AEGIS_OPERATOR_API_KEY` (`./aegisctl key`) — not the Ubuntu password, a sensor key or `AEGIS_OPERATOR_KEYS`. |
| `set AEGIS_..._API_KEY in .env` | A required key is empty. `./aegisctl env-fix` generates the missing ones. |
| `Pool overlaps with other one on this address space` | A Docker subnet collides with your network: change the `AEGIS_*_SUBNET` values in `.env`. |
| Map shows “GeoIP disabled” / no points | Normal until GeoIP/ASN is configured and attacks come from public IPs: see [GeoIP/ASN](#-optional-local-geoip--asn-enrichment-powers-the-attack-map). |
| No data | `./aegisctl test`; events appear within seconds. |

Logs: `./aegisctl logs [service]` (secrets are masked) and `.aegis/install.log`. Still stuck? [Report a problem](https://github.com/chiaraberti13/AEGIS-NEXUS/issues/new/choose) (never paste `.env`).

## 🌍 Optional: local GeoIP / ASN enrichment (powers the Attack Map)

The Attack Map always shows a real, offline world map (Natural Earth, public domain). Points appear when events carry stored **GeoIP enrichment** or an explicitly configured lab mapping. GeoIP is local and offline: no IP is sent to any service; lab mappings are labeled separately.

```bash
./aegisctl geoip status
./aegisctl geoip install-dbip             # DB-IP Lite (CC BY 4.0, attribution required), downloaded by THIS host
./aegisctl geoip use City.mmdb ASN.mmdb   # or your own MaxMind GeoLite2 files (MaxMind account/licence)
```

This enables `docker-compose.geoip.yml` through `COMPOSE_FILE` in `.env` and recreates the collector. Enrichment applies to events captured afterwards; private and documentation IPs stay “unmapped”. A GeoIP location is approximate infrastructure context, not identity or attribution. Limit: the `install-dbip` download is tested against a local server, not the live DB-IP site. See [Local enrichment](docs/ENRICHMENT.md).

## 🔎 Optional: local threat context

AEGIS can exact-match observed IPs and derived URL/domain/hash artifacts against a local JSON feed. Matches remain external context and do not automatically change severity, create CVEs/MITRE mappings or attribute an actor.

```bash
mkdir -p threat-context
# place feed.json in ./threat-context
docker compose -f docker-compose.yml -f docker-compose.threat-context.yml up -d --build
```

See [Local threat context](docs/THREAT_CONTEXT.md) for the feed schema.

Both optional overlays can be enabled together:

```bash
docker compose \
  -f docker-compose.yml \
  -f docker-compose.geoip.yml \
  -f docker-compose.threat-context.yml \
  up -d --build
```

## 🛡️ Optional: Suricata ingestion

Set an independent `AEGIS_SURICATA_SENSOR_API_KEY` in `.env`. The included helper is a host-side Python utility: install the package first (`python -m pip install -e .`), then forward EVE JSON records:

```bash
export AEGIS_SURICATA_SENSOR_API_KEY="<suricata-secret-configured-in-.env>"
python scripts/send_suricata_event.py --file /var/log/suricata/eve.json --sensor suricata-01
```

Suricata alerts are stored as observed IDS telemetry. AEGIS does not invent MITRE or CVE mappings from a signature alone. TLS (JA3/JA3S/JA4) and HTTP (JA4H) fingerprint *values* that Suricata/Zeek compute are preserved as observed evidence — AEGIS never computes those proprietary fingerprints itself (see [`docs/NETWORK_EVIDENCE.md`](docs/NETWORK_EVIDENCE.md)).

## 🧭 Console pages for beginners

- **Test & demo** — three tabs: a real local test (`POST /api/v1/lab/test` sends 8 real requests to the web decoy set in `AEGIS_LAB_TEST_URL`), simulation, and a one-click demo scenario.
- **Credentials & configuration** — shows how access is configured (never the keys themselves) and lets you set the lab map positions live (`PUT /api/v1/settings/lab-geo`); keys are read/rotated from the terminal.
- **Command guide** — searchable list of every UI and terminal command (EN/IT): [docs/COMMANDS.md](docs/COMMANDS.md) · [docs/COMANDI.md](docs/COMANDI.md). Start/stop/restart, update, audit and install stay terminal-only; real capture is started from the Dashboard (see below).

## 🎛️ Data & control (web console)

The **Data & control** view (left menu) lets an operator manage the dataset without a terminal:

| Control | What it does |
|---|---|
| **Dashboard control bar** (Pause · Start ingestion · real-capture state and button · data scope · filters) | Always visible on the dashboard. *Pause* stops acceptance of sensor events (`503 ingest_paused`; heartbeats still accepted) and the synthetic stream; *Start ingestion* resumes. The badge and button next to them show whether the decoys are exposed and start/stop real capture (below). Wiping data is done in this view (*Reset*, below), after a confirmation and with an automatic safety backup. Decoy containers keep running — stop them with `./aegisctl stop`; the console never touches `docker.sock`. |
| **Export** | Downloads a consistent SQLite snapshot (`.sqlite`) with its SHA-256. Treat it as sensitive: it contains captured attacker data. |
| **Import** | Validates an archive first (**Check only** = dry run: format, schema, integrity, hash chain), then restores it after you type `RESTORE`. A safety copy of the current database is saved in `pre-restore` (backup directory) before replacing anything. |
| **Reset** | Deletes events, sessions, alerts and cases. Type `RESET` to confirm; an automatic backup is saved in `pre-reset` unless you untick it. The operator audit log, detection suppressions and the sensor replay ledger are kept. |

The same operations are available over the API (`/api/v1/data/status|ingest|export|import|reset`, operator key required).

**Real capture from the console.** With an authenticated operator session and the host agent online, select *Start real capture* in the Dashboard. The agent runs the same guarded workflow as `./aegisctl live enable`: it checks the `.env` and Compose configuration, Docker services and collector/API, sensor health, console isolation, port conflicts and the egress guard. Notices such as missing early sensor heartbeats are distinguished from blocking errors. Progress, warnings and the final diagnostic result are displayed in the dashboard. No second manual start command is needed after the explicit exposure authorization. A blocking failure prevents activation; if final verification fails, the workflow rolls back (stopping the stack if a safe rollback cannot be completed).

The decoys move from laboratory ports to standard ports 22/80/21/23/25 only where free and still at their defaults; *Stop real capture* restores local-only exposure and previously used ports. Pausing event ingestion is not the same as stopping real exposure. While exposed, `AEGIS_SENSOR_RESTART_POLICY=no` prevents decoy containers from automatically restarting after a crash or Docker/host reboot; disabling live mode restores local binding and `unless-stopped`. The host agent restores local mode when restarted, cancels pending requests instead of replaying them, and checks the IPv4/IPv6 egress guard periodically; loss of this guard triggers a return to local mode. After an interruption or restart, check the runtime status before deliberately reactivating. `start`, `restart`, `update` and key rotation with Docker active require local-only configuration. Do not edit the restart policy to re-enable live exposure. The console remains unprivileged; it sends one of three fixed actions — *check*, *enable*, *disable* — to the host agent, without a Docker socket, shell access or firewall privileges in the web container. Actions are logged in the operator audit. The agent runs as root: the administrator who can modify the installed checkout and its scripts must be trusted at the same privilege level. Do not share write access to this directory. `./install.sh` installs the agent on supported Linux systems with systemd unless `--no-control-agent` is specified; install it manually with `sudo ./aegisctl control-agent install`, check `./aegisctl control-agent status`, or remove it with `sudo ./aegisctl control-agent remove` after stopping real exposure. On unsupported platforms use the console for local tests, not Internet-facing capture.

Preflight verifies safeguards on the host. It cannot certify network isolation or determine whether the provider firewall, router or upstream NAT permits incoming traffic. Keep the console private and separately verify the isolation and network policy described in [Deployment](docs/DEPLOYMENT.md). If a check fails, follow its diagnostic, run `./aegisctl doctor` and `./aegisctl live check` if needed, then retry only after correcting it. Real capture here means decoy telemetry, not a network-wide packet capture or port scanner; optional PCAP is a separate configuration.

After pulling a new version run `./aegisctl update` so the image is rebuilt with the new code.

## 🚀 Deployment guide (VPS / OVH / Ubuntu 22.04–26.04)

1. **Install**: `git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS && ./install.sh` (add `--install-docker` if Docker is missing). The installer generates all keys; show the operator key with `./aegisctl key`.
2. **Keep the console private**: it listens on `127.0.0.1:8600`. From your PC use an SSH tunnel: `ssh -L 8600:127.0.0.1:8600 user@server`, then open `http://127.0.0.1:8600`. For authorized remote access prefer the tunnel; a private restricted TLS proxy is documented in `deploy/nginx.conf.example`.
3. **Expose the decoys only when ready**: click **Start real capture** in the Dashboard, or run `./aegisctl live check` (verifies the safeguards: egress guard, private console) then `./aegisctl live enable`. Use provider/network firewall restrictions and the isolation runbook; Docker-published ports are not reliably blocked by `ufw` alone. Never expose the console port.
4. **Real geolocation**: `./aegisctl geoip install-dbip` (or `geoip use PATH...` with your own MaxMind/DB-IP files). Captured public source IPs with stored location enrichment can then appear on the map; `AEGIS_LAB_GEO` is only for private test IPs.
5. **Verify**: `./aegisctl doctor`, `./aegisctl test` (real telemetry from the local web decoy), `./aegisctl ips` (real source IPs seen).
6. **Back up and update**: stop live exposure first; `./aegisctl backup`; `./aegisctl update` (if it reports local changes, inspect `git status` and save or deliberately revert them first); `./aegisctl restart` applies `.env` changes.
7. **Audit**: `./aegisctl audit --bootstrap` (add `--bootstrap-browser` to install Playwright for the browser stage). From a Mac: `scripts/aegis_remote_audit_macos.sh`. Evidence goes to `--evidence-dir`; see [docs/QA.md](docs/QA.md).

Command cheat-sheet: `start|stop|restart [svc]`, `status`, `logs [svc]`, `doctor`, `key`, `rotate-keys`, `env-check|env-fix`, `ports --remap`, `test [--watch s]`, `ips`, `login`, `sim load|remove|status`, `backup`, `update`, `live`, `control-agent`, `geoip`, `audit`. Language: `--lang it|en`.

> Honest limits: sensor protocols are covered end to end with real processes (`tests/test_sensors_e2e.py`) and a 15-minute soak on a 4-core sandbox showed flat file descriptors and a memory plateau, but the following are still open: real packet capture and the Suricata binary, a soak of at least 1 hour on the Docker image, signing of the image and SBOM (CI already scans the image with Trivy and builds a CycloneDX SBOM), real-host verification of the one-click real capture and of the bait, manual screen-reader/zoom review, and PostgreSQL as a production store (it is a tested storage contract only, ADR 0002). The release is not declared production-ready; validate it in your isolated environment before exposure.

## ⚙️ Operations

View collector logs:

```bash
docker compose logs -f collector
```

Restart the collector:

```bash
docker compose restart collector
```

Create an online SQLite backup:

```bash
docker compose --profile ops run --rm backup
```

Stop the live exposure from the dashboard or with `./aegisctl live disable` before stopping the stack (keeps the database volume). For permanent uninstall, remove the optional control agent while Docker is still available:

```bash
# Only for permanent uninstall on supported Linux, if installed:
# sudo ./aegisctl control-agent remove
docker compose down
```

Delete containers **and all persistent AEGIS data** (only after disabling live exposure and removing the optional host agent):

```bash
docker compose down -v
```

> ⚠️ `docker compose down -v` permanently removes the `aegis-data` volume. Export or back up anything you need first.

For operational details, readiness, retention, keys and TLS guidance see [Operations](docs/OPERATIONS.md).

## 🧪 Local development

```bash
python -m pip install -e ".[dev]"
pytest -q
AEGIS_DATABASE_PATH=./data/aegis.db \
AEGIS_OPERATOR_API_KEY="replace-with-a-long-random-secret" \
flask --app aegis_nexus.app run --host 127.0.0.1 --port 8600
```

The complete Docker deployment is recommended when testing the decoys because it applies the network separation and container hardening defined by the project.

## 📦 Repository structure

```text
AEGIS-NEXUS/
├── docker-compose.yml                  default hardened stack
├── docker-compose.geoip.yml            optional local GeoIP/ASN mount
├── docker-compose.threat-context.yml   optional local threat-feed mount
├── docker-compose.pcap.yml             optional dedicated PCAP capture sidecars
├── deploy/                             reverse-proxy example
├── install.sh · aegisctl               installer and day-to-day command line
├── docs/                               security, privacy, operations and investigation docs
├── scripts/                            live mode, control agent, backup, Suricata forwarding, utilities
├── src/aegis_nexus/
│   ├── app.py                          collector API and SOC console
│   ├── store.py                        SQLite persistence, analytics and cases
│   ├── model.py                        hostile-input normalization
│   ├── correlation.py                  session correlation
│   ├── derivation.py                   deterministic artifact extraction
│   ├── enrichment.py                   local GeoIP/ASN
│   ├── threat_context.py               local exact-match threat context
│   ├── reporting.py                    safe investigation reports
│   ├── sensors/                        SSH, web, FTP/Telnet, SMTP, Redis, MySQL, SMB decoys
│   ├── honeytokens.py · honeyfiles.py  bait credential and bait files
│   ├── api_live.py · control_queue.py  one-click real capture (console side)
│   ├── static/                         dashboard JS, i18n and CSS
│   └── templates/                      SOC console template
└── tests/                              regression and security tests
```

## 🔒 Security, privacy and attribution

Honeypot telemetry can contain IP addresses, credentials and attacker-controlled payloads. Define a lawful purpose and retention period, protect operator access and do not publish captured personal or secret data.

GeoIP, ASN and threat-context matches describe infrastructure or external context. VPNs, proxies, NAT gateways, hosting providers and compromised systems can obscure the real origin. AEGIS-NEXUS does not automatically identify a person, threat actor, malware family or campaign.

Internet-facing deployments should use a dedicated VM/VLAN, deny routes to production networks, restrict sensor egress at the host/network firewall and use TLS for remote operator access.

Read [Security](SECURITY.md), [Threat model](docs/THREAT_MODEL.md), [Privacy & retention](docs/PRIVACY.md) and [Sensor isolation](docs/SENSOR_ISOLATION.md) before exposing decoys to the Internet.

## 📄 Licence & responsible use

Released under the [GNU GPL-3.0 License](LICENSE). Use AEGIS-NEXUS only on infrastructure you own or are explicitly authorized to monitor. Do not use it to counter-attack, access third-party systems or publish captured credentials/personal data.

---

<p align="center">
  <sub>Made with 🛡️ by <a href="https://github.com/chiaraberti13">chiaraberti13</a> · © 2026 Chiara Berti</sub>
</p>

---

## Community and collaboration

- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security reports](SECURITY.md)
- [Accessibility and verification limits](ACCESSIBILITY.md)
- [Report a problem or propose an improvement](https://github.com/chiaraberti13/AEGIS-NEXUS/issues/new/choose)
- [Project license](LICENSE)
