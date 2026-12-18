# AEGIS-NEXUS — Command reference

Generated from `src/aegis_nexus/static/commands.json` (same source as the in-console “Command guide”). Do not edit by hand: `python3 scripts/gen_commands_doc.py`.

Terminal commands run inside the project folder (`cd ~/AEGIS-NEXUS`). Where it says “Console” the same operation is available in the web console.

## Start, status and sign-in

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `./aegisctl start` | **Start the app.** Starts (or recreates) all services. | After a machine reboot or after ./aegisctl stop. |  Stop live exposure before starting or restarting. |
| Terminal | `./aegisctl stop` | **Stop the app.** Stops and removes the containers; data and keys are kept. | Maintenance or shutdown. Stopping everything also stops the console: to pause only collection use “Pause” on the dashboard. |  |
| Terminal | `./aegisctl restart` | **Restart and apply .env.** Reconciles services and applies .env changes (uses docker compose up -d). | After editing .env. It may not restart unchanged containers. For one service: ./aegisctl restart collector. |  Stop live exposure before starting or restarting. |
| Console | Page «Dashboard» | **Pause / resume collection.** The “Pause” and “Start ingestion” buttons on the dashboard stop or resume accepting sensor events. | When you want to freeze the numbers without shutting anything down. While paused sensors get a temporary 503 and incoming events are NOT stored. |  |
| Both | `./aegisctl status`<br>Page «Status» | **Service status.** Shows services, console and sensors. In the console: the Status page. | For a quick check. |  |
| Terminal | `./aegisctl login` | **Open the console without typing the key.** Creates a one-time code (15 minutes) and opens the signed-in browser when available. On a headless interactive terminal it displays the link; --no-open explicitly displays it. | When you do not want to copy the key. On a remote server open an SSH tunnel first. | Do not share the generated address. |

## Credentials and configuration

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `./aegisctl key` | **Show the operator key.** Shows AEGIS_OPERATOR_API_KEY, the value of the “Operator access” field. | If you do not use ./aegisctl login. Non-interactive output needs --raw. | It is a secret: do not share it. It is not your OS password. |
| Terminal | `./aegisctl rotate-keys operator` | **Rotate keys.** Regenerates the operator key (or sensors / all) with a .env backup. | If you suspect a key leaked. Then ./aegisctl restart. | The previous operator key stays valid until you remove it from .env. |
| Terminal | `./aegisctl env-check` | **Check .env.** Validates the .env file before starting. | After editing it by hand. |  |
| Terminal | `./aegisctl env-fix` | **Repair .env.** Backs up, generates missing keys and fixes invalid JSON. | If the app does not start because of .env. |  |
| Terminal | `./aegisctl ports --remap` | **Check or reassign ports.** Checks ports; with --remap assigns free ones (only changes AEGIS_*_PORT). | “address already in use” error. |  |
| Console | Page «Credentials & configuration» | **Lab locations on the map.** In “Credentials & configuration” you declare where your private test IPs are (same as AEGIS_LAB_GEO). Applied immediately. | To see local test traffic on the map. | These are positions you declare, not GeoIP. |

## Tests, simulation and demo

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Both | `./aegisctl test`<br>Page «Tests & demo» | **Local real test.** Sends real requests to the local web decoy. In the console: “Tests & demo → Local real test”. | To verify the sensor → collector → console chain. | The events are real; with ingestion paused they are rejected. |
| Terminal | `./aegisctl test --watch 5` | **Continuous real test.** Generates traffic every N seconds until Ctrl-C. In the console: “Start continuous test” and “Stop test”. | To watch the map and counters move. |  |
| Both | `./aegisctl ips`<br>Page «Tests & demo» | **Who contacted the decoys.** Summarises source IPs of the last 500 real events. In the console: the table in “Tests & demo”. | To see whether an IP will be placed on the map. |  |
| Both | `./aegisctl sim load --state incident`<br>Page «Tests & demo» | **Load a simulation.** Loads labelled synthetic data. States: quiet, normal, busy, incident. In the console: “Tests & demo → Simulation”. | To try dashboards and rules without real attacks. | Replaces the previous simulation. It is not real telemetry. |
| Both | `./aegisctl sim live --interval 5`<br>Page «Tests & demo» | **Continuous simulation.** Adds new synthetic events every N seconds. In the console: “Start live simulation” and “Stop live simulation”. | For a live demo. |  |
| Both | `./aegisctl sim remove`<br>Page «Tests & demo» | **Remove the simulation.** Removes only simulated data; real telemetry stays. | When the demo is over. |  |
| Both | `./aegisctl demo`<br>Page «Tests & demo» | **Demo.** Loads the incident scenario and shows simulated data. In the console: “Tests & demo → Start the demo”. | To present the product. |  |
| Console | Page «Dashboard» | **Choose which data to see.** The “Data shown” selector on the dashboard: real only, real + simulated, simulated only. | To avoid mixing test and working data. |  |

## Data and backups

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Console | Page «Data & control» | **Export data.** “Data & control → Download archive” creates a consistent SQLite snapshot with SHA-256. | Before updating, migrating or resetting. | It holds sensitive evidence: protect it like the database. |
| Console | Page «Data & control» | **Import saved data.** “Data & control → Import”: first “Verify file”, then restore by typing the confirmation word. | To restore an exported archive. | Replaces ALL current data; a safety backup is created. |
| Console | Page «Data & control» | **Reset everything.** “Data & control → Reset all data” deletes events, sessions, alerts and cases. | To start over. | Irreversible (a safety backup exists). The operator log and keys stay. |
| Terminal | `./aegisctl backup` | **Database backup.** Creates an online backup of the database in the data volume. | Before an update. |  |

## Diagnostics and logs

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `./aegisctl doctor` | **Full diagnosis.** Checks Docker, .env, ports, containers, console and credentials and suggests fixes. | When something does not work: the first command to run. |  |
| Terminal | `./aegisctl logs collector` | **Read the logs.** Follows logs in real time with secrets masked. Services: collector, ssh-decoy, web-decoy, legacy-decoy, smtp-decoy, redis-decoy, mysql-decoy, smb-decoy. | To understand an error. Ctrl-C exits without stopping the app. |  |
| Console | Page «Audit» | **Operator log.** The Audit page lists actions performed from the console (export, reset, pause, …). | To know who did what. |  |

## LIVE mode (real attacks)

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Both | `./aegisctl live check`<br>Page «Dashboard» | **Pre-exposure check.** Checks configuration, services, API, sensors, egress guard, private console and ports. | Before live enable in the terminal; the dashboard runs these checks automatically. |  |
| Both | `./aegisctl live enable`<br>Page «Dashboard» | **Enable LIVE (real decoy telemetry).** Runs the preflight, installs the egress guard and activates exposure only if mandatory checks pass. --yes skips prompts; --ssh-22 requires port 22 to be available. | Only on an isolated, protected machine. | With --ssh-22 first move the real admin SSH and verify access. |
| Terminal | `./aegisctl live status` | **LIVE status.** Shows ports, listen addresses, egress guard state and actual container bind. | To know what is exposed. |  |
| Both | `./aegisctl live disable`<br>Page «Dashboard» | **Disable LIVE.** Closes public sensor exposure and restores local restart policy. | When the study is over. | Do not remove the egress guard while sensors are exposed. |
| Terminal | `sudo ./aegisctl control-agent install` | **Enable “Start real capture” in the console.** Installs a small host agent (systemd) that runs only three fixed actions — check, start, back to local — requested by the console. Remove: control-agent remove; status: control-agent status. | install.sh normally installs it on Linux with systemd (unless --no-control-agent); use for manual installation or reinstall. | The agent runs as root: the console can trigger nothing but those three actions, with the same safeguards as ./aegisctl live. The project directory must be writable only by trusted administrators. |

## GeoIP, ASN and map

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Both | `./aegisctl geoip status`<br>Page «Status» | **GeoIP/ASN status.** Checks the geographic databases. In the console: the Status page and the map. | If the map shows no points. |  |
| Terminal | `./aegisctl geoip install-dbip` | **Install GeoIP (DB-IP).** Downloads the DB-IP databases (--accept-license accepts the licence). | To place public IPs on the map. | Only events captured after activation are enriched; private IPs are not geolocated. |
| Terminal | `./aegisctl geoip use City.mmdb ASN.mmdb` | **Use your own GeoIP databases.** Imports local .mmdb files (City and optionally ASN). | If you already have MaxMind or DB-IP. |  |

## Updates and quality (terminal only)

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `./aegisctl update` | **Update from GitHub.** Runs git pull --ff-only and rebuilds the image, keeping data. | To get new versions; if there are local changes, inspect git status and save or deliberately revert them. | Stop live exposure before updating. |
| Terminal | `./aegisctl audit --bootstrap` | **Full QA audit.** Tests, simulation, API and browser with a report. Options: --bootstrap-browser, --skip-browser, --skip-tests, --report, --evidence-dir, --workdir. | Before a release or to verify an installation. |  |
| Terminal | `bash scripts/aegis_remote_audit_macos.sh ubuntu@IP --out ~/Downloads/AEGIS-audit.zip` | **Remote audit from macOS.** Runs the audit on the Ubuntu VM and downloads a ZIP to the Mac. Options: --dir, --out, --skip-browser. | To collect evidence from a VM. | Needs non-interactive SSH. |
| Terminal | `./aegisctl --lang it help` | **Terminal help.** Shows all commands in the chosen language (--lang it|en). Aliases: help, --help, -h. | To recall a command. |  |

## Installation

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `./install.sh --install-docker --lang it` | **Guided install.** Installs Docker if missing and starts AEGIS-NEXUS in local-only mode with real exposure off. Opens the signed-in console if a browser is available. | First installation. | --docker-group is root-equivalent on the host. |
| Terminal | `./install.sh --help` | **Installer options.** --install-docker, --docker-group, --yes (no prompts), --check (checks only), --no-start, --no-open, --sim / --no-sim, --demo, --geoip / --no-geoip, --no-control-agent, --show-key, --lang it|en, --verbose. The former --expose-sensors flag is rejected: use real capture after installation. | To customise the installation. | Installation does not activate real capture. --no-start prepares and validates configuration without starting services. |

## Development and security (Makefile)

| Where | Command / page | What it does | When to use | Caution |
|---|---|---|---|---|
| Terminal | `make test` | **Run the tests.** Runs the pytest suite. | For developers and verifiers. |  |
| Terminal | `make lint` | **Lint.** Ruff over the code. | For developers and verifiers. |  |
| Terminal | `make sast` | **Static security analysis.** Bandit. | For developers and verifiers. |  |
| Terminal | `make audit` | **Dependency vulnerabilities.** pip-audit. | For developers and verifiers. |  |
| Terminal | `make sbom OUT=sbom.json` | **Generate the SBOM.** Software Bill of Materials. | For developers and verifiers. |  |
| Terminal | `make verify-restore BACKUP=/percorso/backup` | **Verify a backup.** Checks that a backup is restorable. | For developers and verifiers. |  |
| Terminal | `make egress-status` | **Egress guard status.** Shows the outbound-traffic protection rules (also egress-validate, egress-guard, egress-remove). | For developers and verifiers. |  |
| Terminal | `make run` | **Development run.** Starts Flask locally (also make install, make up, make down, make ps, make smoke, make logs, make backup, make typecheck, make pcap-smoke). | For developers and verifiers. |  |
