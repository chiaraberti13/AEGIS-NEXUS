# Deployment: local lab, separate machine, public VPS

[Italiano](#italiano) · English below

## English

AEGIS-NEXUS is a honeypot: its decoys are *meant* to be attacked. Deploy it on infrastructure you own and
that holds nothing else of value.

### 1. Start it (all scenarios)

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS
./install.sh            # keys, .env, build, start, health checks
./aegisctl status       # services + console
./aegisctl login        # open or display a private one-time sign-in link
./aegisctl test         # REAL test telemetry through the web decoy
```

Out of the box everything listens on `127.0.0.1` only: it works, and nobody else can reach it.

### 2. Choosing where to run it

| Scenario | When | Exposure |
|---|---|---|
| Local lab (laptop/VM) | learning, demos, detections | loopback only (default) |
| **Separate Ubuntu machine on a separate network** | home/office lab with real network traffic | forward only chosen ports from the router/firewall; VLAN with no route to your LAN |
| Public VPS / dedicated server (e.g. OVH) | real Internet attack data | guarded live activation + provider firewall + egress guard |

A separate machine on a separate network is the safest choice for a first real exposure.

### 3. Checklist before exposing anything

1. **Dedicated host.** Nothing else on it: no personal data, no other services, no credentials, no SSH keys you use elsewhere. Make a snapshot so you can wipe and restore.
2. **Network isolation (separate machine).** Put it in its own VLAN/guest network. Firewall rules: *machine → your LAN: deny*; *Internet → chosen decoy ports: allow (port forward)*; *your admin PC → machine SSH: allow*. A compromised decoy must not be able to reach your other devices. On a Mac VM (Apple Virtualization) use a bridged interface on the isolated network, not shared access to your LAN.
3. **Administration.** Reach the console through an SSH tunnel, never by publishing it:
   `ssh -L 8600:127.0.0.1:8600 user@server` then open `http://127.0.0.1:8600`. Never put port 8600 on the Internet.
4. **Your real SSH.** The SSH decoy listens on 2222 while you work locally and does not touch your real `sshd` on port 22. When you go live (`./aegisctl live enable` or *Start real capture*) the decoys move to the standard ports 22/80/21/23/25 **only if those are free**: with your real `sshd` on 22 the SSH decoy stays on 2222 (forward external 22 → 2222 on the provider firewall/router). Do **not** remap the decoy to port 22 until your real `sshd` has been moved to another port, uses key-only authentication, and you have confirmed you can log in on the new port in a second session (otherwise you lock yourself out).
5. **Expose deliberately.** Use the authenticated Dashboard and its *Start real capture* control on a supported Linux host with the agent online, or run `./aegisctl live check` then `./aegisctl live enable`. Both run host preflight and require the egress guard before exposing decoys; failures block activation or trigger rollback. Restrict exposure at the network/provider firewall and never bypass preflight by editing the bind address manually.
6. **Docker bypasses `ufw`.** Published container ports are opened by Docker in the `DOCKER` iptables chain regardless of `ufw allow/deny`. Enforce what is reachable with the **provider's network firewall** (or `DOCKER-USER` rules) and publish only the ports you want.
7. **Outbound traffic.** Enable the egress guard on the host so a compromised decoy cannot attack others from your IP: `make egress-validate` then `make egress-guard` (root, explicit; see [SENSOR_ISOLATION.md](SENSOR_ISOLATION.md)).
8. **Provider rules and law.** Check your provider's acceptable-use policy for honeypots before deploying. Source IPs are personal data: read [PRIVACY.md](PRIVACY.md), set retention (`AEGIS_RETENTION_DAYS`) and do not publish raw data. Never "hack back".
9. **Maintenance.** Return to local-only mode before `./aegisctl update`, `./aegisctl backup`, keep the OS patched, watch disk space (`./aegisctl doctor`).
10. **Keys.** `.env` holds all secrets (mode 600). Back it up separately; rotate with `./aegisctl rotate-keys`.

### 4. Is it working?

`./aegisctl doctor` checks Docker, `.env`, ports, containers (Restarting/Exited/Unhealthy), console reachability and your login. Real attacks appear after the decoys are exposed; until then use `./aegisctl test` (real telemetry from your own machine) or `./aegisctl demo` (clearly labelled *simulation* data, shown with the “Simulation data” toggle).

### 5. Runbook: an empty VPS (e.g. OVH) for real attacks

Not exercised on a real OVH server in this repository's test environment: follow it step by step and keep the provider's rescue/KVM console available as your way back in.

1. **Create the server** (Ubuntu LTS/current) with an SSH key, nothing else installed. Take a snapshot.
2. **Admin user and updates:** `adduser admin && usermod -aG sudo admin`, copy your key to it, then `sudo apt update && sudo apt full-upgrade -y`. Log in as `admin` from now on.
3. **Harden your real SSH (key-only):** in `/etc/ssh/sshd_config.d/10-hardening.conf` set `PasswordAuthentication no` and `PermitRootLogin no`; check with `sudo sshd -t`, reload, and confirm a **second** session can log in before closing the first.
4. **Provider firewall first** (OVH control panel / network firewall, or your provider's equivalent): allow your real SSH port **only from your own IP**; later allow the decoy ports from anywhere; deny everything else. Do this before step 8. `ufw` is not enough: Docker bypasses it.
5. **Install:** `sudo apt install -y git && git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS && ./install.sh --install-docker`. Re-login if the installer asked you to (docker group).
6. **Check:** `./aegisctl live check` (must report no blocking problem).
7. **Optional, more attacks on the classic port:** move your real SSH to e.g. 2200 (on Ubuntu with socket activation: a drop-in `/etc/systemd/system/ssh.socket.d/override.conf` with an empty `ListenStream=` line followed by `ListenStream=2200`, then `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`; open 2200 in the provider firewall for your IP; **verify a new login on 2200 before closing the old session**). Only then use `--ssh-22`.
8. **Go live:** `./aegisctl live enable` (add `--ssh-22` if you did step 7). Open the printed ports on the provider firewall.
9. **Console via tunnel:** `ssh -L 8600:127.0.0.1:8600 admin@SERVER` (add `-p 2200` if moved).
10. **Context and care:** `./aegisctl geoip install-dbip --accept-license`, `./aegisctl backup` weekly, set `AEGIS_RETENTION_DAYS`, read the provider's acceptable-use policy.

Then follow the [Study guide](STUDY_GUIDE.md). To stop: `./aegisctl live disable && ./aegisctl stop`, then destroy the server.

## Italiano

AEGIS-NEXUS è un honeypot: i decoy sono fatti per essere attaccati. Installalo solo su infrastrutture tue e che non contengano altro di valore.

### 1. Avvio (tutti gli scenari)

```bash
git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS
./install.sh            # chiavi, .env, build, avvio, controlli
./aegisctl status       # servizi + console
./aegisctl login        # apre o mostra il link monouso riservato
./aegisctl test         # telemetria REALE di prova tramite il decoy web
```

Di default tutto ascolta solo su `127.0.0.1`: funziona e nessun altro può raggiungerlo.

### 2. Dove installarlo

| Scenario | Quando | Esposizione |
|---|---|---|
| Laboratorio locale (portatile/VM) | studio, demo, detection | solo loopback (default) |
| **Macchina Ubuntu separata su rete separata** | laboratorio casa/ufficio con traffico di rete reale | inoltra solo le porte scelte dal router/firewall; VLAN senza rotta verso la tua LAN |
| VPS/server pubblico (es. OVH) | dati di attacco reali da Internet | attivazione live protetta + firewall del provider + egress guard |

Per una prima esposizione reale la macchina separata su rete separata è la scelta più sicura.

### 3. Checklist prima di esporre qualcosa

1. **Host dedicato.** Niente altro: nessun dato personale, altri servizi, credenziali o chiavi SSH usate altrove. Fai uno snapshot per poter ripristinare.
2. **Isolamento di rete (macchina separata).** VLAN o rete ospiti dedicata. Regole: *macchina → tua LAN: nega*; *Internet → porte decoy scelte: consenti (port forward)*; *tuo PC di amministrazione → SSH della macchina: consenti*. Un decoy compromesso non deve raggiungere gli altri tuoi dispositivi. Su una VM Mac (Apple Virtualization) usa un’interfaccia bridged sulla rete isolata, non l’accesso condiviso alla tua LAN.
3. **Amministrazione.** Raggiungi la console con un tunnel SSH, mai pubblicandola:
   `ssh -L 8600:127.0.0.1:8600 utente@server` e apri `http://127.0.0.1:8600`. Non esporre mai la porta 8600 su Internet.
4. **Il tuo SSH reale.** In locale il decoy SSH ascolta sulla 2222 e non tocca il vero `sshd` sulla 22. Quando vai live (`./aegisctl live enable` o *Avvia cattura reale*) i decoy passano alle porte standard 22/80/21/23/25 **solo se sono libere**: con il vero `sshd` sulla 22 il decoy SSH resta sulla 2222 (inoltra la 22 esterna → 2222 su firewall del provider/router). **Non** rimappare il decoy sulla 22 finché il vero `sshd` non è spostato su un’altra porta, con sola autenticazione a chiave, e hai verificato l’accesso sulla nuova porta da una seconda sessione (altrimenti resti chiusa fuori).
5. **Esponi in modo consapevole.** Usa la Dashboard autenticata e il pulsante *Avvia cattura reale* su un host Linux supportato con agente online, oppure esegui `./aegisctl live check` e poi `./aegisctl live enable`. Entrambi eseguono i controlli sull’host e richiedono l’egress guard prima di esporre i decoy; gli errori bloccano l’attivazione o avviano il rollback. Limita l’esposizione al firewall di rete/provider e non aggirare i controlli modificando manualmente l’indirizzo di bind.
6. **Docker aggira `ufw`.** Le porte pubblicate dai container sono aperte da Docker nella catena iptables `DOCKER` a prescindere da `ufw allow/deny`. Controlla cosa è raggiungibile con il **firewall di rete del provider** (o regole `DOCKER-USER`) e pubblica solo le porte volute.
7. **Traffico in uscita.** Attiva l’egress guard sull’host perché un decoy compromesso non attacchi altri dal tuo IP: `make egress-validate` poi `make egress-guard` (root, esplicito; vedi [SENSOR_ISOLATION.md](SENSOR_ISOLATION.md)).
8. **Regole del provider e legge.** Verifica la policy d’uso accettabile del provider per gli honeypot prima di installare. Gli IP sorgente sono dati personali: leggi [PRIVACY.md](PRIVACY.md), imposta la retention (`AEGIS_RETENTION_DAYS`) e non pubblicare dati grezzi. Mai “hack back”.
9. **Manutenzione.** Torna in modalità solo locale prima di `./aegisctl update`, `./aegisctl backup`, sistema aggiornato, controlla il disco (`./aegisctl doctor`).
10. **Chiavi.** `.env` contiene tutti i segreti (permessi 600). Salvalo a parte; ruota con `./aegisctl rotate-keys`.

### 4. Funziona?

`./aegisctl doctor` verifica Docker, `.env`, porte, container (Restarting/Exited/Unhealthy), raggiungibilità della console e il tuo accesso. Gli attacchi reali compaiono dopo l’esposizione dei decoy; prima usa `./aegisctl test` (telemetria reale dalla tua macchina) o `./aegisctl demo` (dati di *simulazione* etichettati, visibili con l’opzione «Dati di simulazione»).

### 5. Runbook: VPS vuoto (es. OVH) per attacchi reali

Non provato su un vero server OVH nell'ambiente di test di questo repository: seguilo passo passo e tieni sempre a portata la console di rescue/KVM del provider come via di rientro.

1. **Crea il server** (Ubuntu LTS/attuale) con chiave SSH, senza altro installato. Fai uno snapshot.
2. **Utente amministratore e aggiornamenti:** `adduser admin && usermod -aG sudo admin`, copia la tua chiave, poi `sudo apt update && sudo apt full-upgrade -y`. D'ora in poi entra come `admin`.
3. **Rafforza il tuo vero SSH (solo chiavi):** in `/etc/ssh/sshd_config.d/10-hardening.conf` imposta `PasswordAuthentication no` e `PermitRootLogin no`; verifica con `sudo sshd -t`, ricarica e controlla che una **seconda** sessione riesca a entrare prima di chiudere la prima.
4. **Prima il firewall del provider** (pannello OVH / network firewall, o equivalente): consenti la porta del tuo vero SSH **solo dal tuo IP**; più avanti le porte dei decoy da ovunque; nega il resto. Fallo prima del passo 8. `ufw` non basta: Docker lo aggira.
5. **Installa:** `sudo apt install -y git && git clone https://github.com/chiaraberti13/AEGIS-NEXUS.git && cd AEGIS-NEXUS && ./install.sh --install-docker`. Rientra se l'installer lo chiede (gruppo docker).
6. **Controlla:** `./aegisctl live check` (nessun problema bloccante).
7. **Opzionale, più attacchi sulla porta classica:** sposta il tuo vero SSH, ad esempio sulla 2200 (su Ubuntu con socket activation: drop-in `/etc/systemd/system/ssh.socket.d/override.conf` con una riga `ListenStream=` vuota seguita da `ListenStream=2200`, poi `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`; apri la 2200 sul firewall del provider per il tuo IP; **verifica un nuovo login sulla 2200 prima di chiudere la vecchia sessione**). Solo dopo usa `--ssh-22`.
8. **Vai live:** `./aegisctl live enable` (con `--ssh-22` se hai fatto il passo 7). Apri sul firewall del provider le porte stampate.
9. **Console via tunnel:** `ssh -L 8600:127.0.0.1:8600 admin@SERVER` (aggiungi `-p 2200` se spostato).
10. **Contesto e manutenzione:** `./aegisctl geoip install-dbip --accept-license`, `./aegisctl backup` ogni settimana, imposta `AEGIS_RETENTION_DAYS`, leggi le condizioni d'uso del provider.

Poi segui la [Guida allo studio](STUDY_GUIDE.md). Per fermare: `./aegisctl live disable && ./aegisctl stop`, poi distruggi il server.

