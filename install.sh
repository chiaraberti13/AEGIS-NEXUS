#!/usr/bin/env bash
# AEGIS-NEXUS installer: from a fresh checkout to a verified, running lab in one command.
#   ./install.sh            guided install (asks before anything privileged)
#   ./install.sh --yes      non-interactive (safe defaults, never changes group membership)
#   ./install.sh --check    read-only preflight: environment, .env and Compose validation
# Idempotent: re-running keeps your .env, keys and data volume. See README for details.
set -Eeuo pipefail

AEGIS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export AEGIS_ROOT
# shellcheck source=scripts/lib/common.sh
. "$AEGIS_ROOT/scripts/lib/common.sh"
# shellcheck source=scripts/lib/stack.sh
. "$AEGIS_ROOT/scripts/lib/stack.sh"
# shellcheck source=scripts/lib/preflight.sh
. "$AEGIS_ROOT/scripts/lib/preflight.sh"

CHECK_ONLY=0; NO_START=0; LOAD_DEMO=0; GEOIP=auto; SIM=no; NEED_RELOGIN=0; EXPOSE=0; SHOW_KEY=0; CONTROL_AGENT=1
trap 'err "$(T "Errore inatteso alla riga $LINENO. Dettagli in .aegis/install.log" "Unexpected error at line $LINENO. Details in .aegis/install.log")"' ERR

usage() {
  cat <<USAGE
$(T 'Uso' 'Usage'): ./install.sh [options]
  --geoip / --no-geoip  $(T 'scarica (o salta) i database GeoIP/ASN DB-IP Lite (CC BY 4.0) per la mappa; predefinito: li scarica, chiedendo conferma se interattivo (con --yes la licenza è accettata)' 'download (or skip) the DB-IP Lite GeoIP/ASN databases (CC BY 4.0) for the map; default: download, asking first when interactive (with --yes the licence is accepted)')
  -y, --yes             $(T 'non interattivo: accetta i default sicuri' 'non-interactive: accept safe defaults')
      --check           $(T 'solo verifiche, nessuna modifica' 'checks only, no changes')
      --no-start        $(T 'prepara .env e immagini ma non avvia' 'prepare .env and images but do not start')
      --install-docker  $(T 'consente a sudo/apt di installare Docker, Compose, buildx e avviare il servizio (Debian/Ubuntu)' 'allow sudo/apt to install Docker, Compose, buildx and start the service (Debian/Ubuntu)')
      --docker-group    $(T 'aggiunge l’utente al gruppo docker (≈ root sull’host)' 'add the user to the docker group (≈ root on the host)')
      --expose-sensors  $(T 'espone i decoy su tutte le interfacce IPv4 (scelta consapevole)' 'expose the decoys on all IPv4 interfaces (deliberate choice)')
      --sim             $(T 'carica anche la SIMULAZIONE sintetica etichettata (predefinito: NO, la console mostra solo telemetria reale/di test)' 'also load the labelled synthetic SIMULATION (default: NO, the console shows only real/test telemetry)')
      --demo            $(T 'carica lo scenario demo (dati di SIMULAZIONE)' 'load the demo scenario (SIMULATION data)')
      --no-control-agent $(T 'non installare l’agente sull’host (systemd, root) che permette alla console di avviare/fermare la cattura reale con un clic (predefinito: lo installa; la cattura NON parte mai da sola)' 'do not install the host agent (systemd, root) that lets the console start/stop real capture with one click (default: installed; capture NEVER starts by itself)')
      --show-key        $(T 'mostra la credenziale operatore a fine installazione' 'print the operator credential at the end')
      --lang it|en      $(T 'lingua dei messaggi' 'message language')
  -v, --verbose         $(T 'mostra l’output completo di build e avvio' 'show full build and start output')
  -h, --help
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1 ;;
    --check) CHECK_ONLY=1 ;;
    --no-start) NO_START=1 ;;
    --install-docker) ALLOW_INSTALL_DOCKER=1 ;;
    --docker-group) WANT_DOCKER_GROUP=1 ;;
    --expose-sensors) EXPOSE=1 ;;
    --demo) LOAD_DEMO=1 ;;
    --no-sim) SIM=no ;;
    --sim) SIM=yes ;;
    --geoip) GEOIP=yes ;;
    --no-geoip) GEOIP=no ;;
    --show-key) SHOW_KEY=1 ;;
    --control-agent) CONTROL_AGENT=1 ;;
    --no-control-agent) CONTROL_AGENT=0 ;;
    --lang) shift; LANG_UI="${1:-en}"; case "$LANG_UI" in it|en) ;; *) LANG_UI=en ;; esac ;;
    -v|--verbose) VERBOSE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) err "$(T "Opzione sconosciuta: $1" "Unknown option: $1")"; usage; exit 64 ;;
  esac
  shift
done

cd "$AEGIS_ROOT"
say "${C_BLD}AEGIS-NEXUS · $(T 'installazione guidata' 'guided installation')${C_OFF}"
say "${C_DIM}$(T 'Laboratorio honeypot/SOC: usalo solo su reti e sistemi che controlli.' 'Honeypot/SOC lab: use it only on networks and systems you control.')${C_OFF}"
[ "$CHECK_ONLY" = 1 ] || init_state_dir

check_platform
ensure_basic_tools
check_resources
if [ "$CHECK_ONLY" = 1 ]; then
  if command -v docker >/dev/null 2>&1 && docker_access; then ok "Docker $("${DOCKER[@]}" --version | cut -d, -f1 | cut -d' ' -f3)"; else warn "$(T 'Docker non pronto (--check non installa nulla)' 'Docker not ready (--check installs nothing)')"; fi
else
  ensure_docker
fi

# ── Configuration ───────────────────────────────────────────────────────────────
step "$(T 'Configurazione (.env)' 'Configuration (.env)')"
EXISTED=0; [ -f .env ] && EXISTED=1
if [ "$CHECK_ONLY" = 1 ]; then
  if [ "$EXISTED" = 1 ]; then env_tool validate || exit 1; else warn "$(T '.env assente: verrà creato con chiavi casuali all’installazione.' '.env missing: it will be created with random keys at install time.')"; fi
  exit 0
fi
env_tool init | sed 's/^/  • /'
if [ "$EXPOSE" = 1 ]; then
  warn "$(T 'Esposizione dei sensori su tutte le interfacce IPv4 richiesta (--expose-sensors).' 'Sensor exposure on all IPv4 interfaces requested (--expose-sensors).')"
  python3 - "$AEGIS_ROOT" <<'PY'
import sys; sys.path.insert(0, sys.argv[1] + "/scripts")
import aegis_env as e, pathlib
p = pathlib.Path(sys.argv[1]) / ".env"
p.write_text(e.set_var(p.read_text(), "AEGIS_SENSOR_BIND", "0.0.0.0")); p.chmod(0o600)
PY
fi
if [ "$EXISTED" = 1 ] && [ -z "$(env_value AEGIS_SENSOR_BIND)" ]; then
  info "$(T 'Nota: i decoy ora ascoltano solo su 127.0.0.1 per default. Per mantenere l’esposizione precedente imposta AEGIS_SENSOR_BIND=0.0.0.0 in .env.' 'Note: decoys now listen on 127.0.0.1 only by default. To keep a previous exposure set AEGIS_SENSOR_BIND=0.0.0.0 in .env.')"
fi
if ! env_tool validate | sed 's/^/  /'; then
  hint "$(T 'Correggi .env a mano oppure esegui ./aegisctl env-fix (backup automatico + riparazione sicura).' 'Fix .env by hand or run ./aegisctl env-fix (automatic backup + safe repair).')"
  DIE_CODE=40; die "$(T 'Configurazione non valida: avvio annullato prima di toccare i container.' 'Invalid configuration: aborted before touching any container.')"
fi
check_ports

step "$(T 'Verifica preventiva di Docker Compose' 'Compose pre-flight')"
if quiet dc config -q; then ok "$(T 'docker-compose.yml valido con la tua configurazione' 'docker-compose.yml valid with your configuration')"
else
  tail -n 5 "$LOG_FILE" | sed 's/^/      │ /' >&2
  DIE_CODE=41; die "$(T 'Compose rifiuta la configurazione (vedi sopra e .aegis/install.log).' 'Compose rejects the configuration (see above and .aegis/install.log).')"
fi
[ "$NO_START" = 1 ] && { ok "$(T 'Preparazione completata (--no-start).' 'Preparation complete (--no-start).')"; exit 0; }

# ── Build and start ─────────────────────────────────────────────────────────────
step "$(T 'Compilazione delle immagini (la prima volta richiede alcuni minuti)' 'Building images (the first run takes a few minutes)')"
if quiet dc build --quiet; then ok "$(T 'Immagini pronte' 'Images ready')"; else
  tail -n 12 "$LOG_FILE" | sed 's/^/      │ /' >&2
  DIE_CODE=50; die "$(T 'Build fallita (log completo: .aegis/install.log).' 'Build failed (full log: .aegis/install.log).')"
fi
step "$(T 'Avvio dei servizi' 'Starting services')"
quiet dc up -d --remove-orphans || { tail -n 12 "$LOG_FILE" | sed 's/^/      │ /' >&2; diagnose_stack; DIE_CODE=51; die "$(T 'Avvio fallito.' 'Start failed.')"; }
info "$(T 'Attendo che il collector sia pronto e che nessun servizio entri in loop di riavvio…' 'Waiting for the collector to be ready and for services to stay up…')"
if wait_stack 150; then ok "$(T 'Tutti i servizi sono attivi e stabili' 'All services are up and stable')"; stack_status | sed 's/^/ /'
else
  stack_status | sed 's/^/ /' >&2 || true
  diagnose_stack
  DIE_CODE=52; die "$(T 'La piattaforma non è operativa. Dopo la correzione: ./install.sh (conserva chiavi e dati). Stato: ./aegisctl doctor' 'The platform is not operational. After fixing: ./install.sh (keeps keys and data). Status: ./aegisctl doctor')"
fi

# ── Reachability ────────────────────────────────────────────────────────────────
step "$(T 'Raggiungibilità e sensori' 'Reachability and sensors')"
URL="$(console_url)"
[ "$(http_code "$URL/health")" = 200 ] && ok "$(T 'Collector raggiungibile' 'Collector reachable'): $URL/health → 200" || { diagnose_stack; console_path_diagnosis; DIE_CODE=53; die "$(T "La console non risponde su $URL." "The console does not answer on $URL.")"; }
[ "$(http_code "$URL/")" = 200 ] && ok "$(T 'Console web' 'Web console'): $URL/ → 200"
if operator_get /api/v1/operator/status 2>/dev/null | grep -q '"authenticated":[ ]*true'; then
  ok "$(T 'Credenziale operatore verificata (AEGIS_OPERATOR_API_KEY autentica sulla console)' 'Operator credential verified (AEGIS_OPERATOR_API_KEY authenticates on the console)')"
else
  warn "$(T 'Non riesco a verificare la credenziale operatore: controlla ./aegisctl doctor.' 'Could not verify the operator credential: check ./aegisctl doctor.')"
fi
SENSORS_JSON="$(operator_get /api/v1/sensors/health 2>/dev/null || true)"
N_SENSORS="$(printf '%s' "$SENSORS_JSON" | python3 -c 'import json,sys
try: print(len(json.load(sys.stdin).get("sensors", [])))
except Exception: print(0)' 2>/dev/null || echo 0)"
if [ "$N_SENSORS" -gt 0 ] 2>/dev/null; then ok "$(T "Sensori che hanno già contattato il collector: $N_SENSORS" "Sensors that already contacted the collector: $N_SENSORS")"
else info "$(T 'I decoy inviano il primo heartbeat entro ~1 minuto: controlla con ./aegisctl status.' 'Decoys send their first heartbeat within ~1 minute: check with ./aegisctl status.')"; fi

# ── GeoIP/ASN for the Attack Map (local, offline; non-blocking) ────────────────
if [ "$GEOIP" != no ] && [ ! -f "$AEGIS_ROOT/geoip/GeoLite2-City.mmdb" ]; then
  step "$(T 'GeoIP/ASN per la mappa (DB-IP Lite)' 'GeoIP/ASN for the map (DB-IP Lite)')"
  if [ "$GEOIP" = yes ] || [ "$ASSUME_YES" = 1 ] || confirm "Scarico ora i database GeoIP/ASN DB-IP Lite (CC BY 4.0, ~100 MB) per posizionare gli IP pubblici sulla mappa?" "Download the DB-IP Lite GeoIP/ASN databases now (CC BY 4.0, ~100 MB) so public IPs are placed on the map?" y; then
    LANG_UI="$LANG_UI" "$AEGIS_ROOT/scripts/aegis_geoip.sh" install-dbip --accept-license \
      || warn "$(T 'GeoIP non installato (non bloccante). Riprova: ./aegisctl geoip install-dbip' 'GeoIP not installed (non-blocking). Retry: ./aegisctl geoip install-dbip')"
  else
    info "$(T 'GeoIP saltato. Quando vuoi: ./aegisctl geoip install-dbip' 'GeoIP skipped. Whenever you want: ./aegisctl geoip install-dbip')"
  fi
fi

if [ "$SIM" = yes ] && [ "$LOAD_DEMO" != 1 ]; then
  step "$(T 'Simulazione (dati sintetici etichettati)' 'Simulation (labelled synthetic data)')"
  "$AEGIS_ROOT/aegisctl" --lang "$LANG_UI" sim load >/dev/null 2>&1 \
    && ok "$(T 'Simulazione caricata: nella console è già attiva «Dati di simulazione»; ./aegisctl sim live per eventi in tempo reale; ./aegisctl sim remove per toglierla.' 'Simulation loaded: “Simulation data” is on by default in the console; ./aegisctl sim live for real-time events; ./aegisctl sim remove to delete it.')" \
    || warn "$(T 'Simulazione non caricata (non bloccante): ./aegisctl sim load' 'Simulation not loaded (non-blocking): ./aegisctl sim load')"
fi
if [ "$LOAD_DEMO" = 1 ]; then "$AEGIS_ROOT/aegisctl" demo || warn "$(T 'Caricamento demo non riuscito (non bloccante).' 'Demo load failed (non-blocking).')"; fi

# ── Host control agent: lets the console start/stop real capture with ONE click ──
# Installed by default so the whole feature works out of the box. Nothing is exposed here: real capture starts only
# when the operator clicks "Start real capture" in the console (or runs `./aegisctl live enable`).
if [ "$NO_START" != 1 ] && [ "$CHECK_ONLY" != 1 ] && [ "$CONTROL_AGENT" = 1 ] && command -v systemctl >/dev/null 2>&1 \
   && ! systemctl is-active --quiet aegis-nexus-control.service 2>/dev/null; then
  step "$(T 'Agente di controllo sull’host (cattura reale con un clic)' 'Host control agent (one-click real capture)')"
  info "$(T 'Installo un agente systemd (root, solo 3 azioni fisse con i controlli di ./aegisctl live). La cattura reale NON parte da sola: la avvii tu dalla console.' 'Installing a systemd agent (root, only 3 fixed actions with the ./aegisctl live safeguards). Real capture does NOT start by itself: you start it from the console.')"
  # The egress guard that `live enable` installs needs iptables, which recent Ubuntu images may not ship.
  if ! command -v iptables >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
    run_priv apt-get install -y iptables >/dev/null 2>&1 \
      && ok "$(T 'iptables installato (serve all’egress guard)' 'iptables installed (needed by the egress guard)')" \
      || warn "$(T 'iptables non installato (non bloccante): sudo apt install iptables, altrimenti la cattura reale si rifiuta di partire.' 'iptables not installed (non-blocking): sudo apt install iptables, otherwise real capture refuses to start.')"
  fi
  ASSUME_YES=1 "$AEGIS_ROOT/aegisctl" --lang "$LANG_UI" control-agent install \
    || warn "$(T 'Agente non installato (non bloccante). Riprova: ./aegisctl control-agent install' 'Agent not installed (non-blocking). Retry: ./aegisctl control-agent install')"
fi

# ── Summary ─────────────────────────────────────────────────────────────────────
BIND="$(env_value AEGIS_SENSOR_BIND)"
say ""
say "${C_BLD}${C_GRN}✔ $(T 'AEGIS-NEXUS è operativo' 'AEGIS-NEXUS is up and running')${C_OFF}"
say ""
say "  ${C_BLD}1. $(T 'Apri la console' 'Open the console')${C_OFF}   $URL"
say "  ${C_BLD}2. $(T 'Accesso' 'Sign in')${C_OFF}   $(T 'senza digitare la chiave:' 'without typing the key:')  ${C_BLD}./aegisctl login${C_OFF}"
say "     $(T 'Oppure, nel campo «Accesso operatore»:' 'Or, in the “Operator access” field:')"
say "     $(T 'Incolla il valore di AEGIS_OPERATOR_API_KEY (NON la password di Ubuntu, NON le chiavi dei sensori, NON AEGIS_OPERATOR_KEYS).' 'Paste the value of AEGIS_OPERATOR_API_KEY (NOT your OS password, NOT the sensor keys, NOT AEGIS_OPERATOR_KEYS).')"
say "     $(T 'Mostrala in modo sicuro con:' 'Show it safely with:')  ${C_BLD}./aegisctl key${C_OFF}   $(T '(oppure ./aegisctl key --copy-hint)' '')"
say "  ${C_BLD}3. $(T 'Prima telemetria' 'First telemetry')${C_OFF}"
say "     ${C_BLD}./aegisctl test${C_OFF}   $(T 'telemetria REALE di prova: una richiesta al decoy web locale' 'REAL test telemetry: one request to the local web decoy')"
say "     ${C_DIM}$(T 'Mappa: gli IP privati (LAN/Docker/test locali) non sono geolocalizzabili e restano «non mappati»; i punti compaiono con IP pubblici reali, o per i tuoi test dichiarando la posizione del lab in .env (AEGIS_LAB_GEO=192.168.1.0/24=45.46,9.19,Lab); simulazione opzionale:' 'Map: private IPs (LAN/Docker/local tests) cannot be geolocated and stay “unmapped”; points appear with real public IPs, or for your own tests by declaring your lab position in .env (AEGIS_LAB_GEO=192.168.1.0/24=45.46,9.19,Lab); optional simulation:')${C_OFF}"
say "     ${C_BLD}./aegisctl sim load${C_OFF}   $(T 'scenario di SIMULAZIONE (attiva «Dati di simulazione» nella console)' 'SIMULATION scenario (turn on “Simulation data” in the console)')"
say ""
if [ "$BIND" = "" ] || [ "$BIND" = 127.0.0.1 ]; then
  say "  ${C_DIM}$(T 'Sicurezza: console e decoy ascoltano solo su 127.0.0.1 (nessuna esposizione esterna). Per esporre i decoy è una scelta esplicita: README → «Esporre i sensori».' 'Security: console and decoys listen on 127.0.0.1 only (no external exposure). Exposing the decoys is an explicit choice: README → “Exposing the sensors”.')${C_OFF}"
else
  warn "$(T "I decoy sono esposti ($BIND). Verifica firewall ed egress guard prima di collegarli a Internet." "Decoys are exposed ($BIND). Check firewall and egress guard before connecting them to the Internet.")"
fi
say "  ${C_BLD}4. $(T 'Cattura reale (quando vuoi tu)' 'Real capture (when YOU decide)')${C_OFF}   $(T 'console → Panoramica → «Avvia cattura reale»: un clic, i decoy passano sulle porte standard (22/80/21…) con egress guard. Non parte mai da sola.' 'console → Overview → “Start real capture”: one click, the decoys move to the standard ports (22/80/21…) with the egress guard. It never starts by itself.')"
say "  ${C_DIM}$(T 'Da terminale: ./aegisctl live check, poi ./aegisctl live enable — guida: docs/STUDY_GUIDE.md' 'From a terminal: ./aegisctl live check, then ./aegisctl live enable — guide: docs/STUDY_GUIDE.md')${C_OFF}"
say "  ${C_DIM}$(T 'Gestione: ./aegisctl status | logs | restart | stop | update | backup | doctor' 'Management: ./aegisctl status | logs | restart | stop | update | backup | doctor')${C_OFF}"
[ "$NEED_RELOGIN" = 1 ] && warn "$(T 'Hai aggiunto l’utente al gruppo docker: esci e rientra (o riavvia la sessione) perché abbia effetto.' 'You were added to the docker group: log out and back in for it to take effect.')"
if [ "$SHOW_KEY" = 1 ] && [ -t 1 ]; then say ""; say "  AEGIS_OPERATOR_API_KEY = $(env_tool show-key)"; fi
if [ "${NO_START:-0}" != 1 ]; then
  say ""
  "$AEGIS_ROOT/aegisctl" --lang "$LANG_UI" login || warn "$(T 'Accesso automatico non disponibile (non bloccante): usa ./aegisctl login oppure ./aegisctl key.' 'Automatic sign-in unavailable (non-blocking): use ./aegisctl login or ./aegisctl key.')"
fi
log "install completed"
