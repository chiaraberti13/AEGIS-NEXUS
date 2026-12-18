#!/usr/bin/env bash
# "Live mode": expose the decoys to real Internet/LAN attackers, deliberately and with checks.
#   aegis_live.sh check             readiness audit (read-only)
#   aegis_live.sh enable [--ssh-22] [--yes]   egress guard + decoys on all IPv4 interfaces + verification
#   aegis_live.sh disable           back to loopback-only
#   aegis_live.sh status            what is listening where right now
# The operator console is never exposed by this tool and is verified to stay on 127.0.0.1.
set -Eeuo pipefail
AEGIS_ROOT="${AEGIS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
export AEGIS_ROOT
# shellcheck source=scripts/lib/common.sh
. "$AEGIS_ROOT/scripts/lib/common.sh"
# shellcheck source=scripts/lib/stack.sh
. "$AEGIS_ROOT/scripts/lib/stack.sh"
cd "$AEGIS_ROOT"
init_state_dir
LIVE_STATE="$STATE_DIR/live.state"
FAILS=0; WARNS=0

while [ "${1:-}" = "--lang" ]; do LANG_UI="${2:-en}"; shift 2; done
SUB="${1:-check}"; shift || true
SSH22=0
for a in "$@"; do case "$a" in --ssh-22) SSH22=1 ;; --yes|-y) ASSUME_YES=1 ;; *) die "unknown option: $a" ;; esac; done

c_ok()   { ok "$*"; }
c_warn() { WARNS=$((WARNS+1)); warn "$*"; }
c_fail() { FAILS=$((FAILS+1)); err "$*"; }

# name|env var|default|container port
DECOYS=(
  "ssh|AEGIS_PUBLIC_SSH_PORT|2222" "web|AEGIS_PUBLIC_WEB_PORT|8080" "ftp|AEGIS_PUBLIC_FTP_PORT|2121"
  "ftp-data|AEGIS_PUBLIC_FTP_DATA_PORT|2122" "telnet|AEGIS_PUBLIC_TELNET_PORT|2323" "smtp|AEGIS_PUBLIC_SMTP_PORT|2525"
  "redis|AEGIS_PUBLIC_REDIS_PORT|6379" "mysql|AEGIS_PUBLIC_MYSQL_PORT|3306" "smb|AEGIS_PUBLIC_SMB_PORT|445"
)
decoy_port() { local v; v="$(env_value "$2")"; printf '%s' "${v:-$3}"; }
console_port() { local v; v="$(env_value AEGIS_CONSOLE_PORT)"; printf '%s' "${v:-8600}"; }

set_env_var() { # NAME VALUE (atomic, keeps mode 600)
  python3 - "$AEGIS_ROOT" "$1" "$2" <<'PY'
import sys, pathlib; sys.path.insert(0, sys.argv[1] + "/scripts")
import aegis_env as e
p = pathlib.Path(sys.argv[1]) / ".env"
import os, tempfile
owner = p.stat()
fd, tmp = tempfile.mkstemp(prefix=".env.live.", dir=p.parent)
try:
    with os.fdopen(fd, "w") as f:
        f.write(e.set_var(p.read_text(), sys.argv[2], sys.argv[3]))
        if os.geteuid() == 0:
            os.fchown(f.fileno(), owner.st_uid, owner.st_gid)
        os.fchmod(f.fileno(), 0o600)
    os.replace(tmp, p)
finally:
    pathlib.Path(tmp).unlink(missing_ok=True)
PY
}

# Local addresses listening on TCP port $1 (one per line); empty when nobody listens.
listeners() {
  command -v ss >/dev/null 2>&1 || return 1
  ss -H -ltn 2>/dev/null | awk -v p="$1" '{n=split($4,a,":"); if (a[n]==p) print substr($4,1,length($4)-length(p)-1)}'
}
is_loopback() { case "$1" in 127.*|"[::1]") return 0 ;; *) return 1 ;; esac; }
exposed_port() { listeners "$1" | grep -qv -e '^127\.' -e '^\[::1\]$'; }

guard_state() { # 0 verified, 1 absent/incomplete, 2 cannot inspect
  command -v iptables >/dev/null 2>&1 || return 2
  command -v ip6tables >/dev/null 2>&1 || return 2
  if [ "$(id -u)" -eq 0 ]; then
    bash "$AEGIS_ROOT/scripts/egress_guard.sh" verify >/dev/null 2>&1
  elif sudo -n true >/dev/null 2>&1; then
    sudo -n bash "$AEGIS_ROOT/scripts/egress_guard.sh" verify >/dev/null 2>&1
  else return 2; fi
}

audit() {
  step "$(T 'Verifica pre-esposizione' 'Pre-exposure audit')"
  [ -f .env ] || { c_fail "$(T '.env mancante: esegui ./install.sh' '.env missing: run ./install.sh')"; return; }
  if env_tool validate >/dev/null 2>&1; then c_ok "$(T 'Configurazione .env valida (chiavi forti, nessun segnaposto)' '.env valid (strong keys, no placeholders)')"
  else c_fail "$(T '.env non valido: ./aegisctl env-fix' '.env invalid: ./aegisctl env-fix')"; fi

  if ! docker_access >/dev/null 2>&1 || ! dc config -q >/dev/null 2>&1; then
    c_fail "$(T 'Docker o configurazione Compose non verificabile.' 'Docker or Compose configuration could not be verified.')"
    return
  fi
  c_ok "$(T 'Configurazione Compose valida' 'Compose configuration valid')"
  if stack_status --quiet >/dev/null 2>&1 && dc ps collector --format json 2>/dev/null | grep -q '"Health":"healthy"'; then
    c_ok "$(T 'Collector e servizi Docker operativi' 'Collector and Docker services healthy')"
  else c_fail "$(T 'Collector o servizi Docker non operativi: ./aegisctl doctor' 'Collector or Docker services unhealthy: ./aegisctl doctor')"; fi
  if [ "$(http_code "$(console_url)/health")" = 200 ] && operator_get /api/v1/operator/status | grep -q '"authenticated":[ ]*true'; then
    c_ok "$(T 'API e autenticazione operatore verificate' 'API and operator authentication verified')"
  else c_fail "$(T 'API o autenticazione operatore non verificata: ./aegisctl doctor' 'API or operator authentication could not be verified: ./aegisctl doctor')"; fi
  local health
  if health="$(operator_get /api/v1/sensors/health)" && printf '%s' "$health" | diag_tool sensors 2>/dev/null; then
    c_ok "$(T 'Verifica telemetria sensori completata' 'Sensor telemetry check complete')"
  else c_warn "$(T 'Telemetria sensori non ancora integra: verifica i heartbeat' 'Sensor telemetry not fully available: check heartbeats')"; fi

  local cp rc=0; cp="$(console_port)"
  if ! command -v ss >/dev/null 2>&1 || ! ss -H -ltn >/dev/null 2>&1; then
    c_fail "$(T 'Impossibile verificare le porte: serve ss (iproute2).' 'Cannot inspect host ports: ss (iproute2) is required.')"
    return
  fi
  if exposed_port "$cp"; then c_fail "$(T "La console (porta $cp) è raggiungibile da fuori: NON proseguire, ./aegisctl stop e controlla docker-compose.yml" "The console (port $cp) is reachable from outside: do NOT continue, ./aegisctl stop and check docker-compose.yml")"
  elif [ -z "$(listeners "$cp")" ]; then c_fail "$(T 'Listener della console assente o non verificabile' 'Console listener absent or not verifiable')";
  else c_ok "$(T "Console solo su loopback (porta $cp): si accede via tunnel SSH" "Console on loopback only (port $cp): reach it through an SSH tunnel")"; fi

  guard_state || rc=$?
  case "$rc" in
    0) c_ok "$(T 'Egress guard attivo (i decoy non possono iniziare connessioni in uscita)' 'Egress guard active (decoys cannot initiate outbound connections)')" ;;
    1) c_warn "$(T 'Egress guard NON installato: ./aegisctl live enable lo installa (richiede sudo)' 'Egress guard NOT installed: ./aegisctl live enable installs it (needs sudo)')" ;;
    *) c_warn "$(T 'Egress guard non verificabile senza privilegi (sudo non interattivo/iptables). Verifica a mano: sudo bash scripts/egress_guard.sh verify (enable lo verifica)' 'Egress guard cannot be verified without privileges (non-interactive sudo/iptables). Check by hand: sudo bash scripts/egress_guard.sh verify (enable verifies it)')" ;;
  esac

  local avail; avail="$(df -Pk "$AEGIS_ROOT" | awk 'NR==2{print int($4/1048576)}')"
  if [ "${avail:-0}" -ge 10 ]; then c_ok "$(T "Spazio libero ${avail} GiB" "Free disk ${avail} GiB")"; else c_warn "$(T "Spazio libero solo ${avail} GiB: gli attacchi reali riempiono il disco" "Only ${avail} GiB free: real attacks fill the disk")"; fi

  local ret; ret="$(env_value AEGIS_RETENTION_DAYS)"
  c_ok "$(T "Retention telemetria: ${ret:-30} giorni (AEGIS_RETENTION_DAYS) — gli IP sono dati personali" "Telemetry retention: ${ret:-30} days (AEGIS_RETENTION_DAYS) — IPs are personal data")"

  if command -v ufw >/dev/null 2>&1 && { sudo -n ufw status 2>/dev/null || ufw status 2>/dev/null; } | grep -qi "Status: active"; then
    c_warn "$(T 'ufw è attivo ma Docker lo aggira per le porte pubblicate: filtra con il firewall del provider (vedi docs/DEPLOYMENT.md)' 'ufw is active but Docker bypasses it for published ports: filter with the provider firewall (see docs/DEPLOYMENT.md)')"
  fi

  local spec name var def port blocked=0
  for spec in "${DECOYS[@]}"; do
    IFS='|' read -r name var def <<<"$spec"; port="$(decoy_port "$name" "$var" "$def")"
    if [ -n "$(listeners "$port")" ] && ! stack_running_port "$port"; then
      c_fail "$(T "La porta $port ($name) è già usata da un altro servizio sull'host" "Port $port ($name) is already used by another service on this host")"
      if [ "$port" = 22 ]; then
        hint "$(T 'Sposta prima il vero sshd su un’altra porta (docs/DEPLOYMENT.md, passo 4).' 'Move your real sshd to another port first (docs/DEPLOYMENT.md, step 4).')"
      else
        hint "$(T "Chi la usa: sudo ss -ltnp 'sport = :$port'. Per usare un'altra porta libera: ./aegisctl ports --remap, poi riprova." "Who holds it: sudo ss -ltnp 'sport = :$port'. To use another free port: ./aegisctl ports --remap, then retry.")"
      fi
      blocked=1
    fi
  done
  [ "$blocked" = 0 ] && c_ok "$(T 'Nessun conflitto con le porte dei decoy' 'No conflict with the decoy ports')"
  if [ "$(env_value AEGIS_GEOIP_DIR)" = "" ]; then info "$(T 'GeoIP non attivo: la mappa non mostrerà i punti (./aegisctl geoip install-dbip)' 'GeoIP not enabled: the map will show no points (./aegisctl geoip install-dbip)')"; else c_ok "GeoIP/ASN: $(T 'attivo' 'enabled')"; fi
}

# Is this port currently held by our own (running, loopback-published) stack? A foreign
# listener could not coexist with it: Compose would have failed to publish the port.
stack_running_port() {
  docker_access >/dev/null 2>&1 || return 1
  stack_running || return 1
  if dc ps --format '{{.Ports}}' 2>/dev/null | grep -qE ":[[:space:]]*$1->"; then return 0; fi
  return 1
}

port_table() {
  local spec name var def
  say "  $(T 'Porte dei decoy da aprire sul firewall del provider o, a casa, con il port forwarding del router (TCP, da qualsiasi origine):' 'Decoy ports to open on the provider firewall or, at home, via router port forwarding (TCP, from anywhere):')"
  for spec in "${DECOYS[@]}"; do IFS='|' read -r name var def <<<"$spec"; say "    $(printf '%-9s' "$name") $(decoy_port "$name" "$var" "$def")/tcp"; done
  say "  $(T 'Da aprire SOLO dal tuo IP: la porta del tuo vero SSH. Mai aprire la porta della console ('"$(console_port)"').' 'Open ONLY from your own IP: your real SSH port. Never open the console port ('"$(console_port)"').')"
}

# Real attackers scan the standard ports, so when going live the decoys move from the high lab ports (2222, 8080, 2121,
# 2323, 2525) to 22/80/21/23/25 -- but only for ports still at their lab default (an explicit operator choice is kept)
# and only when the standard port is free on the host (typically your real sshd holds 22: the SSH decoy then stays on
# 2222 and the provider firewall / router forwards 22 -> 2222). `disable` puts every port back.
adopt_standard_ports() {
  local spec name var old std cur
  for spec in "ssh|AEGIS_PUBLIC_SSH_PORT|2222|22" "web|AEGIS_PUBLIC_WEB_PORT|8080|80" "ftp|AEGIS_PUBLIC_FTP_PORT|2121|21" \
              "telnet|AEGIS_PUBLIC_TELNET_PORT|2323|23" "smtp|AEGIS_PUBLIC_SMTP_PORT|2525|25"; do
    IFS='|' read -r name var old std <<<"$spec"
    cur="$(decoy_port "$name" "$var" "$old")"
    [ "$cur" = "$old" ] || continue
    if [ -z "$(listeners "$std")" ]; then
      [ "$var" = AEGIS_PUBLIC_SSH_PORT ] || printf 'prev_%s=%s\n' "$var" "$cur" >>"$LIVE_STATE"
      set_env_var "$var" "$std"
      c_ok "$name → $std/tcp ($(T 'porta standard' 'standard port'))"
    else
      info "$(T "$name resta sulla $old: la porta standard $std è già occupata su questo host." "$name stays on $old: the standard port $std is already used on this host.")"
      if [ "$std" = 22 ]; then
        hint "$(T 'Per ricevere i tentativi SSH reali inoltra la 22 esterna alla 2222 (router/firewall del provider), oppure sposta il tuo vero sshd e usa ./aegisctl live enable --ssh-22.' 'To receive real SSH attempts forward external 22 to 2222 (router/provider firewall), or move your real sshd and use ./aegisctl live enable --ssh-22.')"
      fi
    fi
  done
}

verify_exposure() { # returns 0 when decoys are reachable and the console is not
  local spec name var def port bad=0 seen=0
  for spec in "${DECOYS[@]}"; do
    IFS='|' read -r name var def <<<"$spec"; port="$(decoy_port "$name" "$var" "$def")"
    if exposed_port "$port"; then seen=$((seen+1)); c_ok "$name → $port/tcp $(T 'in ascolto su tutte le interfacce' 'listening on all interfaces')"
    else c_fail "$name → $port/tcp $(T 'non risulta in ascolto esterno' 'not listening externally')"; bad=1; fi
  done
  if exposed_port "$(console_port)"; then c_fail "$(T 'LA CONSOLE È ESPOSTA' 'THE CONSOLE IS EXPOSED')"; bad=1
  elif [ -z "$(listeners "$(console_port)")" ]; then c_fail "$(T 'Console non verificabile' 'Console not verifiable')"; bad=1; fi
  guard_state || { c_fail "$(T 'Egress guard non verificato dopo l’avvio' 'Egress guard not verified after start')"; bad=1; }
  [ "$seen" -gt 0 ] && [ "$bad" = 0 ]
}

# A single host lock serialises the dashboard and terminal workflows.
if [ "$SUB" = enable ] || [ "$SUB" = disable ]; then
  command -v flock >/dev/null 2>&1 || die "$(T 'flock richiesto (util-linux)' 'flock required (util-linux)')"
  exec 9>"$STATE_DIR/live.lock"
  flock -n 9 || die "$(T 'Operazione di cattura già in corso' 'Capture operation already in progress')"
fi

runtime_bind() {
  command -v ss >/dev/null 2>&1 && ss -H -ltn >/dev/null 2>&1 || { printf 'unknown'; return; }
  if exposed_port "$(console_port)"; then printf 'unknown'; return; fi
  local spec name var def port all_local=1
  for spec in "${DECOYS[@]}"; do
    IFS='|' read -r name var def <<<"$spec"; port="$(decoy_port "$name" "$var" "$def")"
    if exposed_port "$port"; then printf '0.0.0.0'; return; fi
    [ -n "$(listeners "$port")" ] || all_local=0
  done
  if [ "$all_local" = 1 ] && [ -n "$(listeners "$(console_port)")" ] && ! exposed_port "$(console_port)"; then
    printf '127.0.0.1'
  else printf 'unknown'; fi
}

live_compose() {
  dc config --format json 2>/dev/null | python3 -c '
import ipaddress, json, os, sys
from pathlib import Path
sys.path.insert(0, os.path.join(sys.argv[1], "scripts"))
from aegis_env import parse_env
try:
    payload = json.load(sys.stdin)
    services, networks = payload["services"], payload["networks"]
    defaults, _, _ = parse_env(Path(sys.argv[1], ".env.example").read_text())
    env, _, _ = parse_env(Path(sys.argv[1], ".env").read_text())
    env = {**defaults, **{k: v for k, v in env.items() if v}}
    family = {"ssh-decoy": "ssh", "web-decoy": "web", "legacy-decoy": "legacy",
              "smtp-decoy": "smtp", "redis-decoy": "redis", "mysql-decoy": "mysql",
              "smb-decoy": "smb", "generic-tcp-decoy": "generic"}
    if not set(family.keys() - {"generic-tcp-decoy"}) <= set(services) or "collector" not in services:
        raise ValueError
    for name, cfg in services.items():
        if cfg.get("network_mode") == "host":
            raise ValueError
        ports = cfg.get("ports", [])
        if name == "collector":
            if not ports or any(not ipaddress.ip_address(str(p["host_ip"]).strip("[]")).is_loopback for p in ports):
                raise ValueError
        elif name in family:
            if not ports or any(p.get("host_ip") != "0.0.0.0" for p in ports):
                raise ValueError
            if str(cfg.get("restart", "")).lower() != "no":
                raise ValueError
            net = family[name]
            if set(cfg.get("networks", {})) != {net + "_mgmt", net + "_exposure"}:
                raise ValueError
            if networks[net + "_mgmt"].get("internal") is not True:
                raise ValueError
            exposed = networks[net + "_exposure"]
            expected = {ipaddress.ip_network(env["AEGIS_" + net.upper() + "_EXPOSURE_SUBNET" + suffix], strict=False)
                        for suffix in ("", "_V6")}
            actual = {ipaddress.ip_network(c["subnet"], strict=False) for c in exposed["ipam"]["config"]}
            if exposed.get("enable_ipv6") is not True or actual != expected:
                raise ValueError
        elif ports:
            raise ValueError
except (AttributeError, KeyError, TypeError, ValueError, OSError):
    sys.exit(1)
' "$AEGIS_ROOT"
}

restore_local() {
  # Stop before touching ports so a failed restart cannot leave the former public decoys up.
  dc stop >/dev/null || dc down >/dev/null || return 1
  set_env_var AEGIS_SENSOR_BIND 127.0.0.1 || return 1
  set_env_var AEGIS_SENSOR_RESTART_POLICY unless-stopped || return 1
  local prev key val
  if [ -f "$LIVE_STATE" ]; then
    prev="$(awk -F= '$1=="prev_ssh"{print $2}' "$LIVE_STATE")"; set_env_var AEGIS_PUBLIC_SSH_PORT "${prev:-2222}" || return 1
    while IFS='=' read -r key val; do
      case "$key" in prev_AEGIS_PUBLIC_*_PORT) set_env_var "${key#prev_}" "$val" || return 1 ;; esac
    done <"$LIVE_STATE"
  fi
  if private_compose && dc up -d --remove-orphans >/dev/null && wait_stack 150 && [ "$(runtime_bind)" = 127.0.0.1 ]; then
    rm -f "$LIVE_STATE"
    ok "$(T 'Decoy di nuovo solo su 127.0.0.1.' 'Decoys back on 127.0.0.1 only.')"
    return 0
  fi
  err "$(T 'Ripristino loopback non verificato: arresto lo stack.' 'Loopback restoration unverified: stopping stack.')"
  dc down >/dev/null || err "$(T 'ARRESTO FALLITO: isola subito l’host dalla rete.' 'STOP FAILED: immediately isolate the host from the network.')"
  return 1
}

case "$SUB" in
  check)
    audit
    say ""
    if [ "$FAILS" -gt 0 ]; then err "$(T "$FAILS problemi bloccanti: risolvili prima di esporre." "$FAILS blocking problem(s): fix them before exposing.")"; exit 1; fi
    ok "$(T "Pronto per ./aegisctl live enable ($WARNS avvisi)." "Ready for ./aegisctl live enable ($WARNS warning(s)).")" ;;

  status)
    step "$(T 'Stato esposizione' 'Exposure status')"
    bind="$(env_value AEGIS_SENSOR_BIND)"; say "  AEGIS_SENSOR_BIND = ${bind:-127.0.0.1}"
    for spec in "${DECOYS[@]}"; do IFS='|' read -r name var def <<<"$spec"; port="$(decoy_port "$name" "$var" "$def")"
      l="$(listeners "$port" | tr '\n' ' ')"; say "  $(printf '%-9s' "$name") $port/tcp  ${l:-$(T 'non in ascolto' 'not listening')}"; done
    l="$(listeners "$(console_port)" | tr '\n' ' ')"; say "  console   $(console_port)/tcp  ${l:-$(T 'non in ascolto' 'not listening')}"
    rc=0; guard_state || rc=$?
    case "$rc" in 0) c_ok "$(T 'Egress guard attivo' 'Egress guard active')" ;; 1) c_warn "$(T 'Egress guard assente' 'Egress guard absent')" ;; *) info "$(T 'Egress guard non verificabile senza sudo: sudo bash scripts/egress_guard.sh verify' 'Egress guard not verifiable without sudo: sudo bash scripts/egress_guard.sh verify')" ;; esac
    say "  AEGIS_RUNTIME_BIND = $(runtime_bind)"
    if [ -f "$LIVE_STATE" ]; then info "$(T 'Ultima attivazione:' 'Last activation:') $(head -1 "$LIVE_STATE")"; fi ;;

  enable)
    docker_access || die "$(T 'Docker non accessibile: ./aegisctl doctor' 'Docker not accessible: ./aegisctl doctor')"
    audit
    if ! private_compose || [ "$(runtime_bind)" != 127.0.0.1 ]; then
      c_fail "$(T 'Partenza non verificata in loopback: disattiva la cattura e controlla la configurazione Compose.' 'Private starting state unverified: disable capture and inspect Compose configuration.')"
    fi
    [ "$FAILS" -gt 0 ] && die "$(T 'Problemi bloccanti: nessuna modifica effettuata.' 'Blocking problems: nothing was changed.')"
    if [ "$SSH22" = 1 ]; then
      [ -z "$(listeners 22)" ] || stack_running_port 22 || die "$(T 'La porta 22 è occupata (probabilmente il tuo vero sshd). Spostalo prima: docs/DEPLOYMENT.md passo 4. Nessuna modifica effettuata.' 'Port 22 is busy (probably your real sshd). Move it first: docs/DEPLOYMENT.md step 4. Nothing was changed.')"
    fi
    step "$(T 'Esposizione deliberata dei decoy' 'Deliberate decoy exposure')"
    say "  $(T 'Stai per rendere i decoy raggiungibili da TUTTE le interfacce IPv4 di questo host.' 'You are about to make the decoys reachable on ALL IPv4 interfaces of this host.')"
    say "  $(T 'Usa solo un host dedicato e vuoto, senza dati tuoi, e con permesso di operare un honeypot.' 'Use a dedicated, empty host with none of your data, where you are allowed to run a honeypot.')"
    confirm "Confermi l'esposizione?" "Do you confirm the exposure?" n || die "$(T 'Annullato: nessuna modifica.' 'Cancelled: nothing changed.')"
    rc=0; guard_state || rc=$?
    if [ "$rc" != 0 ]; then
      command -v iptables >/dev/null 2>&1 || die "$(T 'iptables non è installato (le release Ubuntu recenti non lo includono sempre): sudo apt install iptables, poi riesegui. Non espongo senza egress guard.' 'iptables is not installed (recent Ubuntu releases do not always ship it): sudo apt install iptables, then re-run. Not exposing without the egress guard.')"
      info "$(T 'Installo l’egress guard (sudo): blocca le connessioni in uscita iniziate dai decoy.' 'Installing the egress guard (sudo): blocks outbound connections started by decoys.')"
      run_priv bash "$AEGIS_ROOT/scripts/egress_guard.sh" install >/dev/null || die "$(T 'Egress guard non installato: non espongo. Controlla iptables/DOCKER-USER (docs/SENSOR_ISOLATION.md).' 'Egress guard not installed: not exposing. Check iptables/DOCKER-USER (docs/SENSOR_ISOLATION.md).')"
      rc=0; guard_state || rc=$?
      [ "$rc" = 0 ] || die "$(T 'Egress guard non verificato: non espongo.' 'Egress guard not verified: not exposing.')"
    fi
    c_ok "$(T 'Egress guard installato' 'Egress guard installed')"
    # Re-running `enable` while already exposed must not forget what `disable` has to restore.
    cur_bind="$(env_value AEGIS_SENSOR_BIND)"
    if [ ! -f "$LIVE_STATE" ] || [ -z "$cur_bind" ] || [ "$cur_bind" = "127.0.0.1" ]; then
      printf '%s\nprev_bind=%s\nprev_ssh=%s\n' "$(date -u +%FT%TZ)" "$(env_value AEGIS_SENSOR_BIND)" "$(env_value AEGIS_PUBLIC_SSH_PORT)" >"$LIVE_STATE"
    fi
    chmod 600 "$LIVE_STATE"
    # Any failure/signal after this point must restore private mode.
    rollback_on_exit() {
      local code=$?
      if [ "$code" -ne 0 ]; then restore_local || true; fi
    }
    trap rollback_on_exit EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    set_env_var AEGIS_SENSOR_RESTART_POLICY no
    adopt_standard_ports
    set_env_var AEGIS_SENSOR_BIND 0.0.0.0
    if [ "$SSH22" = 1 ]; then set_env_var AEGIS_PUBLIC_SSH_PORT 22; fi
    if ! live_compose; then
      err "$(T 'Configurazione Compose risolta non sicura: controllo pubblicazione, isolamento e riavvio fallito.' 'Unsafe resolved Compose configuration: publication, isolation or restart-policy check failed.')"
      exit 1
    fi
    c_ok "$(T 'Configurazione live verificata: console riservata, reti isolate, nessun riavvio automatico dei decoy.' 'Live configuration verified: private console, isolated networks, no automatic decoy restart.')"
    if ! { dc up -d --remove-orphans >/dev/null && wait_stack 150; }; then
      diagnose_stack
      err "$(T 'Avvio con le nuove porte non riuscito: ripristino la configurazione precedente.' 'Start with the new ports failed: restoring the previous configuration.')"
      exit 1
    fi
    if verify_exposure; then
      ok "$(T 'Decoy esposti, console riservata.' 'Decoys exposed, console private.')"
    else
      err "$(T 'Verifica fallita: torno al solo loopback.' 'Verification failed: reverting to loopback only.')"
      exit 1
    fi
    trap - EXIT TERM INT
    say ""; port_table
    say ""
    say "  $(T 'Decoy attivi sulle interfacce configurate; la ricezione dipende dalla raggiungibilità e dal traffico. Console (dal tuo PC):' 'Decoys are listening on configured interfaces; reception depends on reachability and traffic. Console (from your PC):')  ssh -L 8600:127.0.0.1:$(console_port) UTENTE@IP-SERVER  →  http://127.0.0.1:8600"
    say "  $(T 'Guida allo studio:' 'Study guide:') docs/STUDY_GUIDE.md" ;;

  disable)
    docker_access || die "$(T 'Docker non accessibile.' 'Docker not accessible.')"
    restore_local || exit 1
    info "$(T 'L’egress guard resta attivo (innocuo). Rimozione: sudo make egress-remove' 'The egress guard stays active (harmless). Remove with: sudo make egress-remove')" ;;

  *) die "usage: aegisctl live [check|enable [--ssh-22] [--yes]|disable|status]" ;;
esac
