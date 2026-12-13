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
p.write_text(e.set_var(p.read_text(), sys.argv[2], sys.argv[3])); p.chmod(0o600)
PY
}

# Local addresses listening on TCP port $1 (one per line); empty when nobody listens.
listeners() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -H -ltn 2>/dev/null | awk -v p="$1" '{n=split($4,a,":"); if (a[n]==p) print substr($4,1,length($4)-length(p)-1)}'
}
is_loopback() { case "$1" in 127.*|"[::1]") return 0 ;; *) return 1 ;; esac; }
exposed_port() { listeners "$1" | grep -qv -e '^127\.' -e '^\[::1\]$'; }

guard_state() { # 0 installed, 1 absent, 2 cannot verify
  command -v iptables >/dev/null 2>&1 || return 2
  local out
  if [ "$(id -u)" -eq 0 ]; then out="$(iptables -S DOCKER-USER 2>/dev/null)" || return 2
  else out="$(sudo -n iptables -S DOCKER-USER 2>/dev/null)" || return 2; fi
  printf '%s' "$out" | grep -q AEGIS_NEXUS_EGRESS
}

audit() {
  step "$(T 'Verifica pre-esposizione' 'Pre-exposure audit')"
  [ -f .env ] || { c_fail "$(T '.env mancante: esegui ./install.sh' '.env missing: run ./install.sh')"; return; }
  if env_tool validate >/dev/null 2>&1; then c_ok "$(T 'Configurazione .env valida (chiavi forti, nessun segnaposto)' '.env valid (strong keys, no placeholders)')"
  else c_fail "$(T '.env non valido: ./aegisctl env-fix' '.env invalid: ./aegisctl env-fix')"; fi

  local cp rc=0; cp="$(console_port)"
  if exposed_port "$cp"; then c_fail "$(T "La console (porta $cp) è raggiungibile da fuori: NON proseguire, ./aegisctl stop e controlla docker-compose.yml" "The console (port $cp) is reachable from outside: do NOT continue, ./aegisctl stop and check docker-compose.yml")"
  else c_ok "$(T "Console solo su loopback (porta $cp): si accede via tunnel SSH" "Console on loopback only (port $cp): reach it through an SSH tunnel")"; fi

  guard_state || rc=$?
  case "$rc" in
    0) c_ok "$(T 'Egress guard attivo (i decoy non possono iniziare connessioni in uscita)' 'Egress guard active (decoys cannot initiate outbound connections)')" ;;
    1) c_warn "$(T 'Egress guard NON installato: ./aegisctl live enable lo installa (richiede sudo)' 'Egress guard NOT installed: ./aegisctl live enable installs it (needs sudo)')" ;;
    *) c_warn "$(T 'Egress guard non verificabile senza privilegi (sudo non interattivo/iptables). Verifica a mano: sudo iptables -S DOCKER-USER | grep AEGIS_NEXUS_EGRESS  (enable lo verifica)' 'Egress guard cannot be verified without privileges (non-interactive sudo/iptables). Check by hand: sudo iptables -S DOCKER-USER | grep AEGIS_NEXUS_EGRESS  (enable verifies it)')" ;;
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
  if dc ps --format '{{.Ports}}' 2>/dev/null | grep -q ":$1->"; then return 0; fi
  ! exposed_port "$1"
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
    else c_warn "$name → $port/tcp $(T 'non risulta in ascolto esterno' 'not listening externally')"; fi
  done
  if exposed_port "$(console_port)"; then c_fail "$(T 'LA CONSOLE È ESPOSTA' 'THE CONSOLE IS EXPOSED')"; bad=1; fi
  [ "$seen" -gt 0 ] && [ "$bad" = 0 ]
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
    case "$rc" in 0) c_ok "$(T 'Egress guard attivo' 'Egress guard active')" ;; 1) c_warn "$(T 'Egress guard assente' 'Egress guard absent')" ;; *) info "$(T 'Egress guard non verificabile senza sudo: sudo iptables -S DOCKER-USER | grep AEGIS_NEXUS_EGRESS' 'Egress guard not verifiable without sudo: sudo iptables -S DOCKER-USER | grep AEGIS_NEXUS_EGRESS')" ;; esac
    if [ -f "$LIVE_STATE" ]; then info "$(T 'Ultima attivazione:' 'Last activation:') $(head -1 "$LIVE_STATE")"; fi ;;

  enable)
    docker_access || die "$(T 'Docker non accessibile: ./aegisctl doctor' 'Docker not accessible: ./aegisctl doctor')"
    audit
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
      [ "$rc" = 0 ] || [ "$rc" = 2 ] || die "$(T 'Egress guard non verificato: non espongo.' 'Egress guard not verified: not exposing.')"
    fi
    c_ok "$(T 'Egress guard installato' 'Egress guard installed')"
    # Re-running `enable` while already exposed must not forget what `disable` has to restore.
    cur_bind="$(env_value AEGIS_SENSOR_BIND)"
    if [ ! -f "$LIVE_STATE" ] || [ -z "$cur_bind" ] || [ "$cur_bind" = "127.0.0.1" ]; then
      printf '%s\nprev_bind=%s\nprev_ssh=%s\n' "$(date -u +%FT%TZ)" "$(env_value AEGIS_SENSOR_BIND)" "$(env_value AEGIS_PUBLIC_SSH_PORT)" >"$LIVE_STATE"
    fi
    chmod 600 "$LIVE_STATE"
    adopt_standard_ports
    set_env_var AEGIS_SENSOR_BIND 0.0.0.0
    if [ "$SSH22" = 1 ]; then set_env_var AEGIS_PUBLIC_SSH_PORT 22; fi
    if ! { dc up -d --remove-orphans >/dev/null && wait_stack 150; }; then
      diagnose_stack
      err "$(T 'Avvio con le nuove porte non riuscito: ripristino la configurazione precedente.' 'Start with the new ports failed: restoring the previous configuration.')"
      "$0" disable --yes >/dev/null 2>&1 || true; exit 1
    fi
    if verify_exposure; then
      ok "$(T 'Decoy esposti, console riservata.' 'Decoys exposed, console private.')"
    else
      err "$(T 'Verifica fallita: torno al solo loopback.' 'Verification failed: reverting to loopback only.')"
      "$0" disable --yes >/dev/null 2>&1 || true; exit 1
    fi
    say ""; port_table
    say ""
    say "  $(T 'Da ora arrivano attacchi reali. Console (dal tuo PC):' 'Real attacks will now arrive. Console (from your PC):')  ssh -L 8600:127.0.0.1:$(console_port) UTENTE@IP-SERVER  →  http://127.0.0.1:8600"
    say "  $(T 'Guida allo studio:' 'Study guide:') docs/STUDY_GUIDE.md" ;;

  disable)
    docker_access || die "$(T 'Docker non accessibile.' 'Docker not accessible.')"
    set_env_var AEGIS_SENSOR_BIND 127.0.0.1
    if [ -f "$LIVE_STATE" ]; then
      prev="$(awk -F= '$1=="prev_ssh"{print $2}' "$LIVE_STATE")"; set_env_var AEGIS_PUBLIC_SSH_PORT "${prev:-2222}"
      while IFS='=' read -r key val; do  # ports moved to the standard ones by `enable` go back to the lab defaults
        case "$key" in prev_AEGIS_PUBLIC_*_PORT) set_env_var "${key#prev_}" "$val" ;; esac
      done <"$LIVE_STATE"
    fi
    dc up -d --remove-orphans >/dev/null; wait_stack 150 || { diagnose_stack; exit 1; }
    ok "$(T 'Decoy di nuovo solo su 127.0.0.1.' 'Decoys back on 127.0.0.1 only.')"
    info "$(T 'L’egress guard resta attivo (innocuo). Rimozione: sudo make egress-remove' 'The egress guard stays active (harmless). Remove with: sudo make egress-remove')" ;;

  *) die "usage: aegisctl live [check|enable [--ssh-22] [--yes]|disable|status]" ;;
esac
