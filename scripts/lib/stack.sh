# shellcheck shell=bash
# Docker/Compose access and stack health helpers. Requires common.sh.

DOCKER=(docker)
COMPOSE_FILES=()

# Decide how to talk to the Docker daemon: plain `docker`, or `sudo docker` when the
# socket is not accessible to this user. Never changes group membership by itself.
docker_access() {
  command -v docker >/dev/null 2>&1 || return 2
  if docker info >/dev/null 2>&1; then DOCKER=(docker); return 0; fi
  priv_init
  if [ "$SUDO" = sudo ] && sudo -n true 2>/dev/null; then
    if sudo docker info >/dev/null 2>&1; then DOCKER=(sudo docker); return 0; fi
  elif [ "$SUDO" = "" ]; then
    return 3  # root but daemon down
  fi
  # interactive sudo (may prompt for a password)
  if [ "$SUDO" = sudo ] && [ -t 0 ] && sudo docker info >/dev/null 2>&1; then DOCKER=(sudo docker); return 0; fi
  if docker info 2>&1 | grep -qi "permission denied"; then return 4; fi
  return 3
}

dc() { # docker compose in the project directory
  "${DOCKER[@]}" compose --project-directory "$AEGIS_ROOT" ${COMPOSE_FILES[@]+"${COMPOSE_FILES[@]}"} "$@"
}

# Inspect the resolved configuration rather than trusting .env alone: shell
# variables or Compose overrides may otherwise silently publish external ports.
# Never write the resolved JSON to disk or logs; it contains credentials.
private_compose() {
  dc config --format json 2>/dev/null | python3 -c '
import ipaddress, json, sys
try:
    services = json.load(sys.stdin)["services"]
    if not services or "collector" not in services:
        raise ValueError
    for service in services.values():
        if service.get("network_mode") == "host":
            raise ValueError
        for port in service.get("ports", []):
            host = ipaddress.ip_address(str(port.get("host_ip", "")).strip("[]"))
            if not host.is_loopback:
                raise ValueError
except (AttributeError, KeyError, TypeError, ValueError):
    sys.exit(1)
'
}

stack_running() { [ -n "$(dc ps -q collector 2>/dev/null)" ]; }

stack_status() { # prints table; returns 0 ok / 3 problems
  dc ps -a --format json 2>/dev/null | diag_tool status "$@"
}

service_logs() { # service [lines]
  dc logs --no-color --tail "${2:-40}" "$1" 2>&1 | python3 "$ENV_TOOL" --root "$AEGIS_ROOT" redact
}

problem_services() { # names of services in restarting/exited/unhealthy state
  dc ps -a --format json 2>/dev/null | python3 -c '
import json,sys
raw=sys.stdin.read().strip()
rows=json.loads(raw) if raw.startswith("[") else [json.loads(l) for l in raw.splitlines() if l.strip()]
for r in rows:
    s=(r.get("State") or "").lower(); h=(r.get("Health") or "").lower()
    if s in ("restarting","exited","dead","created") or h=="unhealthy": print(r.get("Service"))
'
}

restart_counts() { # "service count" per container
  local id
  for id in $(dc ps -q 2>/dev/null); do
    "${DOCKER[@]}" inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{.RestartCount}}' "$id" 2>/dev/null
  done
}

# Wait until the collector is healthy and every service is stable. Returns 0 ok, 1 problems.
wait_stack() {
  local timeout="${1:-150}" waited=0 before after
  while [ "$waited" -lt "$timeout" ]; do
    if stack_status --quiet >/dev/null 2>&1; then
      # all running; require collector healthy (not merely starting)
      if dc ps collector --format json 2>/dev/null | grep -q '"Health":"healthy"'; then break; fi
    elif [ -n "$(problem_services)" ] && [ "$waited" -ge "${AEGIS_WAIT_GRACE:-20}" ]; then
      break  # a service is crash-looping or exited: stop waiting, diagnose
    fi
    sleep "${AEGIS_POLL:-3}"; waited=$((waited + ${AEGIS_POLL:-3}))
  done
  before="$(restart_counts | sort)"
  sleep "${AEGIS_SETTLE:-8}"
  after="$(restart_counts | sort)"
  [ "$before" = "$after" ] && stack_status --quiet >/dev/null 2>&1 \
    && dc ps collector --format json 2>/dev/null | grep -q '"Health":"healthy"'
}

# Print diagnosis for every failing service.
diagnose_stack() {
  local svc found=0
  for svc in $(problem_services); do
    found=1
    err "$(T "Il servizio '$svc' non è in salute (Restarting/Exited/Unhealthy). Ultime righe di log:" "Service '$svc' is not healthy (Restarting/Exited/Unhealthy). Last log lines:")"
    service_logs "$svc" 14 | sed 's/^/      │ /'
    service_logs "$svc" 80 | diag_tool diagnose | sed 's/^/    /'
  done
  if [ "$found" = 0 ]; then
    local out
    out="$(service_logs collector 80)"
    printf '%s\n' "$out" | diag_tool diagnose | sed 's/^/    /'
  fi
}

console_url() { printf 'http://127.0.0.1:%s' "$(env_value AEGIS_CONSOLE_PORT | sed 's/^$/8600/')"; }

http_code() { local c; c="$(curl --noproxy '*' -s -o /dev/null -m 6 -w '%{http_code}' "$1" 2>/dev/null)" || true; printf '%s' "${c:-000}"; }

# Authenticated GET; the key is passed through a curl config on stdin (not argv).
operator_call() { # method path [json-body]
  local key; key="$(env_tool show-key AEGIS_OPERATOR_API_KEY)" || return 1
  { printf 'header = "X-Aegis-Operator-Key: %s"\n' "$key"; printf 'header = "Content-Type: application/json"\n'; } \
    | curl --noproxy '*' -s -m 60 -K - -X "$1" ${3:+--data "$3"} "$(console_url)$2"
}
operator_get() { # path
  local key; key="$(env_tool show-key AEGIS_OPERATOR_API_KEY)" || return 1
  printf 'header = "X-Aegis-Operator-Key: %s"\n' "$key" | curl --noproxy '*' -s -m 8 -K - "$(console_url)$1"
}

# The console is healthy inside its container but the host cannot reach it: almost always a host
# firewall (e.g. ufw with "default deny outgoing", or another honeypot's egress rules) blocking the
# Docker bridge. Classify the failure, show the evidence and print the exact (never auto-applied) fix.
console_path_diagnosis() {
  local cid ip subnet inside direct fw="" policy=""
  cid="$(dc ps -q collector 2>/dev/null | head -n1)"
  [ -n "$cid" ] || return 0
  inside="no"; dc exec -T collector python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8600/health', timeout=4)" >/dev/null 2>&1 && inside="yes"
  if [ "$inside" != yes ]; then
    warn "$(T 'La console non risponde nemmeno dentro il container: guarda i log con ./aegisctl logs collector.' 'The console does not answer even inside the container: check ./aegisctl logs collector.')"
    return 0
  fi
  subnet="$(env_value AEGIS_CONSOLE_SUBNET)"; subnet="${subnet:-172.31.109.0/24}"
  ip="$("${DOCKER[@]}" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$cid" 2>/dev/null | tr ' ' '\n' | grep "^${subnet%.*/*}\." | head -n1 || true)"
  [ -n "$ip" ] && { direct="$(http_code "http://$ip:8600/health")"; } || direct=000
  warn "$(T 'Il collector è sano DENTRO il container, ma la porta 127.0.0.1 dell’host non risponde.' 'The collector is healthy INSIDE the container, but the host port 127.0.0.1 does not answer.')"
  if command -v ufw >/dev/null 2>&1; then
    fw="$(sudo -n ufw status verbose 2>/dev/null || true)"
    policy="$(printf '%s' "$fw" | grep -i '^Default:' || true)"
  fi
  if [ "$direct" = 200 ]; then
    info "$(T "Raggiungibile direttamente su http://$ip:8600 ma non via 127.0.0.1: problema del proxy/NAT di Docker sul loopback." "Reachable directly on http://$ip:8600 but not via 127.0.0.1: a Docker proxy/NAT loopback issue.")"
    hint "$(T 'Prova: sudo systemctl restart docker && ./aegisctl restart; poi ./aegisctl login.' 'Try: sudo systemctl restart docker && ./aegisctl restart; then ./aegisctl login.')"
    return 0
  fi
  info "$(T "Anche l’IP del container ($ip) non è raggiungibile dall’host: il traffico verso il bridge Docker è bloccato da un firewall dell’host." "The container IP ($ip) is not reachable from the host either: host firewall traffic to the Docker bridge is blocked.")"
  if [ -n "$policy" ]; then info "ufw: $policy"; elif command -v ufw >/dev/null 2>&1; then info "$(T 'ufw è installato (esegui «sudo ufw status verbose» per vedere le policy).' 'ufw is installed (run “sudo ufw status verbose” to see the policies).')"; fi
  hint "$(T "Consenti il solo traffico dell’host verso la rete della console (nessun accesso da Internet). Le regole ufw valgono in ordine: se esiste un «DENY OUT» su 172.16.0.0/12 (es. di un altro honeypot) la regola va INSERITA in cima, non aggiunta in fondo:" "Allow only host traffic to the console network (no Internet exposure). ufw rules apply in order: if a “DENY OUT” on 172.16.0.0/12 exists (e.g. from another honeypot) the rule must be INSERTED at the top, not appended:")"
  hint "$(T 'Se la regola esiste già in fondo, ufw risponde «Omesso l’inserimento di regola esistente»: cancellala prima.' 'If the rule already exists at the bottom, ufw answers “Skipping inserting existing rule”: delete it first.')"
  hint "  sudo ufw delete allow out to $subnet"
  hint "  sudo ufw insert 1 allow out to $subnet"
  hint "  sudo ufw insert 1 allow in from $subnet"
  hint "$(T 'Se usi un altro honeypot/firewall (iptables/nftables, DOCKER-USER), aggiungi regole equivalenti per' 'If another honeypot/firewall (iptables/nftables, DOCKER-USER) is in place, add equivalent rules for') $subnet."
  hint "$(T 'Poi riprova: curl http://127.0.0.1:8600/health. In alternativa cambia sottorete con AEGIS_CONSOLE_SUBNET in .env se confligge.' 'Then retry: curl http://127.0.0.1:8600/health. Alternatively change the subnet with AEGIS_CONSOLE_SUBNET in .env if it conflicts.')"
}
