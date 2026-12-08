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

http_code() { curl -s -o /dev/null -m 6 -w '%{http_code}' "$1" 2>/dev/null || echo 000; }

# Authenticated GET; the key is passed through a curl config on stdin (not argv).
operator_call() { # method path [json-body]
  local key; key="$(env_tool show-key AEGIS_OPERATOR_API_KEY)" || return 1
  { printf 'header = "X-Aegis-Operator-Key: %s"\n' "$key"; printf 'header = "Content-Type: application/json"\n'; } \
    | curl -s -m 60 -K - -X "$1" ${3:+--data "$3"} "$(console_url)$2"
}
operator_get() { # path
  local key; key="$(env_tool show-key AEGIS_OPERATOR_API_KEY)" || return 1
  printf 'header = "X-Aegis-Operator-Key: %s"\n' "$key" | curl -s -m 8 -K - "$(console_url)$1"
}
