#!/usr/bin/env bash
# Host-side control agent for the console's "Real capture" card (installed with
#   sudo ./aegisctl control-agent install). Runs as root under systemd.
#
# Trust model: the console (an unprivileged container) can only drop a *request* naming one of three fixed
# actions (check | enable | disable). This agent claims it through `docker compose exec`, validates the action
# against an allow-list and runs the existing guarded workflow `scripts/aegis_live.sh` (egress guard first, console
# kept on loopback, rollback on failed verification). No text from the request is ever executed.
set -uo pipefail
AEGIS_ROOT="${AEGIS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
export AEGIS_ROOT
# shellcheck source=scripts/lib/common.sh
. "$AEGIS_ROOT/scripts/lib/common.sh"
# shellcheck source=scripts/lib/stack.sh
. "$AEGIS_ROOT/scripts/lib/stack.sh"
cd "$AEGIS_ROOT" || exit 1
LANG_UI="${LANG_UI:-en}"
INTERVAL="${AEGIS_AGENT_INTERVAL:-6}"
ONCE="${AEGIS_AGENT_ONCE:-0}"
STATUS_TEXT=""

qexec() { dc exec -T collector python -m aegis_nexus.control_queue "$@"; }

strip_ansi() { sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }

refresh_status() {
  STATUS_TEXT="$("$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" status 2>&1 | strip_ansi | tail -n 30)"
}

beat() {
  local bind; bind="$(env_value AEGIS_SENSOR_BIND)"
  printf '%s' "$STATUS_TEXT" | qexec beat "${bind:-127.0.0.1}" >/dev/null 2>&1 || true
}

# The agent runs as root: give files it may have created back to the checkout's owner.
fix_owner() {
  local ref="$AEGIS_ROOT/docker-compose.yml"
  [ -e "$ref" ] || return 0
  chown --reference="$ref" "$AEGIS_ROOT/.env" 2>/dev/null || true
  [ -d "$AEGIS_ROOT/.aegis" ] && chown -R --reference="$ref" "$AEGIS_ROOT/.aegis" 2>/dev/null || true
}

run_request() { # id action
  local id="$1" action="$2" out rc tmp
  case "$action" in check|enable|disable) ;; *) return 0 ;; esac
  tmp="$(mktemp)"
  timeout 900 "$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" "$action" --yes >"$tmp" 2>&1
  rc=$?
  out="$(strip_ansi <"$tmp" | tail -n 60)"; rm -f "$tmp"
  fix_owner
  refresh_status
  local tries=0
  # `enable`/`disable` recreate the collector: keep retrying until it can store the result.
  until printf '%s' "$out" | qexec done "$id" "$rc" >/dev/null 2>&1; do
    tries=$((tries+1)); [ "$tries" -ge 40 ] && return 1
    sleep 3
  done
}

main_loop() {
  until docker_access >/dev/null 2>&1; do sleep 5; [ "$ONCE" = 1 ] && return 1; done
  refresh_status
  while :; do
    beat
    local claimed id action
    claimed="$(qexec pop 2>/dev/null | tail -n 1)"
    if [ -n "$claimed" ]; then
      id="$(printf '%s' "$claimed" | python3 -c 'import json,sys,re; d=json.load(sys.stdin); print(d["id"] if re.fullmatch(r"[0-9a-f]{16}", str(d.get("id",""))) else "")' 2>/dev/null)"
      action="$(printf '%s' "$claimed" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("action",""))' 2>/dev/null)"
      [ -n "$id" ] && run_request "$id" "$action"
      beat
    fi
    [ "$ONCE" = 1 ] && return 0
    sleep "$INTERVAL"
  done
}

main_loop
