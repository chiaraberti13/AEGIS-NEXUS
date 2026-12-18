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
RUNTIME_BIND="unknown"

qexec() { dc exec -T collector python -m aegis_nexus.control_queue "$@"; }

strip_ansi() { sed -e 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }

refresh_status() {
  STATUS_TEXT="$("$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" status 2>&1 | strip_ansi | tail -n 30)"
  RUNTIME_BIND="$(printf '%s\n' "$STATUS_TEXT" | awk '$1 == "AEGIS_RUNTIME_BIND" {print $3}')"
  case "$RUNTIME_BIND" in 127.0.0.1|0.0.0.0) ;; *) RUNTIME_BIND=unknown ;; esac
}

beat() {
  printf '%s' "$STATUS_TEXT" | qexec beat "$RUNTIME_BIND" >/dev/null 2>&1 || true
}

# The agent runs as root: give files it may have created back to the checkout's owner.
fix_owner() {
  local ref="$AEGIS_ROOT/docker-compose.yml"
  [ -e "$ref" ] || return 0
  # Only known files, never a recursive chown of user-writable or symlinked paths.
  local file
  for file in "$AEGIS_ROOT/.env" "$AEGIS_ROOT/.aegis" "$AEGIS_ROOT/.aegis/live.lock" "$AEGIS_ROOT/.aegis/live.state" "$AEGIS_ROOT/.aegis/install.log"; do
    [ ! -L "$file" ] && [ -e "$file" ] && chown --no-dereference --reference="$ref" "$file" 2>/dev/null || true
  done
}

run_request() { # id action
  local id="$1" action="$2" out rc tmp pid
  case "$action" in check|enable|disable) ;; *) return 0 ;; esac
  tmp="$(mktemp)"
  # Never expose credential values via progress/log output.
  timeout --kill-after=180 900 "$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" "$action" --yes >"$tmp" 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep "${AEGIS_AGENT_PROGRESS_INTERVAL:-2}"
    out="$(strip_ansi <"$tmp" | tail -n 60 | python3 "$ENV_TOOL" --root "$AEGIS_ROOT" redact)"
    printf '%s' "$out" | qexec progress "$id" >/dev/null 2>&1 || true
    RUNTIME_BIND=unknown
    beat
  done
  wait "$pid"; rc=$?
  out="$(strip_ansi <"$tmp" | tail -n 60 | python3 "$ENV_TOOL" --root "$AEGIS_ROOT" redact)"; rm -f "$tmp"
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
  if [ "$ONCE" != 1 ]; then
    # Agent restart must not replay old exposure requests. Return a prior live configuration to private mode.
    bind="$(env_value AEGIS_SENSOR_BIND)"
    if [ -n "$bind" ] && [ "$bind" != 127.0.0.1 ]; then
      "$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" disable --yes || return 1
      fix_owner
    fi
    until qexec reset >/dev/null 2>&1; do sleep 5; done
  fi
  while :; do
    refresh_status
    bind="$(env_value AEGIS_SENSOR_BIND)"
    if { [ "$RUNTIME_BIND" = 0.0.0.0 ] || { [ -n "$bind" ] && [ "$bind" != 127.0.0.1 ]; }; } \
      && { [ "$RUNTIME_BIND" != 0.0.0.0 ] || ! bash "$AEGIS_ROOT/scripts/egress_guard.sh" verify >/dev/null 2>&1; }; then
      "$AEGIS_ROOT/scripts/aegis_live.sh" --lang "$LANG_UI" disable --yes || return 1
      fix_owner
      refresh_status
    fi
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
