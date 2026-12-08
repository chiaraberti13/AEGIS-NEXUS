# shellcheck shell=bash
# Shared helpers for install.sh and aegisctl. Sourced, never executed.
# Bilingual by construction: every user-facing string goes through `T it en`.

AEGIS_ROOT="${AEGIS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
export AEGIS_ROOT
ENV_TOOL="$AEGIS_ROOT/scripts/aegis_env.py"
DIAG_TOOL="$AEGIS_ROOT/scripts/aegis_diag.py"
STATE_DIR="$AEGIS_ROOT/.aegis"
LOG_FILE="$STATE_DIR/install.log"
ASSUME_YES="${ASSUME_YES:-0}"
VERBOSE="${VERBOSE:-0}"

detect_lang() {
  case "${AEGIS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in
    it*|IT*) echo it ;;
    *) echo en ;;
  esac
}
LANG_UI="${LANG_UI:-$(detect_lang)}"

T() { if [ "$LANG_UI" = it ]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'; C_CYN=$'\033[36m'; C_BLD=$'\033[1m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_CYN=""; C_BLD=""; C_DIM=""; C_OFF=""
fi

say()  { printf '%s\n' "$*"; }
step() { printf '\n%s▶ %s%s\n' "$C_BLD$C_CYN" "$*" "$C_OFF"; }
ok()   { printf '  %s✓%s %s\n' "$C_GRN" "$C_OFF" "$*"; }
info() { printf '  %s•%s %s\n' "$C_DIM" "$C_OFF" "$*"; }
warn() { printf '  %s!%s %s\n' "$C_YEL" "$C_OFF" "$*" >&2; }
err()  { printf '  %s✗%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; }
die()  { err "$*"; exit "${DIE_CODE:-1}"; }
hint() { printf '    %s→ %s%s\n' "$C_YEL" "$*" "$C_OFF"; }

init_state_dir() {
  mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
  : >>"$LOG_FILE" && chmod 600 "$LOG_FILE"
}

log() { [ -d "$STATE_DIR" ] && printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >>"$LOG_FILE" 2>/dev/null || true; }

# confirm "question it" "question en" [default y|n]. Honors --yes; non-interactive => default.
confirm() {
  local q default="${3:-n}" ans prompt
  q="$(T "$1" "$2")"
  if [ "$ASSUME_YES" = 1 ]; then return 0; fi
  if [ ! -t 0 ]; then [ "$default" = y ]; return; fi
  if [ "$default" = y ]; then prompt="[S/n]"; [ "$LANG_UI" = en ] && prompt="[Y/n]"; else prompt="[s/N]"; [ "$LANG_UI" = en ] && prompt="[y/N]"; fi
  read -r -p "  ? $q $prompt " ans || return 1
  ans="${ans:-$default}"
  case "$ans" in y|Y|s|S|si|SI|yes|YES) return 0 ;; *) return 1 ;; esac
}

# Privileged command with explicit disclosure. Never silent.
SUDO=""
priv_init() {
  if [ "$(id -u)" -eq 0 ]; then SUDO=""; return 0; fi
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; return 0; fi
  SUDO="none"
}
run_priv() {
  priv_init
  case "$SUDO" in
    none) err "$(T 'Servono privilegi amministrativi ma sudo non è disponibile.' 'Administrator privileges are required but sudo is not available.')"; return 1 ;;
    "") "$@" ;;
    *) log "sudo $*"; sudo "$@" ;;
  esac
}

# Run a command quietly: output goes to the log (never the screen) unless VERBOSE=1.
quiet() {
  log "\$ $*"
  if [ "$VERBOSE" = 1 ]; then "$@" 2>&1 | tr -d '\r' | python3 "$ENV_TOOL" --root "$AEGIS_ROOT" redact | tee -a "$LOG_FILE"; return "${PIPESTATUS[0]}"; fi
  "$@" 2>&1 | tr -d '\r' | python3 "$ENV_TOOL" --root "$AEGIS_ROOT" redact >>"$LOG_FILE"
  return "${PIPESTATUS[0]}"
}

env_tool() { python3 "$ENV_TOOL" --root "$AEGIS_ROOT" --lang "$LANG_UI" "$@"; }
diag_tool() { python3 "$DIAG_TOOL" --lang "$LANG_UI" "$@"; }

env_value() { # env_value NAME -> value from .env (or empty)
  [ -f "$AEGIS_ROOT/.env" ] || return 0
  python3 - "$AEGIS_ROOT/.env" "$1" <<'PY'
import re, sys
name = sys.argv[2]
val = ""
for line in open(sys.argv[1], encoding="utf-8"):
    m = re.match(r"^\s*(?:export\s+)?" + re.escape(name) + r"\s*=\s*(.*?)\s*$", line)
    if m:
        val = m.group(1)
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
print(val)
PY
}
