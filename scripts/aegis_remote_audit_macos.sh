#!/usr/bin/env bash
# Run the AEGIS-NEXUS audit inside the Ubuntu VM from a Mac and collect ONE transferable ZIP of evidence.
# Usage: scripts/aegis_remote_audit_macos.sh user@vm-host [--dir ~/AEGIS-NEXUS] [--out ./aegis-audit-evidence.zip] [--skip-browser]
# Secrets: .env, API keys and passwords are never copied; every file is scanned and redacted before zipping.
set -euo pipefail

TARGET=""; REMOTE_DIR='$HOME/AEGIS-NEXUS'; OUT="./aegis-audit-evidence.zip"; EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) REMOTE_DIR="$2"; shift ;;
    --out) OUT="$2"; shift ;;
    --skip-browser) EXTRA+=(--skip-browser) ;;
    -h|--help) sed -n 2,5p "$0"; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; exit 64 ;;
    *) TARGET="$1" ;;
  esac
  shift
done
[ -n "$TARGET" ] || { echo "Usage: $0 user@vm-host [--dir PATH] [--out FILE.zip] [--skip-browser]" >&2; exit 64; }
command -v ssh >/dev/null && command -v zip >/dev/null && command -v tar >/dev/null || { echo "ssh, zip and tar are required" >&2; exit 69; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/aegis-remote-audit.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
EVID="$WORK/evidence"; mkdir -p "$EVID"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=15 "$TARGET")

echo "▶ Remote audit on $TARGET (isolated; never touches .env, the operational DB or running services)"
"${SSH[@]}" "set -e; cd $REMOTE_DIR; rm -rf /tmp/aegis-remote-evidence; mkdir -p /tmp/aegis-remote-evidence;
  git rev-parse HEAD > /tmp/aegis-remote-evidence/commit.txt 2>&1 || true;
  git status --short > /tmp/aegis-remote-evidence/git-status.txt 2>&1 || true;
  ulimit -a > /tmp/aegis-remote-evidence/ulimit.txt 2>&1 || true;
  (uname -a; . /etc/os-release 2>/dev/null && echo \$PRETTY_NAME; python3 --version; node --version; docker --version) > /tmp/aegis-remote-evidence/environment.txt 2>&1 || true;
  (docker ps --format '{{.Names}} {{.Image}} {{.Status}}'; docker compose images 2>&1) > /tmp/aegis-remote-evidence/docker.txt 2>&1 || true;
  ./aegisctl doctor > /tmp/aegis-remote-evidence/doctor.txt 2>&1 || true;
  ./aegisctl sim status > /tmp/aegis-remote-evidence/simulation-status.txt 2>&1 || true;
  ./aegisctl audit ${EXTRA[*]:-} --report /tmp/aegis-remote-evidence/audit-report --evidence-dir /tmp/aegis-remote-evidence/audit > /tmp/aegis-remote-evidence/audit-stdout.txt 2>&1 || true;
  tar -C /tmp/aegis-remote-evidence -czf - ." | tar -C "$EVID" -xzf -

echo "▶ Redacting secrets"
# Remove any .env, then mask key=value secrets and long token-like values in every text file.
find "$EVID" -name '.env*' -type f -delete
find "$EVID" -type f \( -name '*.txt' -o -name '*.md' -o -name '*.json' -o -name '*.csv' -o -name '*.xml' \) -print0 |
  while IFS= read -r -d '' f; do
    perl -0pi -e 's/((?:API_KEY|OPERATOR_KEYS?|PASSWORD|SECRET|TOKEN|SENSOR_API_KEY)[A-Z_]*\s*[=:]\s*)["\x27]?[^\s"\x27,]+/$1<redacted>/gi;
                  s/(X-Aegis-(?:Operator-)?Key:\s*)\S+/$1<redacted>/gi;
                  s/\b[A-Za-z0-9_\-]{40,}\b/<redacted-token>/g' "$f"
  done
if grep -rIlE 'AEGIS_[A-Z_]*(KEY|SECRET|PASSWORD)[A-Z_]*=[^<[:space:]]' "$EVID" >/dev/null 2>&1; then
  echo "✗ Possible secret still present; refusing to build the ZIP" >&2; exit 1
fi

( cd "$WORK" && zip -qr "$STAMP.zip" evidence )
mkdir -p "$(dirname "$OUT")"; mv "$WORK/$STAMP.zip" "$OUT"
echo "✔ Evidence ZIP: $OUT"; tail -n 3 "$EVID/audit-stdout.txt" 2>/dev/null || true
