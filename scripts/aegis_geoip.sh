#!/usr/bin/env bash
# GeoIP/ASN setup for the Attack Map. Local, offline enrichment only: the databases are
# files on this host mounted read-only into the collector; no IP is ever sent anywhere.
#   aegis_geoip.sh status
#   aegis_geoip.sh use /path/City.mmdb [/path/ASN.mmdb]   # MaxMind GeoLite2 or DB-IP, supplied by you
#   aegis_geoip.sh install-dbip [--accept-license]        # download DB-IP Lite (CC BY 4.0) on THIS host
set -Eeuo pipefail
AEGIS_ROOT="${AEGIS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
export AEGIS_ROOT
# shellcheck source=scripts/lib/common.sh
. "$AEGIS_ROOT/scripts/lib/common.sh"
# shellcheck source=scripts/lib/stack.sh
. "$AEGIS_ROOT/scripts/lib/stack.sh"
cd "$AEGIS_ROOT"
GEO_DIR="$AEGIS_ROOT/geoip"
BASE_URL="${AEGIS_GEOIP_DBIP_BASE_URL:-https://download.db-ip.com/free}"

enable_overlay() {
  [ -f .env ] || die ".env missing: ./install.sh"
  python3 - "$AEGIS_ROOT" <<'PY'
import sys, pathlib; sys.path.insert(0, sys.argv[1] + "/scripts")
import aegis_env as e
p = pathlib.Path(sys.argv[1]) / ".env"
text = p.read_text()
vals, _, _ = e.parse_env(text)
files = [f for f in (vals.get("COMPOSE_FILE") or "docker-compose.yml").split(":") if f]
if "docker-compose.geoip.yml" not in files:
    files.append("docker-compose.geoip.yml")
text = e.set_var(text, "COMPOSE_FILE", ":".join(files))
text = e.set_var(text, "AEGIS_GEOIP_DIR", "./geoip")
p.write_text(text); p.chmod(0o600)
PY
  ok "$(T 'Overlay GeoIP abilitato in .env (COMPOSE_FILE, AEGIS_GEOIP_DIR=./geoip)' 'GeoIP overlay enabled in .env (COMPOSE_FILE, AEGIS_GEOIP_DIR=./geoip)')"
}

apply() {
  if docker_access 2>/dev/null; then
    info "$(T 'Ricreo il collector per caricare i database…' 'Recreating the collector to load the databases…')"
    dc up -d --no-deps collector >/dev/null && wait_stack 90 && ok "$(T 'Collector pronto con GeoIP/ASN' 'Collector ready with GeoIP/ASN')" || { diagnose_stack; exit 1; }
  else
    warn "$(T 'Docker non accessibile: esegui ./aegisctl start per applicare.' 'Docker not accessible: run ./aegisctl start to apply.')"
  fi
  say "$(T 'Nota: l’arricchimento riguarda gli eventi acquisiti DOPO l’attivazione; gli IP privati/di documentazione restano «non mappati».' 'Note: enrichment applies to events captured AFTER activation; private/documentation IPs stay "unmapped".')"
}

case "${1:-status}" in
  status)
    step "GeoIP / ASN"
    for f in GeoLite2-City.mmdb GeoLite2-ASN.mmdb; do
      if [ -f "$GEO_DIR/$f" ]; then ok "$f ($(du -h "$GEO_DIR/$f" | cut -f1), $(date -r "$GEO_DIR/$f" +%F))"; else info "$f: $(T 'assente' 'absent')"; fi
    done
    case ":$(env_value COMPOSE_FILE):" in *docker-compose.geoip.yml*) ok "$(T 'Overlay attivo' 'Overlay enabled')" ;; *) info "$(T 'Overlay non attivo: l’arricchimento è disattivato (la mappa mostra solo la base cartografica).' 'Overlay not enabled: enrichment is off (the map shows only the base map).')" ;; esac
    if docker_access 2>/dev/null && stack_running 2>/dev/null; then
      operator_get /api/v1/enrichment/status 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for k in ("city", "asn"):
    x = d.get(k) or {}
    state = "ready" if x.get("ready") else ("ERROR: %s" % x.get("error") if x.get("error") else "not configured")
    print("  collector %s database: %s" % (k, state))
' | while IFS= read -r l; do info "$l"; done
      say "$(T 'Mappa: solo gli IP PUBBLICI vengono geolocalizzati. LAN, Docker e test locali (10.x, 172.16-31.x, 192.168.x, 127.x) restano «non mappati»: è corretto. Per vedere i punti: ./aegisctl sim load + casella «Dati di simulazione».' 'Map: only PUBLIC IPs are geolocated. LAN, Docker and local tests (10.x, 172.16-31.x, 192.168.x, 127.x) stay "unmapped": that is expected. To see points: ./aegisctl sim load + the "Simulation data" box.')"
    fi
    say "$(T 'Come configurarlo: ./aegisctl geoip install-dbip  oppure  ./aegisctl geoip use City.mmdb ASN.mmdb' 'How to set up: ./aegisctl geoip install-dbip  or  ./aegisctl geoip use City.mmdb ASN.mmdb')" ;;

  use)
    shift; [ $# -ge 1 ] || die "$(T 'Indica uno o due file .mmdb (City e opzionale ASN).' 'Provide one or two .mmdb files (City and optional ASN).')"
    mkdir -p "$GEO_DIR"; chmod 755 "$GEO_DIR"
    for f in "$@"; do
      [ -f "$f" ] || die "$f: $(T 'file non trovato' 'file not found')"
      case "$(basename "$f")" in
        *[Aa][Ss][Nn]*) dest="GeoLite2-ASN.mmdb" ;;
        *[Cc]ity*) dest="GeoLite2-City.mmdb" ;;
        *) die "$f: $(T 'il nome deve contenere "City" o "ASN"' 'the name must contain "City" or "ASN"')" ;;
      esac
      cp "$f" "$GEO_DIR/$dest"; chmod 644 "$GEO_DIR/$dest"; ok "$dest"
    done
    enable_overlay; apply ;;

  install-dbip)
    shift
    say "$(T 'DB-IP Lite: database gratuiti, licenza CC BY 4.0 — richiede attribuzione («IP Geolocation by DB-IP», https://db-ip.com). Precisione ≈ livello città/paese, meno dettagliata di GeoLite2 City.' 'DB-IP Lite: free databases, CC BY 4.0 licence — attribution required ("IP Geolocation by DB-IP", https://db-ip.com). Accuracy is roughly city/country level, coarser than GeoLite2 City.')"
    say "$(T 'Il download avviene da QUESTO host verso download.db-ip.com (nessun IP investigativo viene inviato); i decoy non ottengono accesso a Internet.' 'The download happens from THIS host to download.db-ip.com (no investigative IP is sent); the decoys get no Internet access.')"
    if [ "${1:-}" != "--accept-license" ]; then confirm "Accetti la licenza CC BY 4.0 e vuoi scaricare i database?" "Do you accept the CC BY 4.0 licence and want to download the databases?" n || die "$(T 'Annullato.' 'Cancelled.')"; fi
    command -v gzip >/dev/null || die "gzip missing"
    mkdir -p "$GEO_DIR"; chmod 755 "$GEO_DIR"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    for kind in city asn; do
      got=0
      for offset in 0 1; do # current month, else previous (publication lag)
        ym="$(python3 -c "import datetime as d,sys;t=d.date.today().replace(day=1);t=(t-d.timedelta(days=1)).replace(day=1) if sys.argv[1]=='1' else t;print(t.strftime('%Y-%m'))" "$offset")"
        url="$BASE_URL/dbip-$kind-lite-$ym.mmdb.gz"
        if curl -fsSL -m 180 -o "$tmp/$kind.gz" "$url" 2>/dev/null && gzip -t "$tmp/$kind.gz" 2>/dev/null; then got=1; info "$url"; break; fi
      done
      [ "$got" = 1 ] || die "$(T "Download $kind non riuscito (rete/proxy?). Scarica i file manualmente e usa: ./aegisctl geoip use" "Download of $kind failed (network/proxy?). Download manually and use: ./aegisctl geoip use")"
      name="GeoLite2-$( [ "$kind" = city ] && echo City || echo ASN ).mmdb"
      gzip -dc "$tmp/$kind.gz" >"$tmp/$name"
      [ "$(wc -c <"$tmp/$name")" -gt 100000 ] || die "$name: $(T 'file troppo piccolo/corrotto' 'file too small/corrupt')"
      mv "$tmp/$name" "$GEO_DIR/$name"; chmod 644 "$GEO_DIR/$name"; ok "$name"
    done
    printf 'IP Geolocation by DB-IP (https://db-ip.com) — DB-IP Lite, CC BY 4.0\n' >"$GEO_DIR/ATTRIBUTION.txt"
    enable_overlay; apply ;;

  *) die "usage: aegisctl geoip [status|use PATH...|install-dbip [--accept-license]]" ;;
esac
