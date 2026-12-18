# shellcheck shell=bash
# Platform detection and prerequisite handling. Requires common.sh and stack.sh.

OS_KIND=""; OS_ID=""; OS_VERSION=""; OS_NAME=""; ARCH=""; PKG=""
ALLOW_INSTALL_DOCKER="${ALLOW_INSTALL_DOCKER:-0}"
WANT_DOCKER_GROUP="${WANT_DOCKER_GROUP:-0}"

detect_platform() {
  local u; u="$(uname -s 2>/dev/null || echo unknown)"
  case "$u" in Linux) OS_KIND=linux ;; Darwin) OS_KIND=macos ;; *) OS_KIND=other ;; esac
  case "$(uname -m 2>/dev/null)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) ARCH="$(uname -m 2>/dev/null || echo unknown)" ;;
  esac
  local osrel="${AEGIS_OS_RELEASE:-/etc/os-release}"
  if [ "$OS_KIND" = linux ] && [ -r "$osrel" ]; then
    # shellcheck disable=SC1090
    OS_ID="$(. "$osrel"; echo "${ID:-linux}")"
    OS_VERSION="$(. "$osrel"; echo "${VERSION_ID:-}")"
    OS_NAME="$(. "$osrel"; echo "${PRETTY_NAME:-$ID}")"
    case "$OS_ID" in ubuntu|debian|linuxmint|pop|raspbian|kali) PKG=apt ;; esac
    case " $(. "$osrel"; echo "${ID_LIKE:-}") " in *debian*|*ubuntu*) PKG="${PKG:-apt}" ;; esac
  elif [ "$OS_KIND" = macos ]; then
    OS_NAME="macOS $(sw_vers -productVersion 2>/dev/null || true)"
  else
    OS_NAME="$u"
  fi
  if grep -qi microsoft /proc/version 2>/dev/null; then OS_NAME="$OS_NAME (WSL)"; fi
  log "platform kind=$OS_KIND id=$OS_ID version=$OS_VERSION arch=$ARCH pkg=$PKG"
}

# Version-aware guidance. Nothing is hard-blocked except clearly unsupported old releases:
# the installer relies only on distribution packages (docker.io, compose v2, buildx) that
# exist under the same names on every supported Ubuntu release, so newer releases follow the
# same code path. Releases newer than the last one verified are accepted with a note.
OS_LAST_VERIFIED="26.04"
distro_support_note() {
  [ "$OS_ID" = ubuntu ] || return 0
  local major="${OS_VERSION%%.*}" minor="${OS_VERSION#*.}"
  case "$major$minor" in *[!0-9]*|"") return 0 ;; esac
  local num=$((10#$major * 100 + 10#$minor))
  if [ "$num" -lt 2204 ]; then
    warn "$(T "Ubuntu $OS_VERSION è fuori supporto: servono 22.04 o successive. Procedo, ma Docker Compose V2 potrebbe mancare nei repository." "Ubuntu $OS_VERSION is out of support: 22.04 or newer is required. Continuing, but Docker Compose V2 may be missing from the repositories.")"
  elif [ "$num" -gt 2604 ]; then
    info "$(T "Ubuntu $OS_VERSION è più recente dell’ultima release verificata ($OS_LAST_VERIFIED): stesso percorso di installazione, nessun blocco." "Ubuntu $OS_VERSION is newer than the last verified release ($OS_LAST_VERIFIED): same install path, no block.")"
  fi
}

check_platform() {
  step "$(T 'Verifica dell’ambiente' 'Checking the environment')"
  detect_platform
  ok "$OS_NAME · $ARCH"
  distro_support_note
  case "$ARCH" in amd64|arm64) ;; *) die "$(T "Architettura non supportata: $ARCH (servono amd64 o arm64)." "Unsupported architecture: $ARCH (amd64 or arm64 required).")" ;; esac
  [ "$OS_KIND" = other ] && die "$(T 'Sistema operativo non supportato: usa Linux o macOS (con Docker).' 'Unsupported operating system: use Linux or macOS (with Docker).')"
  if [ "$OS_KIND" = macos ]; then info "$(T 'macOS: le porte e le risorse sono quelle della VM Docker.' 'macOS: ports and resources are those of the Docker VM.')"; fi
  [ "$(id -u)" -eq 0 ] && warn "$(T 'Esecuzione come root: funziona, ma è consigliato un utente normale con sudo.' 'Running as root: this works, but a regular user with sudo is recommended.')"
  [ -f "$AEGIS_ROOT/docker-compose.yml" ] || die "$(T 'docker-compose.yml non trovato: esegui lo script dalla radice del repository.' 'docker-compose.yml not found: run the script from the repository root.')"
}

pkg_install() { # apt packages
  run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
}

# Privileged package/service changes need an explicit decision: the --install-docker flag,
# or an interactive "yes". `--yes` alone never installs system packages.
allow_privileged_install() {
  [ "${CHECK_ONLY:-0}" = 1 ] && return 1
  [ "$ALLOW_INSTALL_DOCKER" = 1 ] && return 0
  [ "$ASSUME_YES" = 1 ] && return 1
  confirm "$1" "$2" y
}

apt_has() { apt-cache policy "$1" 2>/dev/null | awk '/Candidate:/ {print $2}' | grep -qv '^(none)$'; }

ensure_basic_tools() {
  local missing=()
  command -v python3 >/dev/null 2>&1 || missing+=(python3)
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  [ ${#missing[@]} -eq 0 ] && { ok "python3, curl"; return 0; }
  if [ "$PKG" = apt ] && allow_privileged_install "Installare ${missing[*]} con apt (richiede sudo)?" "Install ${missing[*]} with apt (needs sudo)?"; then
    info "$(T 'Installo' 'Installing') ${missing[*]}"
    quiet run_priv apt-get update && quiet pkg_install "${missing[@]}" || die "$(T 'Installazione dipendenze fallita (vedi .aegis/install.log).' 'Dependency installation failed (see .aegis/install.log).')"
  else
    die "$(T "Dipendenze mancanti: ${missing[*]}. Installale e riesegui." "Missing dependencies: ${missing[*]}. Install them and re-run.")"
  fi
}

check_resources() {
  local mem_kb="" free_kb cpus
  [ -r /proc/meminfo ] && mem_kb="$(awk '/MemTotal/ {print $2}' /proc/meminfo)"
  cpus="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)"
  free_kb="$(df -Pk "$AEGIS_ROOT" 2>/dev/null | awk 'NR==2 {print $4}')"
  if [ -n "$mem_kb" ]; then
    if [ "$mem_kb" -lt 1500000 ]; then warn "$(T "RAM totale $((mem_kb/1024)) MiB: sotto il minimo consigliato (2 GiB)." "Total RAM $((mem_kb/1024)) MiB: below the recommended minimum (2 GiB).")"
    else ok "RAM $((mem_kb/1024)) MiB · CPU $cpus"; fi
  fi
  if [ -n "$free_kb" ]; then
    if [ "$free_kb" -lt 3000000 ]; then
      warn "$(T "Spazio libero $((free_kb/1024)) MiB: la build richiede circa 3 GiB." "Free disk $((free_kb/1024)) MiB: the build needs about 3 GiB.")"
    else ok "$(T 'Disco libero' 'Free disk') $((free_kb/1024/1024)) GiB"; fi
  fi
}

compose_ok() { "${DOCKER[@]}" compose version >/dev/null 2>&1 || sudo -n docker compose version >/dev/null 2>&1 || docker compose version >/dev/null 2>&1; }

# Compose V2 is missing from the Ubuntu archive on some releases (e.g. 26.04). Two fallbacks,
# both needing sudo and only used after the same consent as the Docker install itself:
#   1. the official Docker APT repository (GPG-signed), installing ONLY the compose/buildx
#      plugins (never docker-ce, which would conflict with docker.io);
#   2. the official release binary from GitHub, verified against its published SHA-256.
compose_install_docker_repo() {
  local codename="" key=/etc/apt/keyrings/docker.asc
  codename="$( . /etc/os-release 2>/dev/null; echo "${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}")"
  [ -n "$codename" ] || return 1
  [ "$OS_ID" = debian ] && local distro=debian || local distro=ubuntu
  curl -fsI "https://download.docker.com/linux/$distro/dists/$codename/Release" >/dev/null 2>&1 || { log "docker repo has no $distro/$codename"; return 1; }
  quiet run_priv install -m 0755 -d /etc/apt/keyrings || return 1
  quiet run_priv curl -fsSL "https://download.docker.com/linux/$distro/gpg" -o "$key" || return 1
  quiet run_priv chmod a+r "$key" || return 1
  printf 'deb [arch=%s signed-by=%s] https://download.docker.com/linux/%s %s stable\n' "$(dpkg --print-architecture)" "$key" "$distro" "$codename" \
    | run_priv tee /etc/apt/sources.list.d/docker.list >/dev/null || return 1
  quiet run_priv apt-get update || return 1
  quiet pkg_install docker-compose-plugin || return 1
  apt_has docker-buildx-plugin && { quiet pkg_install docker-buildx-plugin || true; }
  return 0
}

compose_install_binary() {
  local arch base="https://github.com/docker/compose/releases/latest/download" tmp name dest=/usr/local/lib/docker/cli-plugins
  case "$ARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) return 1 ;; esac
  name="docker-compose-linux-$arch"
  tmp="$(mktemp -d)" || return 1
  if curl -fsSL "$base/$name" -o "$tmp/$name" && curl -fsSL "$base/$name.sha256" -o "$tmp/$name.sha256" \
     && [ "$(awk '{print $1}' "$tmp/$name.sha256")" = "$(sha256sum "$tmp/$name" | awk '{print $1}')" ]; then
    quiet run_priv install -d -m 0755 "$dest" && quiet run_priv install -m 0755 "$tmp/$name" "$dest/docker-compose" || { rm -rf "$tmp"; return 1; }
    rm -rf "$tmp"; return 0
  fi
  rm -rf "$tmp"; return 1
}

ensure_compose_plugin() {
  compose_ok && return 0
  [ "$PKG" = apt ] || return 1
  info "$(T 'Compose V2 non è nei repository della distribuzione: provo il repository APT ufficiale Docker (solo plugin).' 'Compose V2 is not in the distribution repositories: trying the official Docker APT repository (plugins only).')"
  compose_install_docker_repo && compose_ok && return 0
  info "$(T 'Provo il binario ufficiale Compose (verificato con SHA-256).' 'Trying the official Compose binary (SHA-256 verified).')"
  compose_install_binary && compose_ok && return 0
  hint "$(T 'Installazione automatica di Compose non riuscita: segui https://docs.docker.com/engine/install/ubuntu/ (docker-compose-plugin) e riesegui.' 'Automatic Compose installation failed: follow https://docs.docker.com/engine/install/ubuntu/ (docker-compose-plugin) and re-run.')"
  return 1
}

docker_install_apt() {
  local pkgs=(docker.io) c
  for c in docker-compose-v2 docker-compose-plugin; do if apt_has "$c"; then pkgs+=("$c"); break; fi; done
  apt_has docker-buildx && pkgs+=(docker-buildx)
  [ ${#pkgs[@]} -ge 2 ] || { apt_has docker-compose && pkgs+=(docker-compose); }
  info "$(T 'Pacchetti della distribuzione:' 'Distribution packages:') ${pkgs[*]}"
  quiet run_priv apt-get update || return 1
  quiet pkg_install "${pkgs[@]}" || return 1
  ensure_compose_plugin || true
}

docker_manual_help() {
  hint "$(T 'Installazione automatica disponibile solo per Debian/Ubuntu. Guida ufficiale:' 'Automatic installation is only available on Debian/Ubuntu. Official guide:') https://docs.docker.com/engine/install/"
  if [ "$OS_KIND" = macos ]; then hint "$(T 'Su macOS installa Docker Desktop, OrbStack o Colima, poi riesegui.' 'On macOS install Docker Desktop, OrbStack or Colima, then re-run.')"; fi
}

ensure_docker() {
  step "$(T 'Docker e Docker Compose' 'Docker and Docker Compose')"
  local need=()
  command -v docker >/dev/null 2>&1 || need+=(docker)
  if command -v docker >/dev/null 2>&1; then
    "${DOCKER[@]}" compose version >/dev/null 2>&1 || need+=(compose)
  fi
  if [ ${#need[@]} -gt 0 ]; then
    warn "$(T "Mancano: ${need[*]}" "Missing: ${need[*]}")"
    if [ "$PKG" = apt ] && allow_privileged_install "Installare Docker Engine e Compose V2 dai pacchetti della distribuzione (richiede sudo)?" "Install Docker Engine and Compose V2 from your distribution's packages (needs sudo)?"; then
      docker_install_apt || { err "$(T 'Installazione Docker fallita (vedi .aegis/install.log).' 'Docker installation failed (see .aegis/install.log).')"; docker_manual_help; DIE_CODE=20; die "$(T 'Impossibile proseguire senza Docker.' 'Cannot continue without Docker.')"; }
      ok "$(T 'Docker installato' 'Docker installed')"
    else
      docker_manual_help; [ "$PKG" = apt ] && hint "$(T 'Per installarli automaticamente: ./install.sh --install-docker (usa sudo e apt).' 'To install them automatically: ./install.sh --install-docker (uses sudo and apt).')"
      DIE_CODE=20; die "$(T 'Docker/Compose V2 richiesti. Installali e riesegui ./install.sh.' 'Docker/Compose V2 required. Install them and re-run ./install.sh.')"
    fi
  else
    ok "$(T 'Docker e Compose già presenti' 'Docker and Compose already present')"
  fi
  # Daemon + permissions
  local rc=0
  docker_access || rc=$?
  if [ "$rc" = 3 ] && [ "$OS_KIND" = linux ] && command -v systemctl >/dev/null 2>&1; then
    warn "$(T 'Il servizio Docker non risponde.' 'The Docker service is not responding.')"
    if allow_privileged_install "Avviare e abilitare il servizio docker con systemctl (richiede sudo)?" "Start and enable the docker service with systemctl (needs sudo)?"; then
      quiet run_priv systemctl enable --now docker || true
      sleep 3; rc=0; docker_access || rc=$?
    fi
  fi
  case "$rc" in
    0) : ;;
    4|3) handle_docker_permissions "$rc" ;;
    *) DIE_CODE=21; die "$(T 'Docker non utilizzabile.' 'Docker is not usable.')" ;;
  esac
  if [ "${DOCKER[0]}" = sudo ]; then
    ok "$(T 'Docker raggiungibile tramite sudo (nessuna modifica permanente ai privilegi)' 'Docker reachable via sudo (no permanent privilege change)')"
  else
    ok "$(T 'Daemon Docker raggiungibile' 'Docker daemon reachable')"
  fi
  "${DOCKER[@]}" compose version >/dev/null 2>&1 || { [ "$PKG" = apt ] && allow_privileged_install "Installare il plugin Docker Compose V2 (richiede sudo)?" "Install the Docker Compose V2 plugin (needs sudo)?" && ensure_compose_plugin; } || true
  "${DOCKER[@]}" compose version >/dev/null 2>&1 || { DIE_CODE=22; die "$(T 'Docker Compose V2 non disponibile (comando `docker compose`).' 'Docker Compose V2 is not available (`docker compose` command).')"; }
  ok "Compose $("${DOCKER[@]}" compose version --short 2>/dev/null || true)"
  # Buildx: its absence triggers the "legacy builder is deprecated" warning.
  if ! "${DOCKER[@]}" buildx version >/dev/null 2>&1; then
    warn "$(T 'Docker Buildx assente: Docker usa il vecchio builder (avviso «DEPRECATED: legacy builder»).' 'Docker Buildx is missing: Docker falls back to the legacy builder ("DEPRECATED: legacy builder" warning).')"
    if [ "$PKG" = apt ] && apt_has docker-buildx && allow_privileged_install "Installare docker-buildx (richiede sudo)?" "Install docker-buildx (needs sudo)?"; then
      quiet pkg_install docker-buildx && ok "docker-buildx" || warn "$(T 'Installazione buildx non riuscita: la build funziona comunque con il builder classico.' 'buildx installation failed: the build still works with the classic builder.')"
    else
      info "$(T 'Procedo con il builder classico: la build funziona, solo con un avviso.' 'Continuing with the classic builder: the build works, just with a warning.')"
    fi
  else
    ok "Buildx"
  fi
}

handle_docker_permissions() {
  local user; user="${SUDO_USER:-${USER:-$(id -un)}}"
  warn "$(T "L’utente '$user' non può usare il socket Docker." "User '$user' cannot use the Docker socket.")"
  info "$(T 'Opzione A (predefinita): uso sudo solo per i comandi Docker. Nessuna modifica permanente.' 'Option A (default): use sudo for Docker commands only. No permanent change.')"
  info "$(T 'Opzione B: aggiungere l’utente al gruppo docker (--docker-group). ATTENZIONE: chi è nel gruppo docker ha di fatto privilegi di root sull’host.' 'Option B: add the user to the docker group (--docker-group). WARNING: docker group members are effectively root on the host.')"
  priv_init
  if [ "$SUDO" = none ]; then
    hint "$(T 'Esegui come root, installa sudo oppure chiedi all’amministratore di aggiungerti al gruppo docker.' 'Run as root, install sudo, or ask an administrator to add you to the docker group.')"
    DIE_CODE=23; die "$(T 'Permessi Docker insufficienti.' 'Insufficient Docker permissions.')"
  fi
  if [ "$WANT_DOCKER_GROUP" = 1 ] || { [ "$ASSUME_YES" != 1 ] && [ -t 0 ] && confirm "Aggiungere '$user' al gruppo docker (equivale a root sull’host)?" "Add '$user' to the docker group (equivalent to root on this host)?" n; }; then
    quiet run_priv usermod -aG docker "$user" && ok "$(T "'$user' aggiunto al gruppo docker." "'$user' added to the docker group.")" \
      && NEED_RELOGIN=1
  fi
  if sudo docker info >/dev/null 2>&1; then DOCKER=(sudo docker); else
    DIE_CODE=23; die "$(T 'Neppure sudo docker funziona: verifica che il servizio sia attivo.' 'Even sudo docker fails: check that the service is running.')"
  fi
}

check_ports() {
  step "$(T 'Porte' 'Ports')"
  local flags=()
  stack_running && flags+=(--ignore-listening)
  if env_tool ports ${flags[@]+"${flags[@]}"} >/dev/null 2>&1; then ok "$(T 'Nessun conflitto di porte' 'No port conflicts')"; return 0; fi
  env_tool ports ${flags[@]+"${flags[@]}"} | sed 's/^/  ! /' >&2 || true
  if confirm "Assegno porte libere alternative a quelle occupate (modifica solo le AEGIS_*_PORT in .env)?" "Assign free alternative ports to the busy ones (only changes AEGIS_*_PORT in .env)?" y; then
    env_tool ports ${flags[@]+"${flags[@]}"} --remap | sed 's/^/  • /'
  else
    DIE_CODE=30; die "$(T 'Porte occupate: libera le porte o modifica .env, poi riesegui.' 'Ports busy: free them or edit .env, then re-run.')"
  fi
}
