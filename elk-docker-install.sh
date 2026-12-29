#!/usr/bin/env bash
#
# Docker + Elastic Stack installer (Elasticsearch, Kibana, Fleet Server)
# Works on Debian, Ubuntu and derivatives (Mint, Pop!_OS, ...), amd64 only.
# Safe to re-run: an existing installation keeps its passwords and data.
# License: MIT
#
# Usage:   sudo bash elk-docker-install.sh [--yes] [--renew-certs]
#
#   --yes           skip the confirmation prompt
#   --renew-certs   on an existing installation: issue new TLS certificates
#                   (same CA) for the current address and restart the stack
#
# Optional environment variables:
#   STACK_VERSION      Elastic Stack version                  (default: 9.6.0)
#   ELK_NODES          Elasticsearch nodes, 1 or 3            (default: 3 with >= 16GB RAM, else 1)
#   ELK_HOST           IP or DNS name clients use to reach it (default: primary IPv4 address)
#   ELK_DIR            Installation directory                 (default: /opt/elk)
#   BIND_ADDRESS       Address the ports are published on     (default: 0.0.0.0)
#   ELK_USERNS_REMAP   auto | yes | no                        (default: auto = only on a fresh Docker install)
#   ELK_SKIP_FLEET     yes to skip the Fleet Server setup     (default: no)
#   ELK_ASSUME_YES     yes to skip the confirmation prompt    (same as --yes)
#   ELASTIC_PASSWORD / KIBANA_PASSWORD   preset passwords for a new installation
#
# Cluster spread over several hosts (this is what debian13-elk-docker.sh --cluster uses):
#   ELK_ROLE           all | es | kibana                      (default: all = everything on this host)
#   ELK_NODE_NAME      es role: the name of this node, for example es01
#   ELK_ES_HOSTS       es and kibana role: every node as name=ip, for example
#                      es01=10.0.0.11,es02=10.0.0.12,es03=10.0.0.13
#   ELK_FORCE          yes to upgrade a node although the cluster is not green
#   These roles expect their certificates in $ELK_DIR/certs/<name>/ (ca/ca.crt,
#   <name>/<name>.crt, <name>/<name>.key); the README describes the layout.

set -Eeuo pipefail

DEFAULT_STACK_VERSION="9.6.0"

ELK_DIR="${ELK_DIR:-/opt/elk}"
ENV_FILE="$ELK_DIR/.env"
COMPOSE_FILE="$ELK_DIR/docker-compose.yml"
CA_FILE="$ELK_DIR/ca.crt"
LOG_FILE="${ELK_LOG_FILE:-/var/log/elk-install.log}"
ASSUME_YES="${ELK_ASSUME_YES:-no}"
USERNS_MODE="${ELK_USERNS_REMAP:-auto}"
SKIP_FLEET="${ELK_SKIP_FLEET:-no}"
ELK_HOST_FROM_ENV="${ELK_HOST:-}"
RENEW_CERTS="no"

for arg in "$@"; do
  case "$arg" in
  -y | --yes) ASSUME_YES="yes" ;;
  --renew-certs) RENEW_CERTS="yes" ;;
  -h | --help)
    if [ -f "$0" ]; then
      sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'
    else
      echo "Usage: elk-docker-install.sh [--yes] [--renew-certs]  (options are described in the README)"
    fi
    exit 0
    ;;
  *)
    echo "Unknown option: $arg (see --help)" >&2
    exit 1
    ;;
  esac
done

# ---------------------------------------------------------------- output ----

if [ -t 1 ]; then
  YW=$'\033[33m' BL=$'\033[36m' RD=$'\033[01;31m' GN=$'\033[1;92m' CL=$'\033[m'
  IS_TTY="yes"
else
  YW="" BL="" RD="" GN="" CL=""
  IS_TTY="no"
fi

msg_info() {
  if [ "$IS_TTY" = "yes" ]; then printf '  %s%s...%s' "$YW" "$1" "$CL"; else printf '  ... %s\n' "$1"; fi
}
msg_ok() {
  if [ "$IS_TTY" = "yes" ]; then printf '\r\033[K'; fi
  printf '  ✅ %s%s%s\n' "$GN" "$1" "$CL"
}
msg_warn() {
  if [ "$IS_TTY" = "yes" ]; then printf '\r\033[K'; fi
  printf '  ⚠️  %s%s%s\n' "$YW" "$1" "$CL"
}
msg_error() {
  if [ "$IS_TTY" = "yes" ]; then printf '\r\033[K'; fi
  printf '  ❌ %s%s%s\n' "$RD" "$1" "$CL" >&2
}
die() {
  msg_error "$1"
  exit 1
}

TMP_FILES=()
cleanup() {
  if [ "${#TMP_FILES[@]}" -gt 0 ]; then rm -f "${TMP_FILES[@]}"; fi
}
trap cleanup EXIT

on_error() {
  local code="$1" line="$2"
  msg_error "Installation failed (line $line, exit code $code)"
  if [ -s "$LOG_FILE" ]; then
    echo -e "\n  Last lines of $LOG_FILE:" >&2
    tail -n 25 "$LOG_FILE" | sed 's/^/    /' >&2
  fi
  exit "$code"
}
trap 'on_error $? $LINENO' ERR

# Run a command with its output going to the log file only.
quiet() { "$@" >>"$LOG_FILE" 2>&1; }

header_info() {
  if [ "$IS_TTY" = "yes" ]; then clear; fi
  cat <<"EOF"
    ____       __    _                   ________    __ __
   / __ \___  / /_  (_)___ _____        / ____/ /   / //_/
  / / / / _ \/ __ \/ / __ `/ __ \______/ __/ / /   / ,<
 / /_/ /  __/ /_/ / / /_/ / / / /_____/ /___/ /___/ /| |
/_____/\___/_.___/_/\__,_/_/ /_/     /_____/_____/_/ |_|

      DEBIAN-based + DOCKER + ELASTIC STACK

EOF
}

# ---------------------------------------------------------- .env helpers ----

env_get() {
  if [ -f "$ENV_FILE" ]; then sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1; fi
}
env_set() {
  if grep -q "^$1=" "$ENV_FILE"; then
    sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"
  else
    echo "$1=$2" >>"$ENV_FILE"
  fi
}
# Ordinary setting: environment variable, then existing .env, then default.
pick() {
  local value="${!1:-}"
  if [ -z "$value" ]; then value="$(env_get "$1")"; fi
  echo "${value:-$2}"
}
# Secret: an existing .env always wins, so a re-run never changes credentials.
keep() {
  local value
  value="$(env_get "$1")"
  if [ -z "$value" ]; then value="${!1:-}"; fi
  echo "${value:-$2}"
}
random_string() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }

# ---------------------------------------------------------------- checks ----

header_info

if [ "$(id -u)" -ne 0 ]; then
  die "Please run this script as root: sudo bash $0"
fi
: >>"$LOG_FILE"
chmod 600 "$LOG_FILE"
echo "===== $(date -Is) elk-docker-install start =====" >>"$LOG_FILE"

if [ "$(dpkg --print-architecture 2>/dev/null)" != "amd64" ]; then
  die "This script only supports amd64 (detected: $(uname -m))"
fi

[ -f /etc/os-release ] || die "Cannot detect OS: /etc/os-release not found"
# shellcheck disable=SC1091
source /etc/os-release
if [[ ! "${ID:-}" =~ ^(debian|ubuntu)$ ]] && [[ ! "${ID_LIKE:-}" =~ (debian|ubuntu) ]]; then
  die "This script only works on Debian-based distributions (detected: ${PRETTY_NAME:-unknown})"
fi
msg_ok "Detected: ${PRETTY_NAME}"

EXISTING="no"
if [ -f "$ENV_FILE" ]; then EXISTING="yes"; fi

TOTAL_MEM_MB=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo)
if [ "$TOTAL_MEM_MB" -lt 3500 ]; then
  die "Insufficient RAM: ${TOTAL_MEM_MB}MB detected, at least 4GB is required (8GB+ recommended)"
fi
msg_ok "RAM: ${TOTAL_MEM_MB}MB"

if [ "$EXISTING" = "no" ]; then
  AVAIL_GB=$(df -BG --output=avail /var/lib | tail -n 1 | tr -dc '0-9')
  if [ "$AVAIL_GB" -lt 20 ]; then
    die "Insufficient disk space: ${AVAIL_GB}GB free under /var/lib, at least 20GB is required (50GB+ recommended)"
  fi
  msg_ok "Disk space: ${AVAIL_GB}GB available"
fi

if [ "$(date +%Y)" -lt 2025 ]; then
  die "System clock is wrong ($(date)). Fix it first, certificates depend on it: timedatectl set-ntp true"
fi

# --------------------------------------------------------- configuration ----

ROLE="$(pick ELK_ROLE "all")"
case "$ROLE" in
all | es | kibana) ;;
*) die "ELK_ROLE must be all, es or kibana (got: $ROLE)" ;;
esac
if [ "$EXISTING" = "yes" ]; then
  STORED_ROLE="$(env_get ELK_ROLE)"
  if [ "$ROLE" != "${STORED_ROLE:-all}" ]; then
    die "Existing installation has the role '${STORED_ROLE:-all}'; changing it to '$ROLE' is not supported"
  fi
fi
OLD_STACK_VERSION="$(env_get STACK_VERSION)"

# Cluster roles: the Elasticsearch nodes of the cluster, as name=ip pairs.
NODE_NAME=""
ES_HOSTS_SPEC=""
ES_HOST_NAMES=()
ES_HOST_IPS=()
if [ "$ROLE" != "all" ]; then
  ES_HOSTS_SPEC="$(pick ELK_ES_HOSTS "")"
  [ -n "$ES_HOSTS_SPEC" ] || die "ELK_ROLE=$ROLE needs ELK_ES_HOSTS, for example es01=10.0.0.11,es02=10.0.0.12,es03=10.0.0.13"
  IFS=',' read -r -a ES_HOST_ENTRIES <<<"${ES_HOSTS_SPEC// /}"
  for entry in "${ES_HOST_ENTRIES[@]}"; do
    if [[ ! "$entry" =~ ^[a-z][a-z0-9-]*=[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      die "ELK_ES_HOSTS entries must look like es01=10.0.0.11 (got: $entry)"
    fi
    ES_HOST_NAMES+=("${entry%%=*}")
    ES_HOST_IPS+=("${entry#*=}")
  done
fi

if [ "$ROLE" = "all" ]; then
  if [ "$EXISTING" = "yes" ]; then
    # Installations made by older versions of this script always had 3 nodes.
    DEFAULT_NODES="$(env_get ELK_NODES)"
    DEFAULT_NODES="${DEFAULT_NODES:-3}"
  elif [ "$TOTAL_MEM_MB" -ge 15000 ]; then
    DEFAULT_NODES="3"
  else
    DEFAULT_NODES="1"
  fi
  NODES="${ELK_NODES:-$DEFAULT_NODES}"
  case "$NODES" in
  1) ES_NODES=(es01) ;;
  3) ES_NODES=(es01 es02 es03) ;;
  *) die "ELK_NODES must be 1 or 3 (got: $NODES)" ;;
  esac
  if [ "$EXISTING" = "yes" ] && [ "$NODES" != "$DEFAULT_NODES" ]; then
    die "Existing installation has $DEFAULT_NODES node(s); changing the node count of an existing cluster is not supported"
  fi
  if [ "$NODES" = "3" ] && [ "$TOTAL_MEM_MB" -lt 15000 ]; then
    msg_warn "3 Elasticsearch nodes with ${TOTAL_MEM_MB}MB RAM leave little headroom; 16GB+ is recommended (or ELK_NODES=1)"
  fi
else
  NODES="${#ES_HOST_NAMES[@]}"
  ES_NODES=()
  if [ "$ROLE" = "es" ]; then
    NODE_NAME="$(pick ELK_NODE_NAME "")"
    [[ " ${ES_HOST_NAMES[*]} " == *" $NODE_NAME "* ]] && [ -n "$NODE_NAME" ] ||
      die "ELK_ROLE=es needs ELK_NODE_NAME set to one of: ${ES_HOST_NAMES[*]}"
    ES_NODES=("$NODE_NAME")
    SKIP_FLEET="yes"
  fi
fi
if [ "$RENEW_CERTS" = "yes" ] && [ "$EXISTING" != "yes" ]; then
  die "--renew-certs needs an existing installation in $ELK_DIR"
fi

if [ "$ROLE" = "es" ]; then
  # The host runs nothing but this node: leave 1GB for the system.
  DEFAULT_ES_MEM="$((TOTAL_MEM_MB - 1024))m"
elif [ "$NODES" = "3" ]; then
  if [ "$TOTAL_MEM_MB" -ge 15000 ]; then DEFAULT_ES_MEM="2g"; else DEFAULT_ES_MEM="1536m"; fi
else
  if [ "$TOTAL_MEM_MB" -ge 7500 ]; then DEFAULT_ES_MEM="4g"; else DEFAULT_ES_MEM="2g"; fi
fi

HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}' || true)"
if [ -z "$HOST_IP" ]; then HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"; fi
[ -n "$HOST_IP" ] || die "Could not detect an IPv4 address; set ELK_HOST=<ip-or-name> and run again"

STACK_VERSION="$(pick STACK_VERSION "$DEFAULT_STACK_VERSION")"
ELK_HOST="$(pick ELK_HOST "$HOST_IP")"
if [ "$RENEW_CERTS" = "yes" ] && [ -z "$ELK_HOST_FROM_ENV" ] && [ "$ELK_HOST" != "$HOST_IP" ] &&
  [[ "$ELK_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ! grep -qF "inet ${ELK_HOST}/" <<<"$(ip -4 addr show 2>/dev/null)"; then
  # The stored address no longer belongs to this host: follow the new one.
  ELK_HOST="$HOST_IP"
fi
CLUSTER_NAME="$(pick CLUSTER_NAME "docker-cluster")"
LICENSE="$(pick LICENSE "basic")"
BIND_ADDRESS="$(pick BIND_ADDRESS "0.0.0.0")"
ES_PORT="$(pick ES_PORT "9200")"
KIBANA_PORT="$(pick KIBANA_PORT "5601")"
FLEET_PORT="$(pick FLEET_PORT "8220")"
ES_MEM_LIMIT="$(pick ES_MEM_LIMIT "$DEFAULT_ES_MEM")"
KIBANA_MEM_LIMIT="$(pick KIBANA_MEM_LIMIT "1536m")"
FLEET_MEM_LIMIT="$(pick FLEET_MEM_LIMIT "1g")"

case "$BIND_ADDRESS" in
0.0.0.0 | 127.0.0.1) API_HOST="localhost" ;;
*) API_HOST="$BIND_ADDRESS" ;;
esac

echo
echo "  ${BL}Installation plan${CL}"
if [ "$RENEW_CERTS" = "yes" ]; then
  echo "    • Mode:           renew TLS certificates (all containers are restarted)"
elif [ "$EXISTING" = "yes" ]; then
  echo "    • Mode:           update existing installation (credentials and data are kept)"
else
  echo "    • Mode:           new installation"
fi
echo "    • Elastic Stack:  ${STACK_VERSION}"
case "$ROLE" in
es)
  echo "    • Role:           Elasticsearch node ${NODE_NAME} of ${NODES} (${ES_HOSTS_SPEC})"
  echo "    • Elasticsearch:  https://${ELK_HOST}:${ES_PORT}, ${ES_MEM_LIMIT} memory limit"
  ;;
kibana)
  echo "    • Role:           Kibana and Fleet Server for the cluster ${ES_HOSTS_SPEC}"
  ;;
*)
  echo "    • Elasticsearch:  ${NODES} node(s), ${ES_MEM_LIMIT} memory limit each"
  ;;
esac
if [ "$ROLE" != "es" ]; then
  echo "    • Kibana:         https://${ELK_HOST}:${KIBANA_PORT}"
  echo "    • Fleet Server:   $([ "$SKIP_FLEET" = "yes" ] && echo "skipped" || echo "https://${ELK_HOST}:${FLEET_PORT}")"
fi
echo "    • Directory:      ${ELK_DIR}"
echo

if [ "$ASSUME_YES" != "yes" ]; then
  REPLY=""
  if [ -t 0 ]; then
    read -r -p "  Do you want to proceed? (y/N): " -n 1 REPLY
  elif [ -r /dev/tty ]; then
    read -r -p "  Do you want to proceed? (y/N): " -n 1 REPLY </dev/tty
  else
    die "No terminal available for the confirmation prompt; run with --yes"
  fi
  echo
  if [[ ! "$REPLY" =~ ^[Yy]$ ]]; then
    echo "  Installation cancelled"
    exit 0
  fi
fi

# ----------------------------------------------------------------- packages ----

export DEBIAN_FRONTEND=noninteractive

msg_info "Installing prerequisites"
quiet apt-get update
quiet apt-get install -y ca-certificates curl openssl iproute2
msg_ok "Prerequisites installed"

DOCKER_PREEXISTING="yes"
if ! command -v docker >/dev/null 2>&1; then
  DOCKER_PREEXISTING="no"
  msg_info "Installing Docker (this may take a few minutes)"

  if [[ "${ID}" == "ubuntu" ]] || [[ "${ID_LIKE:-}" =~ ubuntu ]]; then
    DOCKER_DISTRO="ubuntu"
    DOCKER_CODENAME="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  else
    DOCKER_DISTRO="debian"
    DOCKER_CODENAME="${DEBIAN_CODENAME:-${VERSION_CODENAME:-}}"
  fi
  if [ -z "$DOCKER_CODENAME" ] ||
    ! curl -fsSI "https://download.docker.com/linux/${DOCKER_DISTRO}/dists/${DOCKER_CODENAME}/Release" >/dev/null 2>&1; then
    die "Docker has no packages for ${DOCKER_DISTRO} '${DOCKER_CODENAME}'. Install Docker manually, then run this script again."
  fi

  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL "https://download.docker.com/linux/${DOCKER_DISTRO}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${DOCKER_DISTRO} ${DOCKER_CODENAME} stable" \
    >/etc/apt/sources.list.d/docker.list

  # Configure the daemon before its first start so no data is created
  # outside the remapped namespace.
  if [ "$USERNS_MODE" != "no" ] && [ ! -e /etc/docker/daemon.json ]; then
    mkdir -p /etc/docker
    cat >/etc/docker/daemon.json <<'DOCKER_EOF'
{
  "userns-remap": "default",
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  }
}
DOCKER_EOF
  fi

  quiet apt-get update
  quiet apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  msg_ok "Docker installed"
else
  msg_ok "Docker already installed: $(docker --version | awk '{print $3}' | tr -d ',')"
fi

quiet systemctl enable --now docker
if ! docker compose version >/dev/null 2>&1; then
  die "The Docker Compose plugin is missing. Install 'docker-compose-plugin' (or 'docker-compose-v2'), then run this script again."
fi

# ---------------------------------------------------------- userns-remap ----

if grep -qs '"userns-remap"' /etc/docker/daemon.json; then
  msg_ok "Docker userns-remap is enabled"
elif [ "$USERNS_MODE" = "no" ]; then
  msg_ok "Docker userns-remap not requested"
elif [ "$USERNS_MODE" = "auto" ] && [ "$DOCKER_PREEXISTING" = "yes" ]; then
  msg_warn "Docker was already installed: leaving its configuration alone (userns-remap not enabled)"
elif [ -e /etc/docker/daemon.json ]; then
  msg_warn "/etc/docker/daemon.json already exists and was not changed; add \"userns-remap\": \"default\" yourself"
else
  # ELK_USERNS_REMAP=yes on a host that already had Docker without a daemon.json.
  mkdir -p /etc/docker
  echo '{ "userns-remap": "default" }' >/etc/docker/daemon.json
  quiet systemctl restart docker
  msg_warn "Docker userns-remap enabled; containers and images created before this are hidden until it is removed"
fi

# ----------------------------------------------------------------- kernel ----

CURRENT_MAP_COUNT="$(sysctl -n vm.max_map_count)"
if [ "$CURRENT_MAP_COUNT" -lt 262144 ]; then
  echo 'vm.max_map_count=262144' >/etc/sysctl.d/99-elasticsearch.conf
  quiet sysctl -w vm.max_map_count=262144
  msg_ok "Kernel parameter set: vm.max_map_count=262144"
else
  msg_ok "Kernel parameter vm.max_map_count=${CURRENT_MAP_COUNT} is sufficient"
fi

if command -v timedatectl >/dev/null 2>&1 &&
  [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" != "yes" ]; then
  msg_warn "System clock is not NTP-synchronized (now: $(date)); enable it with: timedatectl set-ntp true"
fi

# ---------------------------------------------------------- configuration ----

msg_info "Writing configuration to ${ELK_DIR}"

ELASTIC_PASSWORD="$(keep ELASTIC_PASSWORD "$(random_string 20)")"
KIBANA_PASSWORD="$(keep KIBANA_PASSWORD "$(random_string 20)")"
SAVED_OBJECTS_KEY="$(keep XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY "$(openssl rand -hex 16)")"
SECURITY_KEY="$(keep XPACK_SECURITY_ENCRYPTIONKEY "$(openssl rand -hex 16)")"
REPORTING_KEY="$(keep XPACK_REPORTING_ENCRYPTIONKEY "$(openssl rand -hex 16)")"
FLEET_SERVICE_TOKEN="$(env_get FLEET_SERVICE_TOKEN)"
COMPOSE_PROFILES_VALUE="$(env_get COMPOSE_PROFILES)"

mkdir -p "$ELK_DIR"
chmod 755 "$ELK_DIR"
if [ "$EXISTING" = "yes" ]; then
  cp -p "$ENV_FILE" "$ENV_FILE.bak"
  if [ -f "$COMPOSE_FILE" ]; then cp -p "$COMPOSE_FILE" "$COMPOSE_FILE.bak"; fi
fi

umask 077
cat >"$ENV_FILE" <<ENV_EOF
# Generated by elk-docker-install.sh. Re-running the installer keeps these values.

# Password for the 'elastic' superuser
ELASTIC_PASSWORD=${ELASTIC_PASSWORD}

# Password for the internal 'kibana_system' user
KIBANA_PASSWORD=${KIBANA_PASSWORD}

# Version of the Elastic Stack (change it, then: docker compose pull && docker compose up -d)
STACK_VERSION=${STACK_VERSION}

# Number of Elasticsearch nodes (do not change on an existing cluster)
ELK_NODES=${NODES}

# What this host runs: all, or one part of a cluster spread over several hosts
# (es = one Elasticsearch node, kibana = Kibana and Fleet Server)
ELK_ROLE=${ROLE}
ELK_NODE_NAME=${NODE_NAME}
ELK_ES_HOSTS=${ES_HOSTS_SPEC}

# IP address or DNS name that browsers and Elastic Agents use to reach this host
ELK_HOST=${ELK_HOST}

CLUSTER_NAME=${CLUSTER_NAME}

# 'basic' or 'trial' (30-day trial of the paid features)
LICENSE=${LICENSE}

# Host address and ports the services are published on.
# Note: ports published by Docker are NOT filtered by ufw.
BIND_ADDRESS=${BIND_ADDRESS}
ES_PORT=${ES_PORT}
KIBANA_PORT=${KIBANA_PORT}
FLEET_PORT=${FLEET_PORT}

# Memory limits per container (Elasticsearch uses half of its limit as heap)
ES_MEM_LIMIT=${ES_MEM_LIMIT}
KIBANA_MEM_LIMIT=${KIBANA_MEM_LIMIT}
FLEET_MEM_LIMIT=${FLEET_MEM_LIMIT}

# Kibana encryption keys (32+ characters)
XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY=${SAVED_OBJECTS_KEY}
XPACK_SECURITY_ENCRYPTIONKEY=${SECURITY_KEY}
XPACK_REPORTING_ENCRYPTIONKEY=${REPORTING_KEY}

# Fleet Server (filled in by the installer; COMPOSE_PROFILES=fleet enables the container)
FLEET_SERVICE_TOKEN=${FLEET_SERVICE_TOKEN}
COMPOSE_PROFILES=${COMPOSE_PROFILES_VALUE}
ENV_EOF
umask 022

# Names and addresses the TLS certificates are valid for.
SAN_DNS=()
SAN_IPS=("$HOST_IP")
for candidate in "$(hostname -s 2>/dev/null || true)" "$(hostname -f 2>/dev/null || true)" "$ELK_HOST"; do
  [ -n "$candidate" ] || continue
  if [[ "$candidate" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    [[ " ${SAN_IPS[*]} " == *" $candidate "* ]] || SAN_IPS+=("$candidate")
  elif [[ "$candidate" != "localhost" ]] && [[ " ${SAN_DNS[*]:-} " != *" $candidate "* ]]; then
    SAN_DNS+=("$candidate")
  fi
done

{
  echo "instances:"
  for instance in "${ES_NODES[@]}" kibana fleet-server; do
    echo "  - name: ${instance}"
    echo "    dns:"
    echo "      - ${instance}"
    echo "      - localhost"
    for dns in "${SAN_DNS[@]:-}"; do
      if [ -n "$dns" ]; then echo "      - ${dns}"; fi
    done
    echo "    ip:"
    echo "      - 127.0.0.1"
    for ip in "${SAN_IPS[@]}"; do
      echo "      - ${ip}"
    done
  done
} >"$ELK_DIR/instances.yml"

# Cluster roles get their certificates as files instead of creating them.
# Inside the containers they must belong to root, which is another user on
# the host when Docker remaps user namespaces.
ROLE_CERTS=()
if [ "$ROLE" = "es" ]; then ROLE_CERTS=("$NODE_NAME"); fi
if [ "$ROLE" = "kibana" ]; then ROLE_CERTS=(kibana fleet-server); fi
if [ "$ROLE" != "all" ]; then
  rm -f "$ELK_DIR/instances.yml"
  for name in "${ROLE_CERTS[@]}"; do
    for file in "ca/ca.crt" "$name/$name.crt" "$name/$name.key"; do
      [ -s "$ELK_DIR/certs/$name/$file" ] || die "Missing certificate file: $ELK_DIR/certs/$name/$file"
    done
  done
  CERT_OWNER="0"
  if grep -qs '"userns-remap"' /etc/docker/daemon.json; then
    CERT_OWNER="$(awk -F: '$1 == "dockremap" {print $2; exit}' /etc/subuid)"
    [ -n "$CERT_OWNER" ] || die "Docker userns-remap is enabled but /etc/subuid has no dockremap entry"
  fi
  chown -R "$CERT_OWNER:$CERT_OWNER" "$ELK_DIR/certs"
  find "$ELK_DIR/certs" -type d -exec chmod 750 {} \;
  find "$ELK_DIR/certs" -type f -exec chmod 640 {} \;
  chmod 755 "$ELK_DIR/certs"
  cp "$ELK_DIR/certs/${ROLE_CERTS[0]}/ca/ca.crt" "$CA_FILE"
  chmod 644 "$CA_FILE"
  if [ -d "$ELK_DIR/ca" ]; then
    # The CA private key, when it is kept on this host: root only.
    chown -R root:root "$ELK_DIR/ca"
    chmod 700 "$ELK_DIR/ca"
    find "$ELK_DIR/ca" -type f -exec chmod 600 {} \;
  fi
fi

# Settings every Elasticsearch node has, whatever the layout.
es_common() {
  local name="$1"
  cat <<EOF
      - ELASTIC_PASSWORD=\${ELASTIC_PASSWORD}
      - bootstrap.memory_lock=true
      - xpack.security.enabled=true
      - xpack.security.http.ssl.enabled=true
      - xpack.security.http.ssl.key=certs/${name}/${name}.key
      - xpack.security.http.ssl.certificate=certs/${name}/${name}.crt
      - xpack.security.http.ssl.certificate_authorities=certs/ca/ca.crt
      - xpack.security.transport.ssl.enabled=true
      - xpack.security.transport.ssl.key=certs/${name}/${name}.key
      - xpack.security.transport.ssl.certificate=certs/${name}/${name}.crt
      - xpack.security.transport.ssl.certificate_authorities=certs/ca/ca.crt
      - xpack.security.transport.ssl.verification_mode=certificate
      - xpack.license.self_generated.type=\${LICENSE}
      - xpack.ml.use_auto_machine_memory_percent=true
    mem_limit: \${ES_MEM_LIMIT}
    ulimits:
      memlock:
        soft: -1
        hard: -1
    healthcheck:
      test:
        [
          "CMD-SHELL",
          "curl -s --cacert config/certs/ca/ca.crt https://localhost:9200 | grep -q 'missing authentication credentials'",
        ]
      interval: 10s
      timeout: 10s
      retries: 120

EOF
}

# One Elasticsearch node of a cluster whose other nodes run on other hosts:
# it talks to them through the ports published on the host.
es_host_service() {
  local name="$1" seeds="" i
  for i in "${!ES_HOST_NAMES[@]}"; do
    if [ "${ES_HOST_NAMES[$i]}" != "$name" ]; then seeds="${seeds:+$seeds,}${ES_HOST_IPS[$i]}:9300"; fi
  done
  cat <<EOF
  ${name}:
    container_name: ${name}
    hostname: ${name}
    image: docker.elastic.co/elasticsearch/elasticsearch:\${STACK_VERSION}
    restart: unless-stopped
    volumes:
      - ./certs/${name}:/usr/share/elasticsearch/config/certs:ro
      - esdata:/usr/share/elasticsearch/data
    ports:
      - "\${BIND_ADDRESS}:\${ES_PORT}:9200"
      - "\${BIND_ADDRESS}:9300:9300"
    environment:
      - node.name=${name}
      - cluster.name=\${CLUSTER_NAME}
      - network.host=0.0.0.0
      - network.publish_host=\${ELK_HOST}
      - http.publish_port=\${ES_PORT}
EOF
  if [ "${#ES_HOST_NAMES[@]}" -eq 1 ]; then
    echo "      - discovery.type=single-node"
  else
    echo "      - cluster.initial_master_nodes=$(
      IFS=,
      echo "${ES_HOST_NAMES[*]}"
    )"
    echo "      - discovery.seed_hosts=${seeds}"
  fi
  es_common "$name"
}

# kibana_service <certificate volume> <ELASTICSEARCH_HOSTS list entry>
kibana_service() {
  cat <<EOF
    volumes:
      - $1:/usr/share/kibana/config/certs:ro
      - kibanadata:/usr/share/kibana/data
    ports:
      - "\${BIND_ADDRESS}:\${KIBANA_PORT}:5601"
    environment:
      - SERVERNAME=kibana
      - SERVER_PUBLICBASEURL=https://\${ELK_HOST}:\${KIBANA_PORT}
      - SERVER_SSL_ENABLED=true
      - SERVER_SSL_CERTIFICATE=config/certs/kibana/kibana.crt
      - SERVER_SSL_KEY=config/certs/kibana/kibana.key
      - $2
      - ELASTICSEARCH_USERNAME=kibana_system
      - ELASTICSEARCH_PASSWORD=\${KIBANA_PASSWORD}
      - ELASTICSEARCH_SSL_CERTIFICATEAUTHORITIES=config/certs/ca/ca.crt
      - XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY=\${XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY}
      - XPACK_SECURITY_ENCRYPTIONKEY=\${XPACK_SECURITY_ENCRYPTIONKEY}
      - XPACK_REPORTING_ENCRYPTIONKEY=\${XPACK_REPORTING_ENCRYPTIONKEY}
    mem_limit: \${KIBANA_MEM_LIMIT}
    healthcheck:
      test:
        [
          "CMD-SHELL",
          "curl -s -k https://localhost:5601/api/status | grep -q '\"level\":\"available\"'",
        ]
      interval: 10s
      timeout: 10s
      retries: 120

EOF
}

# fleet_service <certificate volume> <Elasticsearch URL> [one-shot service to wait for]
fleet_service() {
  cat <<EOF
  # Started only when COMPOSE_PROFILES=fleet is set in .env (the installer
  # does that once the service token exists).
  fleet-server:
    container_name: fleet-server
    hostname: fleet-server
    profiles: ["fleet"]
    image: docker.elastic.co/elastic-agent/elastic-agent:\${STACK_VERSION}
    restart: unless-stopped
    depends_on:
      kibana:
        condition: service_healthy
EOF
  if [ -n "${3:-}" ]; then
    echo "      $3:"
    echo "        condition: service_completed_successfully"
  fi
  cat <<EOF
    volumes:
      - $1:/certs:ro
      - fleetdata:/usr/share/elastic-agent/state
    ports:
      - "\${BIND_ADDRESS}:\${FLEET_PORT}:8220"
    environment:
      - FLEET_ENROLL=1
      - FLEET_SERVER_ENABLE=1
      - FLEET_SERVER_POLICY_ID=fleet-server-policy
      - FLEET_SERVER_ELASTICSEARCH_HOST=$2
      - FLEET_SERVER_ELASTICSEARCH_CA=/certs/ca/ca.crt
      - FLEET_SERVER_SERVICE_TOKEN=\${FLEET_SERVICE_TOKEN}
      - FLEET_SERVER_CERT=/certs/fleet-server/fleet-server.crt
      - FLEET_SERVER_CERT_KEY=/certs/fleet-server/fleet-server.key
      - FLEET_URL=https://fleet-server:8220
      - FLEET_CA=/certs/ca/ca.crt
    mem_limit: \${FLEET_MEM_LIMIT}
    healthcheck:
      test:
        [
          "CMD-SHELL",
          "curl -s --cacert /certs/ca/ca.crt https://localhost:8220/api/status | grep -q HEALTHY",
        ]
      interval: 10s
      timeout: 10s
      retries: 120

EOF
}

es_service() {
  local name="$1" previous="$2" seeds="" node
  for node in "${ES_NODES[@]}"; do
    if [ "$node" != "$name" ]; then seeds="${seeds:+$seeds,}$node"; fi
  done

  echo "  ${name}:"
  echo "    container_name: ${name}"
  echo "    image: docker.elastic.co/elasticsearch/elasticsearch:\${STACK_VERSION}"
  echo "    restart: unless-stopped"
  echo "    depends_on:"
  if [ -z "$previous" ]; then
    echo "      setup:"
    echo "        condition: service_completed_successfully"
  else
    echo "      - ${previous}"
  fi
  echo "    volumes:"
  echo "      - certs-${name}:/usr/share/elasticsearch/config/certs:ro"
  echo "      - esdata${name#es}:/usr/share/elasticsearch/data"
  if [ -z "$previous" ]; then
    echo "    ports:"
    echo "      - \"\${BIND_ADDRESS}:\${ES_PORT}:9200\""
  fi
  echo "    environment:"
  echo "      - node.name=${name}"
  echo "      - cluster.name=\${CLUSTER_NAME}"
  if [ "${#ES_NODES[@]}" -eq 1 ]; then
    echo "      - discovery.type=single-node"
  else
    echo "      - cluster.initial_master_nodes=$(
      IFS=,
      echo "${ES_NODES[*]}"
    )"
    echo "      - discovery.seed_hosts=${seeds}"
  fi
  es_common "$name"
}

if [ "$ROLE" = "es" ]; then
  {
    echo "# Generated by elk-docker-install.sh. Settings live in .env."
    echo "# Elasticsearch node ${NODE_NAME} of a cluster spread over several hosts."
    echo "name: elk"
    echo
    echo "services:"
    es_host_service "$NODE_NAME"
    echo "volumes:"
    echo "  esdata:"
  } >"$COMPOSE_FILE"
elif [ "$ROLE" = "kibana" ]; then
  ES_URL_LIST=""
  for ip in "${ES_HOST_IPS[@]}"; do
    ES_URL_LIST="${ES_URL_LIST:+$ES_URL_LIST,}\"https://${ip}:\${ES_PORT}\""
  done
  {
    echo "# Generated by elk-docker-install.sh. Settings live in .env."
    echo "# Kibana and Fleet Server for an Elasticsearch cluster on other hosts."
    echo "name: elk"
    echo
    echo "services:"
    echo "  kibana:"
    echo "    container_name: kibana"
    echo "    image: docker.elastic.co/kibana/kibana:\${STACK_VERSION}"
    echo "    restart: unless-stopped"
    kibana_service "./certs/kibana" "'ELASTICSEARCH_HOSTS=[${ES_URL_LIST}]'"
    cat <<'COMPOSE_EOF'
  # One-shot: the Fleet Server agent runs as uid 1000 and keeps its enrollment
  # in this volume, which is created belonging to root.
  fleet-init:
    container_name: fleet-init
    profiles: ["fleet"]
    image: docker.elastic.co/elastic-agent/elastic-agent:${STACK_VERSION}
    user: "0"
    entrypoint: ["/bin/sh", "-c", "chown 1000:0 /state && chmod 770 /state"]
    volumes:
      - fleetdata:/state

COMPOSE_EOF
    fleet_service "./certs/fleet-server" "https://${ES_HOST_IPS[0]}:\${ES_PORT}" fleet-init
    echo "volumes:"
    echo "  kibanadata:"
    echo "  fleetdata:"
  } >"$COMPOSE_FILE"
else
{
  cat <<'COMPOSE_EOF'
# Generated by elk-docker-install.sh. Settings live in .env.
name: elk

services:
  # One-shot: creates the CA and the TLS certificates, hands every service a
  # volume holding only the CA certificate and its own key pair, then exits.
  # The CA private key stays in the 'certs' volume, which only this container mounts.
  setup:
    container_name: setup
    image: docker.elastic.co/elasticsearch/elasticsearch:${STACK_VERSION}
    user: "0"
    environment:
      - RENEW_CERTS=${RENEW_CERTS:-}
    volumes:
      - certs:/usr/share/elasticsearch/config/certs
      - ./instances.yml:/usr/share/elasticsearch/config/instances.yml:ro
      - fleetdata:/state/fleet-server
COMPOSE_EOF
  for instance in "${ES_NODES[@]}" kibana fleet-server; do
    echo "      - certs-${instance}:/dist/${instance}"
  done
  cat <<'COMPOSE_EOF'
    command:
      - bash
      - -c
      - |
        set -e
        if [ ! -f config/certs/ca/ca.crt ]; then
          echo "Creating CA (valid for 10 years)"
          bin/elasticsearch-certutil ca --silent --pem --days 3650 -out config/certs/ca.zip
          unzip -o -q config/certs/ca.zip -d config/certs
        fi
        if [ -n "$$RENEW_CERTS" ] || [ ! -f config/certs/fleet-server/fleet-server.crt ]; then
          echo "Creating certificates (valid for 3 years)"
          rm -f config/certs/certs.zip
          bin/elasticsearch-certutil cert --silent --pem --days 1095 -out config/certs/certs.zip \
            --in config/instances.yml \
            --ca-cert config/certs/ca/ca.crt --ca-key config/certs/ca/ca.key
          unzip -o -q config/certs/certs.zip -d config/certs
        fi
        chown -R root:root config/certs
        find config/certs -type d -exec chmod 750 {} \;
        find config/certs -type f -exec chmod 640 {} \;
        echo "Distributing certificates"
        for dir in /dist/*/; do
          name=$$(basename "$$dir")
          mkdir -p "$$dir/ca" "$$dir/$$name"
          cp config/certs/ca/ca.crt "$$dir/ca/ca.crt"
          cp "config/certs/$$name/$$name.key" "$$dir/$$name/"
          # Serve the full chain (certificate + CA) so clients can verify it
          # from the CA fingerprint alone.
          cat "config/certs/$$name/$$name.crt" config/certs/ca/ca.crt > "$$dir/$$name/$$name.crt"
          chown -R root:root "$$dir"
          find "$$dir" -type d -exec chmod 750 {} \;
          find "$$dir" -type f -exec chmod 640 {} \;
        done
        # The Fleet Server agent runs as uid 1000 and keeps its enrollment here.
        chown 1000:0 /state/fleet-server
        chmod 770 /state/fleet-server
        echo "Certificates are ready"

COMPOSE_EOF

  previous=""
  for node in "${ES_NODES[@]}"; do
    es_service "$node" "$previous"
    previous="$node"
  done

  cat <<'COMPOSE_EOF'
  # One-shot: gives the internal kibana_system user its password, then exits.
  kibana-setup:
    container_name: kibana-setup
    image: docker.elastic.co/elasticsearch/elasticsearch:${STACK_VERSION}
    depends_on:
      es01:
        condition: service_healthy
    volumes:
      - certs-kibana:/usr/share/elasticsearch/config/certs:ro
    environment:
      - ELASTIC_PASSWORD=${ELASTIC_PASSWORD}
      - KIBANA_PASSWORD=${KIBANA_PASSWORD}
    command:
      - bash
      - -c
      - |
        if [ -z "$$ELASTIC_PASSWORD" ] || [ -z "$$KIBANA_PASSWORD" ]; then
          echo "Set ELASTIC_PASSWORD and KIBANA_PASSWORD in the .env file"
          exit 1
        fi
        echo "Setting kibana_system password"
        for attempt in $$(seq 1 60); do
          if curl -s -X POST --cacert config/certs/ca/ca.crt -u "elastic:$$ELASTIC_PASSWORD" \
            -H "Content-Type: application/json" \
            https://es01:9200/_security/user/kibana_system/_password \
            -d "{\"password\":\"$$KIBANA_PASSWORD\"}" | grep -q "^{}"; then
            echo "Done"
            exit 0
          fi
          sleep 5
        done
        echo "Could not set the kibana_system password"
        exit 1

COMPOSE_EOF

  echo "  kibana:"
  echo "    container_name: kibana"
  echo "    image: docker.elastic.co/kibana/kibana:\${STACK_VERSION}"
  echo "    restart: unless-stopped"
  echo "    depends_on:"
  for node in "${ES_NODES[@]}"; do
    echo "      ${node}:"
    echo "        condition: service_healthy"
  done
  echo "      kibana-setup:"
  echo "        condition: service_completed_successfully"
  kibana_service "certs-kibana" "ELASTICSEARCH_HOSTS=https://es01:9200"
  fleet_service "certs-fleet-server" "https://es01:9200"
  echo "volumes:"
  echo "  certs:"
  for instance in "${ES_NODES[@]}" kibana fleet-server; do
    echo "  certs-${instance}:"
  done
  for node in "${ES_NODES[@]}"; do
    echo "  esdata${node#es}:"
  done
  echo "  kibanadata:"
  echo "  fleetdata:"
} >"$COMPOSE_FILE"
chmod 644 "$ELK_DIR/instances.yml"
fi
chmod 644 "$COMPOSE_FILE"

cat >/etc/systemd/system/elk-stack.service <<SYSTEMD_EOF
[Unit]
Description=Elastic Stack (Docker Compose)
After=network-online.target docker.service
Wants=network-online.target
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${ELK_DIR}
ExecStart=/usr/bin/docker compose up -d
ExecStop=/usr/bin/docker compose stop
ExecReload=/usr/bin/docker compose up -d
TimeoutStartSec=1800

[Install]
WantedBy=multi-user.target
SYSTEMD_EOF
quiet systemctl daemon-reload
quiet systemctl enable elk-stack.service

msg_ok "Configuration written to ${ELK_DIR}"

# ------------------------------------------------------------------ start ----

cd "$ELK_DIR"

RESPONSE_FILE="$(mktemp)"
AUTH_FILE="$(mktemp)"
TMP_FILES+=("$RESPONSE_FILE" "$AUTH_FILE")
chmod 600 "$RESPONSE_FILE" "$AUTH_FILE"
printf 'user = "elastic:%s"\n' "$ELASTIC_PASSWORD" >"$AUTH_FILE"

# Where the installer reaches Elasticsearch: on this host, except for the
# kibana role, which picks a node of the cluster below.
ES_API_HOST="$API_HOST"

# api <es|kibana> <METHOD> <path> [json-body]  ->  sets HTTP_CODE, body in $RESPONSE_FILE
api() {
  local host="$ES_API_HOST" port="$ES_PORT" args
  if [ "$1" = "kibana" ]; then
    host="$API_HOST"
    port="$KIBANA_PORT"
  fi
  args=(-s --max-time 300 --cacert "$CA_FILE" -K "$AUTH_FILE" -X "$2"
    -H 'kbn-xsrf: true' -H 'Content-Type: application/json'
    -o "$RESPONSE_FILE" -w '%{http_code}')
  if [ -n "${4:-}" ]; then args+=(-d "$4"); fi
  # Right after start-up the services can be too busy to answer (timeouts,
  # 429, 5xx), especially on small hosts: try a few times before giving up.
  local attempt
  for attempt in 1 2 3 4; do
    : >"$RESPONSE_FILE"
    HTTP_CODE="$(curl "${args[@]}" "https://${host}:${port}$3" 2>>"$LOG_FILE")" || HTTP_CODE="000"
    echo "api $1 $2 $3 -> $HTTP_CODE (attempt $attempt)" >>"$LOG_FILE"
    case "$HTTP_CODE" in
    000 | 429 | 502 | 503 | 504) if [ "$attempt" -lt 4 ]; then sleep $((attempt * 15)); fi ;;
    *) break ;;
    esac
  done
}
api_ok() { [[ "$HTTP_CODE" =~ ^2 ]]; }
api_fail() {
  msg_error "$1 (HTTP $HTTP_CODE)"
  head -c 600 "$RESPONSE_FILE" | sed 's/^/    /' >&2
  echo >&2
}

wait_healthy() {
  local container="$1" timeout="$2" elapsed=0 status
  while [ "$elapsed" -lt "$timeout" ]; do
    status="$(docker inspect -f '{{.State.Health.Status}}' "$container" 2>/dev/null || echo "missing")"
    if [ "$status" = "healthy" ]; then return 0; fi
    sleep 5
    elapsed=$((elapsed + 5))
  done
  return 1
}

msg_info "Pulling Elastic Stack ${STACK_VERSION} images (this can take several minutes)"
quiet docker compose --profile fleet pull -q
msg_ok "Images pulled"

if [ "$ROLE" = "kibana" ]; then
  # Use the first node that answers, so this also works while one is down.
  msg_info "Looking for the Elasticsearch cluster"
  ES_API_HOST=""
  for attempt in 1 2 3 4 5 6; do
    for ip in "${ES_HOST_IPS[@]}"; do
      if curl -s -o /dev/null --max-time 10 --cacert "$CA_FILE" "https://${ip}:${ES_PORT}" 2>>"$LOG_FILE"; then
        ES_API_HOST="$ip"
        break 2
      fi
    done
    sleep 10
  done
  [ -n "$ES_API_HOST" ] || die "No Elasticsearch node answers on port ${ES_PORT} (tried: ${ES_HOST_IPS[*]})"
  msg_ok "Elasticsearch answers on ${ES_API_HOST}"

  api es POST /_security/user/kibana_system/_password "{\"password\":\"${KIBANA_PASSWORD}\"}"
  if ! api_ok; then
    api_fail "Could not set the kibana_system password"
    exit 1
  fi
  msg_ok "Password of the internal kibana_system user set"
fi

# Puts back the settings from before this run, so that a refused restart does
# not leave a new version behind for the next start of the containers.
restore_config() {
  if [ -f "$ENV_FILE.bak" ]; then cp -p "$ENV_FILE.bak" "$ENV_FILE"; fi
  if [ -f "$COMPOSE_FILE.bak" ]; then cp -p "$COMPOSE_FILE.bak" "$COMPOSE_FILE"; fi
}

# Restarting a node of a running cluster (new version or new certificates):
# only when the cluster is green, and without the cluster moving shards around
# while the node is away. Upgrade one node at a time.
ROLLING="no"
if [ "$ROLE" = "es" ] && [ "$EXISTING" = "yes" ] && [ "$NODES" -gt 1 ] &&
  { [ "$OLD_STACK_VERSION" != "$STACK_VERSION" ] || [ "$RENEW_CERTS" = "yes" ]; } &&
  [ "$(docker inspect -f '{{.State.Running}}' "$NODE_NAME" 2>/dev/null || true)" = "true" ]; then
  msg_info "Preparing the cluster for the restart of ${NODE_NAME}"
  api es GET /_cluster/health
  if api_ok; then
    if ! grep -q '"status":"green"' "$RESPONSE_FILE" && [ "${ELK_FORCE:-no}" != "yes" ]; then
      restore_config
      die "The cluster is not green, so ${NODE_NAME} was left alone. Wait until it is (another node may still be recovering), or set ELK_FORCE=yes"
    fi
    api es PUT /_cluster/settings '{"persistent":{"cluster.routing.allocation.enable":"primaries"}}'
    if ! api_ok; then
      restore_config
      api_fail "Could not pause shard allocation; ${NODE_NAME} was left alone"
      exit 1
    fi
    api es POST /_flush
    ROLLING="yes"
    msg_ok "Cluster is green; shard allocation paused for the restart"
  else
    msg_warn "Elasticsearch on this host does not answer; restarting ${NODE_NAME} without preparation"
  fi
fi

if [ "$RENEW_CERTS" = "yes" ]; then
  msg_info "Restarting with the new certificates (this can take several minutes)"
  RENEW_CERTS=1 docker compose up -d --force-recreate >>"$LOG_FILE" 2>&1
  msg_ok "Certificates renewed, containers restarted"
else
  msg_info "Starting the containers (this can take several minutes)"
  quiet docker compose up -d
  msg_ok "Containers started"
fi

if [ "$ROLE" != "kibana" ]; then
  msg_info "Waiting for Elasticsearch"
  for node in "${ES_NODES[@]}"; do
    if ! wait_healthy "$node" 600; then
      die "Elasticsearch node $node did not become healthy. Check: cd $ELK_DIR && docker compose logs $node"
    fi
  done
  if [ "$ROLE" = "es" ]; then
    msg_ok "Elasticsearch node ${NODE_NAME} is running"
  else
    msg_ok "Elasticsearch is healthy (${NODES} node(s))"
  fi
fi

if [ "$ROLLING" = "yes" ]; then
  msg_info "Waiting for ${NODE_NAME} to rejoin the cluster"
  REJOINED="no"
  for attempt in $(seq 1 30); do
    api es PUT /_cluster/settings '{"persistent":{"cluster.routing.allocation.enable":null}}'
    if api_ok; then
      REJOINED="yes"
      break
    fi
    sleep 10
  done
  if [ "$REJOINED" != "yes" ]; then
    api_fail "${NODE_NAME} did not rejoin the cluster. Shard allocation is still paused (cluster.routing.allocation.enable)"
    exit 1
  fi
  GREEN="no"
  for attempt in $(seq 1 30); do
    api es GET "/_cluster/health?wait_for_status=green&wait_for_nodes=${NODES}&timeout=60s"
    if api_ok && grep -q '"status":"green"' "$RESPONSE_FILE"; then
      GREEN="yes"
      break
    fi
    sleep 5
  done
  if [ "$GREEN" = "yes" ]; then
    msg_ok "${NODE_NAME} is back and the cluster is green: the next node can follow"
  else
    msg_warn "${NODE_NAME} is back, but the cluster is not green yet. Wait for it before restarting another node"
  fi
fi

if [ "$ROLE" != "es" ]; then
  msg_info "Waiting for Kibana"
  if ! wait_healthy kibana 600; then
    die "Kibana did not become ready. Check: cd $ELK_DIR && docker compose logs kibana"
  fi
  msg_ok "Kibana is ready"
fi

# The CA certificate is what browsers and Elastic Agents need to trust.
if [ "$ROLE" = "all" ]; then
  docker exec es01 cat config/certs/ca/ca.crt >"$CA_FILE"
  chmod 644 "$CA_FILE"
  CERT_EXPIRY="$(docker exec es01 cat config/certs/es01/es01.crt | openssl x509 -noout -enddate | cut -d= -f2)"
else
  CERT_EXPIRY="$(openssl x509 -in "$ELK_DIR/certs/${ROLE_CERTS[0]}/${ROLE_CERTS[0]}/${ROLE_CERTS[0]}.crt" -noout -enddate | cut -d= -f2)"
fi
CA_EXPIRY="$(openssl x509 -in "$CA_FILE" -noout -enddate | cut -d= -f2)"

# -------------------------------------------------------------------- fleet ----

# Where agents send their data: this host, or every node of the cluster.
FLEET_OUTPUT_HOSTS="\"https://${ELK_HOST}:${ES_PORT}\""
if [ "$ROLE" = "kibana" ]; then
  FLEET_OUTPUT_HOSTS=""
  for ip in "${ES_HOST_IPS[@]}"; do
    FLEET_OUTPUT_HOSTS="${FLEET_OUTPUT_HOSTS:+$FLEET_OUTPUT_HOSTS,}\"https://${ip}:${ES_PORT}\""
  done
fi

setup_fleet() {
  local fingerprint ca_pem body

  msg_info "Initializing Fleet in Kibana"
  api kibana POST /api/fleet/setup
  if ! api_ok; then
    api_fail "Fleet setup failed"
    return 1
  fi
  msg_ok "Fleet initialized"

  # Tell agents where Fleet Server and Elasticsearch are, and which CA to trust.
  msg_info "Configuring Fleet hosts"
  body="{\"name\":\"Fleet Server\",\"host_urls\":[\"https://${ELK_HOST}:${FLEET_PORT}\"],\"is_default\":true}"
  api kibana GET /api/fleet/fleet_server_hosts/elk-fleet-server
  if api_ok; then
    api kibana PUT /api/fleet/fleet_server_hosts/elk-fleet-server "$body"
  else
    api kibana POST /api/fleet/fleet_server_hosts "{\"id\":\"elk-fleet-server\",${body#\{}"
  fi
  if ! api_ok; then
    api_fail "Could not set the Fleet Server host"
    return 1
  fi

  fingerprint="$(openssl x509 -in "$CA_FILE" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
  # The CA certificate itself goes into the output, so agents trust
  # Elasticsearch without having the CA file installed locally.
  ca_pem="$(awk '{printf "%s\\n", $0}' "$CA_FILE")"
  body="{\"name\":\"default\",\"type\":\"elasticsearch\",\"hosts\":[${FLEET_OUTPUT_HOSTS}],\"is_default\":true,\"is_default_monitoring\":true,\"ca_trusted_fingerprint\":\"${fingerprint}\",\"ssl\":{\"certificate_authorities\":[\"${ca_pem}\"]}}"
  api kibana PUT /api/fleet/outputs/fleet-default-output "$body"
  if ! api_ok; then
    api kibana POST /api/fleet/outputs "{\"id\":\"fleet-default-output\",${body#\{}"
  fi
  if ! api_ok; then
    api_fail "Could not set the Fleet output"
    return 1
  fi
  msg_ok "Fleet hosts configured (https://${ELK_HOST}:${FLEET_PORT})"

  api kibana GET /api/fleet/agent_policies/fleet-server-policy
  if api_ok; then
    msg_ok "Fleet Server policy already exists"
  else
    msg_info "Creating Fleet Server policy"
    api kibana POST "/api/fleet/agent_policies?sys_monitoring=true" \
      '{"id":"fleet-server-policy","name":"Fleet Server Policy","namespace":"default","has_fleet_server":true}'
    if ! api_ok; then
      api_fail "Could not create the Fleet Server policy"
      return 1
    fi
    msg_ok "Fleet Server policy created"
  fi

  if [ -z "$FLEET_SERVICE_TOKEN" ]; then
    msg_info "Creating Fleet Server service token"
    api es POST "/_security/service/elastic/fleet-server/credential/token/elk-installer-$(date +%s)"
    FLEET_SERVICE_TOKEN="$(sed -n 's/.*"value" *: *"\([^"]*\)".*/\1/p' "$RESPONSE_FILE")"
    if ! api_ok || [ -z "$FLEET_SERVICE_TOKEN" ]; then
      api_fail "Could not create the service token"
      return 1
    fi
    env_set FLEET_SERVICE_TOKEN "$FLEET_SERVICE_TOKEN"
    msg_ok "Service token created"
  fi
  env_set COMPOSE_PROFILES fleet

  msg_info "Starting Fleet Server"
  quiet docker compose up -d
  if ! wait_healthy fleet-server 300; then
    msg_error "Fleet Server did not become healthy. Check: cd $ELK_DIR && docker compose logs fleet-server"
    return 1
  fi
  msg_ok "Fleet Server is healthy"
}

# A single node cannot hold replica shards, which would leave the cluster
# yellow as soon as agents send data. These are the standard customization
# hooks of the Elastic data stream templates; existing ones are left alone.
if [ "$NODES" = "1" ] && [ "$ROLE" != "es" ]; then
  REPLICA_DEFAULTS_OK="yes"
  for template in logs@custom metrics@custom traces@custom synthetics@custom; do
    api es GET "/_component_template/${template}"
    if [ "$HTTP_CODE" = "404" ]; then
      api es PUT "/_component_template/${template}" \
        '{"template":{"settings":{"index":{"number_of_replicas":0}}},"_meta":{"description":"Single-node cluster: no replica shards (created by elk-docker-install.sh)"}}'
      if ! api_ok; then REPLICA_DEFAULTS_OK="no"; fi
    fi
  done
  if [ "$REPLICA_DEFAULTS_OK" = "yes" ]; then
    msg_ok "Single node: agent data is stored without replica shards"
  else
    msg_warn "Could not set the no-replica default; the cluster may report yellow"
  fi
fi

FLEET_READY="no"
if [ "$ROLE" = "es" ]; then
  : # Fleet Server belongs to the host with the kibana role
elif [ "$SKIP_FLEET" = "yes" ]; then
  msg_ok "Fleet Server setup skipped"
else
  # Every step checks what already exists, so the whole setup can be repeated.
  for fleet_attempt in 1 2 3; do
    if setup_fleet; then
      FLEET_READY="yes"
      break
    fi
    if [ "$fleet_attempt" -lt 3 ]; then
      msg_warn "Fleet setup did not finish (attempt $fleet_attempt of 3); trying again in 30 seconds"
      sleep 30
    fi
  done
  if [ "$FLEET_READY" != "yes" ]; then
    msg_warn "Fleet Server is not set up; Elasticsearch and Kibana are running. Re-run this script to try again."
  fi
fi

# Kibana creates a few internal indices that ask for a replica as well. On a
# single node, drop the replica from whatever is yellow so the cluster is green.
if [ "$NODES" = "1" ] && [ "$ROLE" != "es" ]; then
  api es GET "/_cat/indices?health=yellow&h=index&expand_wildcards=all"
  if api_ok; then
    mapfile -t YELLOW_INDICES <"$RESPONSE_FILE"
    for index in "${YELLOW_INDICES[@]}"; do
      index="${index// /}"
      if [ -n "$index" ]; then
        api es PUT "/${index}/_settings" '{"index":{"number_of_replicas":0}}'
      fi
    done
  fi
fi

# Mark the systemd unit as started so "systemctl stop elk-stack" works right away.
quiet systemctl start elk-stack.service

# ------------------------------------------------------------------ summary ----

echo
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
echo "${GN}  ✅ Elastic Stack ${STACK_VERSION} is running${CL}"
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
echo
echo "  ${BL}Access${CL}"
if [ "$ROLE" != "es" ]; then
  echo "    • Kibana:         ${YW}https://${ELK_HOST}:${KIBANA_PORT}${CL}"
fi
if [ "$ROLE" = "kibana" ]; then
  for ip in "${ES_HOST_IPS[@]}"; do
    echo "    • Elasticsearch:  ${YW}https://${ip}:${ES_PORT}${CL}"
  done
else
  echo "    • Elasticsearch:  ${YW}https://${ELK_HOST}:${ES_PORT}${CL}"
fi
if [ "$FLEET_READY" = "yes" ]; then
  echo "    • Fleet Server:   ${YW}https://${ELK_HOST}:${FLEET_PORT}${CL}"
fi
echo "    • Username:       ${GN}elastic${CL}"
echo "    • Password:       ${GN}${ELASTIC_PASSWORD}${CL}"
echo
echo "  ${BL}Files${CL}"
echo "    • Settings and credentials:  ${ENV_FILE}"
echo "    • CA certificate:            ${CA_FILE}"
echo "    • Install log:               ${LOG_FILE}"
echo
echo "  ${BL}Management${CL}"
echo "    • Status:   cd ${ELK_DIR} && docker compose ps"
echo "    • Logs:     cd ${ELK_DIR} && docker compose logs -f"
echo "    • Stop:     systemctl stop elk-stack"
echo "    • Start:    systemctl start elk-stack"
echo
echo "  ${BL}Good to know${CL}"
echo "    • The certificates are signed by a private CA, so browsers warn until"
echo "      you import ${CA_FILE}."
if [ "$ROLE" = "all" ]; then
  echo "    • They are valid for: ${SAN_IPS[*]} ${SAN_DNS[*]:-}"
  echo "      Keep this address stable (static IP or DHCP reservation)."
  echo "    • Certificates expire ${CERT_EXPIRY} (CA: ${CA_EXPIRY})."
  echo "      Renew them, or follow an address change, with: --renew-certs"
else
  echo "    • The cluster is configured with fixed addresses: keep the address of"
  echo "      every host stable (static IP or DHCP reservation)."
  echo "    • Certificates expire ${CERT_EXPIRY} (CA: ${CA_EXPIRY})."
  echo "      To replace them, put the new files in ${ELK_DIR}/certs and run: --renew-certs"
  echo "    • Upgrade one host at a time, Elasticsearch nodes first, Kibana last:"
  echo "      STACK_VERSION=<version> bash $(basename "$0") --yes"
fi
if [ "$FLEET_READY" = "yes" ]; then
  echo "    • Enroll an agent: copy ${CA_FILE} to the machine, then run the command"
  echo "      from Kibana → Fleet → Add agent with --certificate-authorities=<ca.crt> added."
fi
echo "    • Docker-published ports bypass ufw. To restrict access, set BIND_ADDRESS"
echo "      in ${ENV_FILE} or filter in the DOCKER-USER iptables chain."
echo

if [ "$SKIP_FLEET" != "yes" ] && [ "$FLEET_READY" != "yes" ]; then
  exit 2
fi
