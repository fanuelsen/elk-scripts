#!/usr/bin/env bash
#
# Proxmox VE: create Debian 13 VMs that run the Elastic Stack in Docker.
# Run on the Proxmox host as root. The stack is installed inside the VMs by
# elk-docker-install.sh, taken from next to this script or from GitHub.
# License: MIT
#
# Usage:
#   bash debian13-elk-docker.sh [--yes]             one VM running everything
#   bash debian13-elk-docker.sh --cluster [--yes]   one VM per Elasticsearch node
#                                                   plus one for Kibana + Fleet Server
#
# Environment variables (they also preset the interactive dialogs):
#   STORAGE          Storage pool for the disks         (default: asked, or the only one)
#   BRIDGE           Network bridge                     (default: vmbr0)
#   VLAN             VLAN tag                           (default: none)
#   SSH_PUBKEY_FILE  Public key to authorize for the 'debian' user
#   STACK_VERSION    Elastic Stack version              (default: the installer's)
#   ELK_INSTALLER_URL  where to download elk-docker-install.sh from
#
# Single VM:
#   VMID             VM ID                              (default: next free ID)
#   VM_NAME          VM name and hostname               (default: elk-docker)
#   RAM_SIZE         Memory in MB, minimum 4096         (default: 8192)
#   DISK_SIZE        Disk size in GB, minimum 30        (default: 50)
#   CORE_COUNT       CPU cores                          (default: 4)
#   START_VM         yes | no, with --yes               (default: yes)
#   ELK_NODES        Elasticsearch nodes inside the VM  (default: the installer's)
#   IP_ADDRESS       Static address as ip/prefix, with GATEWAY and DNS (default: DHCP)
#
# Cluster (--cluster):
#   VM_PREFIX        Name prefix: <prefix>-es01.., <prefix>-kibana  (default: elk)
#   ES_COUNT         Elasticsearch VMs, 1 or 3 or 5     (default: 3)
#   ES_RAM_SIZE / ES_DISK_SIZE / ES_CORE_COUNT          (default: 8192 / 50 / 4)
#   KIBANA_RAM_SIZE / KIBANA_DISK_SIZE / KIBANA_CORE_COUNT  (default: 4096 / 30 / 2)
#   CLUSTER_IPS      Static addresses, comma separated: the Elasticsearch VMs
#                    first, the Kibana VM last; needs GATEWAY (default: DHCP)
#   IP_PREFIX        Prefix length for CLUSTER_IPS      (default: 24)
#   GATEWAY / DNS    Gateway and DNS server for static addresses (DNS default: the gateway)

set -Eeuo pipefail

INSTALLER_URL="${ELK_INSTALLER_URL:-https://raw.githubusercontent.com/fanuelsen/elk-scripts/refs/heads/main/elk-docker-install.sh}"
IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.qcow2"
BACKTITLE="Proxmox VE - Debian 13 + Elastic Stack"
# Resolved now, before the script changes directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"

ASSUME_YES="no"
MODE="single"
for arg in "$@"; do
  case "$arg" in
  -y | --yes) ASSUME_YES="yes" ;;
  --cluster) MODE="cluster" ;;
  -h | --help)
    if [ -f "$0" ]; then
      sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'
    else
      echo "Usage: debian13-elk-docker.sh [--cluster] [--yes]  (settings are described in the README)"
    fi
    exit 0
    ;;
  *)
    echo "Unknown option: $arg (see --help)" >&2
    exit 1
    ;;
  esac
done

YW=$'\033[33m' BL=$'\033[36m' RD=$'\033[01;31m' GN=$'\033[1;92m' CL=$'\033[m'

msg_info() { printf '  %s%s...%s' "$YW" "$1" "$CL"; }
msg_ok() { printf '\r\033[K  ✅ %s%s%s\n' "$GN" "$1" "$CL"; }
msg_warn() { printf '\r\033[K  ⚠️  %s%s%s\n' "$YW" "$1" "$CL"; }
msg_error() { printf '\r\033[K  ❌ %s%s%s\n' "$RD" "$1" "$CL" >&2; }
die() {
  msg_error "$1"
  exit 1
}

TEMP_DIR=""
WORK_LOG=""
CREATED_VMIDS=()
VMS_DONE="no"

cleanup() {
  local vmid
  if [ "$VMS_DONE" != "yes" ]; then
    for vmid in "${CREATED_VMIDS[@]:-}"; do
      [ -n "$vmid" ] || continue
      qm stop "$vmid" >/dev/null 2>&1 || true
      qm destroy "$vmid" --purge >/dev/null 2>&1 || true
      echo "  Removed the incomplete VM $vmid" >&2
    done
  fi
  cd /
  if [ -n "$TEMP_DIR" ]; then rm -rf "$TEMP_DIR"; fi
}
trap cleanup EXIT

on_error() {
  local code="$1" line="$2"
  msg_error "Failed (line $line, exit code $code)"
  if [ -n "$WORK_LOG" ] && [ -s "$WORK_LOG" ]; then
    echo "  Last output:" >&2
    tail -n 25 "$WORK_LOG" | sed 's/^/    /' >&2
  fi
  exit "$code"
}
trap 'on_error $? $LINENO' ERR

# Run a command with its output going to the work log only.
quiet() { "$@" >>"$WORK_LOG" 2>&1; }

header_info() {
  if [ -t 1 ]; then clear; fi
  cat <<"EOF"
    ____       __    _                ________   ________    __ __
   / __ \___  / /_  (_)___ _____     <  /__  /  / ____/ /   / //_/
  / / / / _ \/ __ \/ / __ `/ __ \    / / /_ <  / __/ / /   / ,<
 / /_/ /  __/ /_/ / / /_/ / / / /   / /___/ / / /___/ /___/ /| |
/_____/\___/_.___/_/\__,_/_/ /_/   /_//____/ /_____/_____/_/ |_|

           DEBIAN 13 + DOCKER + ELASTIC STACK

EOF
}

random_string() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c "$1"; }
is_number() { [[ "$1" =~ ^[0-9]+$ ]]; }
is_ipv4() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; }

vmid_in_use() {
  [ -f "/etc/pve/qemu-server/$1.conf" ] || [ -f "/etc/pve/lxc/$1.conf" ] ||
    grep -qE "(^|[-_])$1($|[-_])" <<<"$(lvs --noheadings -o lv_name 2>/dev/null)"
}
# First free VM ID at or above the given one.
next_free_vmid() {
  local try_id="$1"
  while vmid_in_use "$try_id"; do try_id=$((try_id + 1)); done
  echo "$try_id"
}

# ---------------------------------------------------------------- checks ----

header_info

[ "$(id -u)" -eq 0 ] || die "Please run this script as root on the Proxmox host."
command -v pveversion >/dev/null 2>&1 || die "This script must be run on a Proxmox VE host."
[ "$(dpkg --print-architecture)" = "amd64" ] || die "This script only supports amd64 hosts."

PVE_VER="$(pveversion | awk -F'/' '{print $2}' | awk -F'-' '{print $1}')"
PVE_MAJOR="${PVE_VER%%.*}"
if ! is_number "$PVE_MAJOR" || [ "$PVE_MAJOR" -lt 8 ]; then
  die "Proxmox VE ${PVE_VER} is not supported (8.0 or newer is required)."
fi

if [ "$ASSUME_YES" != "yes" ] && { [ ! -t 0 ] || ! command -v whiptail >/dev/null 2>&1; }; then
  die "No interactive terminal available; run with --yes (see --help for the settings)."
fi

# -------------------------------------------------------------- settings ----

BRG="${BRIDGE:-vmbr0}"
VLAN_TAG="${VLAN:-}"
STORAGE="${STORAGE:-}"
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-}"
GATEWAY="${GATEWAY:-}"
DNS="${DNS:-$GATEWAY}"
IP_PREFIX="${IP_PREFIX:-24}"

# One entry per VM, same index in every array.
VM_NAMES=()
VM_ROLES=()
VM_IDS=()
VM_RAM=()
VM_CORES=()
VM_DISK=()
VM_STATIC=()
VM_IPS=()

check_size() { # label value minimum unit
  { is_number "$2" && [ "$2" -ge "$3" ]; } || die "$1 must be a number of $4, at least $3 (got: $2)"
}

if [ "$MODE" = "single" ]; then
  RAM_SIZE="${RAM_SIZE:-8192}"
  DISK_SIZE="${DISK_SIZE:-50}"
  DISK_SIZE="${DISK_SIZE%[Gg]}"
  CORE_COUNT="${CORE_COUNT:-4}"
  START_VM="${START_VM:-yes}"
  IP_ADDRESS="${IP_ADDRESS:-}"
  VM_NAMES=("${VM_NAME:-elk-docker}")
  VM_ROLES=("all")
  if [ -n "${VMID:-}" ]; then
    is_number "$VMID" || die "Invalid VM ID: $VMID"
    if vmid_in_use "$VMID"; then die "VM ID $VMID is already in use."; fi
    VM_IDS=("$VMID")
  else
    VM_IDS=("$(next_free_vmid "$(pvesh get /cluster/nextid)")")
  fi
else
  VM_PREFIX="${VM_PREFIX:-elk}"
  ES_COUNT="${ES_COUNT:-3}"
  ES_RAM_SIZE="${ES_RAM_SIZE:-8192}"
  ES_DISK_SIZE="${ES_DISK_SIZE:-50}"
  ES_CORE_COUNT="${ES_CORE_COUNT:-4}"
  KIBANA_RAM_SIZE="${KIBANA_RAM_SIZE:-4096}"
  KIBANA_DISK_SIZE="${KIBANA_DISK_SIZE:-30}"
  KIBANA_CORE_COUNT="${KIBANA_CORE_COUNT:-2}"
  START_VM="yes"
  case "$ES_COUNT" in
  1 | 3 | 5) ;;
  *) die "ES_COUNT must be 1, 3 or 5 (got: $ES_COUNT)" ;;
  esac
  check_size "ES_RAM_SIZE" "$ES_RAM_SIZE" 4096 "MB"
  check_size "ES_DISK_SIZE" "$ES_DISK_SIZE" 30 "GB"
  check_size "ES_CORE_COUNT" "$ES_CORE_COUNT" 2 "cores"
  check_size "KIBANA_RAM_SIZE" "$KIBANA_RAM_SIZE" 4096 "MB"
  check_size "KIBANA_DISK_SIZE" "$KIBANA_DISK_SIZE" 30 "GB"
  check_size "KIBANA_CORE_COUNT" "$KIBANA_CORE_COUNT" 2 "cores"

  STATIC_LIST=()
  if [ -n "${CLUSTER_IPS:-}" ]; then
    IFS=',' read -r -a STATIC_LIST <<<"${CLUSTER_IPS// /}"
    [ "${#STATIC_LIST[@]}" -eq $((ES_COUNT + 1)) ] ||
      die "CLUSTER_IPS needs $((ES_COUNT + 1)) addresses (${ES_COUNT} Elasticsearch + 1 Kibana), got ${#STATIC_LIST[@]}"
  fi

  next_id="$(pvesh get /cluster/nextid)"
  for i in $(seq 1 $((ES_COUNT + 1))); do
    next_id="$(next_free_vmid "$next_id")"
    if [ "$i" -le "$ES_COUNT" ]; then
      VM_NAMES+=("$(printf '%s-es%02d' "$VM_PREFIX" "$i")")
      VM_ROLES+=("es")
      VM_RAM+=("$ES_RAM_SIZE")
      VM_CORES+=("$ES_CORE_COUNT")
      VM_DISK+=("$ES_DISK_SIZE")
    else
      VM_NAMES+=("${VM_PREFIX}-kibana")
      VM_ROLES+=("kibana")
      VM_RAM+=("$KIBANA_RAM_SIZE")
      VM_CORES+=("$KIBANA_CORE_COUNT")
      VM_DISK+=("$KIBANA_DISK_SIZE")
    fi
    VM_IDS+=("$next_id")
    VM_STATIC+=("${STATIC_LIST[$((i - 1))]:-}")
    next_id=$((next_id + 1))
  done
fi

show_settings() {
  local i
  echo "  ${BL}Settings${CL}"
  if [ "$MODE" = "single" ]; then
    echo "    • VM ID:      ${VM_IDS[0]}"
    echo "    • Name:       ${VM_NAMES[0]}"
    echo "    • CPU:        ${CORE_COUNT} cores (type: host)"
    echo "    • RAM:        ${RAM_SIZE}MB"
    echo "    • Disk:       ${DISK_SIZE}GB"
    echo "    • Address:    ${IP_ADDRESS:-DHCP}"
  else
    for i in "${!VM_NAMES[@]}"; do
      printf '    • VM %s  %-14s %2s cores  %6sMB  %4sGB  %s\n' "${VM_IDS[$i]}" "${VM_NAMES[$i]}" \
        "${VM_CORES[$i]}" "${VM_RAM[$i]}" "${VM_DISK[$i]}" "${VM_STATIC[$i]:-DHCP}"
    done
  fi
  echo "    • Network:    ${BRG}${VLAN_TAG:+, VLAN ${VLAN_TAG}}"
  echo
}

show_settings

if [ "$ASSUME_YES" != "yes" ]; then
  if [ "$MODE" = "single" ]; then
    QUESTION="Create a Debian 13 VM with Docker and the Elastic Stack\n(Elasticsearch, Kibana, Fleet Server) using the settings shown?"
  else
    QUESTION="Create ${#VM_NAMES[@]} Debian 13 VMs: ${ES_COUNT} Elasticsearch node(s) and one\nfor Kibana + Fleet Server, using the settings shown?"
  fi
  if ! whiptail --backtitle "$BACKTITLE" --title "CONFIRM" --yesno "$QUESTION" 10 72; then
    echo "  Cancelled"
    exit 0
  fi

  if [ "$MODE" = "single" ] && whiptail --backtitle "$BACKTITLE" --title "CUSTOMIZE" --defaultno --yesno \
    "Would you like to change RAM, disk size or VLAN?" 9 60; then
    if INPUT=$(whiptail --backtitle "$BACKTITLE" --title "RAM" --inputbox \
      "RAM in MB (minimum 4096, 8192+ recommended)" 8 60 "$RAM_SIZE" 3>&1 1>&2 2>&3); then
      RAM_SIZE="$INPUT"
    fi
    if INPUT=$(whiptail --backtitle "$BACKTITLE" --title "DISK" --inputbox \
      "Disk size in GB (minimum 30, 50+ recommended)" 8 60 "$DISK_SIZE" 3>&1 1>&2 2>&3); then
      DISK_SIZE="${INPUT%[Gg]}"
    fi
    if INPUT=$(whiptail --backtitle "$BACKTITLE" --title "VLAN" --inputbox \
      "VLAN tag (leave empty for none)" 8 60 "$VLAN_TAG" 3>&1 1>&2 2>&3); then
      VLAN_TAG="$INPUT"
    fi
  fi
fi

if [ "$MODE" = "single" ]; then
  check_size "RAM" "$RAM_SIZE" 4096 "MB"
  check_size "Disk size" "$DISK_SIZE" 30 "GB"
  check_size "CPU cores" "$CORE_COUNT" 2 "cores"
  VM_RAM=("$RAM_SIZE")
  VM_CORES=("$CORE_COUNT")
  VM_DISK=("$DISK_SIZE")
  VM_STATIC=("${IP_ADDRESS%%/*}")
  if [ -n "$IP_ADDRESS" ]; then
    [[ "$IP_ADDRESS" == */* ]] || die "IP_ADDRESS must include the prefix length, for example 192.168.1.50/24"
    IP_PREFIX="${IP_ADDRESS##*/}"
  fi
fi
if [ -n "$VLAN_TAG" ]; then
  { is_number "$VLAN_TAG" && [ "$VLAN_TAG" -ge 1 ] && [ "$VLAN_TAG" -le 4094 ]; } || die "Invalid VLAN tag: $VLAN_TAG"
fi
for address in "${VM_STATIC[@]}"; do
  [ -n "$address" ] || continue
  is_ipv4 "$address" || die "Invalid IPv4 address: $address"
  is_ipv4 "$GATEWAY" || die "Static addresses need GATEWAY=<gateway address>"
  is_ipv4 "$DNS" || die "Invalid DNS server address: $DNS"
  is_number "$IP_PREFIX" || die "Invalid prefix length: $IP_PREFIX"
done
if [ -n "$SSH_PUBKEY_FILE" ] && [ ! -r "$SSH_PUBKEY_FILE" ]; then
  die "SSH public key file not found: $SSH_PUBKEY_FILE"
fi
[ -e "/sys/class/net/${BRG}" ] || die "Network bridge ${BRG} does not exist on this host."

# --------------------------------------------------------------- storage ----

STORAGE_MENU=()
STORAGE_NAMES=()
MSG_MAX_LENGTH=0
while read -r TAG TYPE _ _ _ FREE _; do
  [ -n "$TAG" ] || continue
  ITEM="  Type: $(printf '%-10s' "$TYPE") Free: $(numfmt --from-unit=K --to=iec --format %.1f "$FREE")B "
  if [ $((${#ITEM} + 2)) -gt "$MSG_MAX_LENGTH" ]; then MSG_MAX_LENGTH=$((${#ITEM} + 2)); fi
  STORAGE_MENU+=("$TAG" "$ITEM" "OFF")
  STORAGE_NAMES+=("$TAG")
done < <(pvesm status -content images | awk 'NR>1')

if [ "${#STORAGE_NAMES[@]}" -eq 0 ]; then
  die "No storage that can hold VM disks was found."
elif [ -n "$STORAGE" ]; then
  [[ " ${STORAGE_NAMES[*]} " == *" $STORAGE "* ]] || die "Storage '$STORAGE' cannot hold VM disks. Available: ${STORAGE_NAMES[*]}"
elif [ "${#STORAGE_NAMES[@]}" -eq 1 ]; then
  STORAGE="${STORAGE_NAMES[0]}"
elif [ "$ASSUME_YES" = "yes" ]; then
  die "Several storages are available; choose one with STORAGE=<name>. Available: ${STORAGE_NAMES[*]}"
else
  while [ -z "$STORAGE" ]; do
    STORAGE=$(whiptail --backtitle "$BACKTITLE" --title "Storage Pools" --radiolist \
      "Select the storage pool:\n" 16 $((MSG_MAX_LENGTH + 23)) 6 \
      "${STORAGE_MENU[@]}" 3>&1 1>&2 2>&3) || die "Cancelled"
  done
fi
msg_ok "Using ${STORAGE} for storage"

STORAGE_TYPE="$(pvesm status -storage "$STORAGE" | awk 'NR>1 {print $2}')"
case "$STORAGE_TYPE" in
nfs | dir | cifs)
  DISK_EXT=".qcow2"
  DISK_SUBDIR="yes"
  DISK_IMPORT="-format qcow2"
  THIN=""
  ;;
btrfs)
  DISK_EXT=".raw"
  DISK_SUBDIR="yes"
  DISK_IMPORT="-format raw"
  THIN=""
  ;;
*)
  DISK_EXT=""
  DISK_SUBDIR="no"
  DISK_IMPORT=""
  THIN="discard=on,ssd=1,"
  ;;
esac

# ----------------------------------------------------------------- image ----

TEMP_DIR="$(mktemp -d)"
WORK_LOG="$TEMP_DIR/work.log"
cd "$TEMP_DIR"

if ! command -v virt-customize >/dev/null 2>&1; then
  msg_info "Installing libguestfs-tools"
  quiet apt-get update
  DEBIAN_FRONTEND=noninteractive quiet apt-get install -y libguestfs-tools
  msg_ok "Installed libguestfs-tools"
fi

if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/elk-docker-install.sh" ]; then
  cp "$SCRIPT_DIR/elk-docker-install.sh" installer.sh
  msg_ok "Using installer from ${SCRIPT_DIR}/elk-docker-install.sh"
else
  msg_info "Downloading the Elastic Stack installer"
  curl -fsSL -o installer.sh "$INSTALLER_URL" || die "Could not download $INSTALLER_URL"
  msg_ok "Downloaded the Elastic Stack installer"
fi
bash -n installer.sh || die "The Elastic Stack installer is not a valid script."

echo "  Downloading ${IMAGE_URL}"
curl -f#SL -o base.qcow2 "$IMAGE_URL" || die "Failed to download the Debian 13 image."
msg_ok "Downloaded the Debian 13 image"

ROOT_PASSWORD="$(random_string 20)"
DEBIAN_PASSWORD="$(random_string 20)"
ELASTIC_PASSWORD="$(random_string 20)"
KIBANA_PASSWORD="$(random_string 20)"

# Secrets go into the image through files, not the command line.
umask 077
echo "$ROOT_PASSWORD" >root.pw
echo "$DEBIAN_PASSWORD" >debian.pw
{
  echo "ELASTIC_PASSWORD=${ELASTIC_PASSWORD}"
  echo "KIBANA_PASSWORD=${KIBANA_PASSWORD}"
  if [ -n "${STACK_VERSION:-}" ]; then echo "STACK_VERSION=${STACK_VERSION}"; fi
  if [ -n "${ELK_NODES:-}" ]; then echo "ELK_NODES=${ELK_NODES}"; fi
} >elk-install.env
umask 022

# Installs Docker and the stack. Runs again on the next boot if it failed
# (for example without network), and never again once it succeeded.
# A single VM starts it on first boot; in a cluster this script starts it
# once the addresses and certificates are in place.
cat >elk-firstboot.service <<'UNIT_EOF'
[Unit]
Description=Elastic Stack installation
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/lib/elk/.installed

[Service]
Type=oneshot
RemainAfterExit=yes
EnvironmentFile=-/etc/elk-install.env
ExecStart=/usr/local/sbin/elk-docker-install.sh --yes
ExecStartPost=/bin/sh -c 'mkdir -p /var/lib/elk && touch /var/lib/elk/.installed && rm -f /etc/elk-install.env'
TimeoutStartSec=3600
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
UNIT_EOF

msg_info "Customizing the image (packages, users, installer)"
CUSTOMIZE_ARGS=(-q -a base.qcow2
  --install "qemu-guest-agent,sudo,openssh-server,ca-certificates,curl"
  --run-command "useradd -m -s /bin/bash -G sudo debian"
  --root-password "file:$TEMP_DIR/root.pw"
  --password "debian:file:$TEMP_DIR/debian.pw"
  --upload "$TEMP_DIR/installer.sh:/usr/local/sbin/elk-docker-install.sh"
  --chmod "0755:/usr/local/sbin/elk-docker-install.sh"
  --upload "$TEMP_DIR/elk-firstboot.service:/etc/systemd/system/elk-firstboot.service"
  --run-command "apt-get clean")
if [ "$MODE" = "single" ]; then
  CUSTOMIZE_ARGS+=(--upload "$TEMP_DIR/elk-install.env:/etc/elk-install.env"
    --chmod "0600:/etc/elk-install.env"
    --run-command "systemctl enable elk-firstboot.service")
fi
if [ -n "$SSH_PUBKEY_FILE" ]; then
  CUSTOMIZE_ARGS+=(--ssh-inject "debian:file:$SSH_PUBKEY_FILE")
fi
quiet virt-customize "${CUSTOMIZE_ARGS[@]}"
msg_ok "Image customized"

# -------------------------------------------------------------------- VMs ----

# make_vm <index>: per-VM disk image (size, hostname, identity, address) and the VM itself.
make_vm() {
  local i="$1" vmid name disk image disk0 disk1 ref0 ref1 mac args
  vmid="${VM_IDS[$i]}"
  name="${VM_NAMES[$i]}"
  disk="${VM_DISK[$i]}"
  image="vm-${vmid}.qcow2"

  quiet qemu-img create -f qcow2 "$image" "${disk}G"
  quiet virt-resize --expand /dev/sda1 base.qcow2 "$image"

  # Every VM needs its own identity: hostname, machine ID and SSH host keys.
  args=(-q -a "$image" --hostname "$name"
    --run-command "rm -f /etc/ssh/ssh_host_* && ssh-keygen -A"
    --run-command "truncate -s 0 /etc/machine-id")
  if [ -n "${VM_STATIC[$i]}" ]; then
    cat >"netplan-${vmid}.yaml" <<NETPLAN_EOF
network:
    version: 2
    ethernets:
        all-en:
            match:
                name: en*
            dhcp4: false
            dhcp6: false
            addresses:
                - ${VM_STATIC[$i]}/${IP_PREFIX}
            routes:
                - to: default
                  via: ${GATEWAY}
            nameservers:
                addresses:
                    - ${DNS}
NETPLAN_EOF
    args+=(--upload "$TEMP_DIR/netplan-${vmid}.yaml:/etc/netplan/90-default.yaml"
      --chmod "0600:/etc/netplan/90-default.yaml")
  fi
  quiet virt-customize "${args[@]}"

  disk0="vm-${vmid}-disk-0${DISK_EXT}"
  disk1="vm-${vmid}-disk-1${DISK_EXT}"
  if [ "$DISK_SUBDIR" = "yes" ]; then
    ref0="${STORAGE}:${vmid}/${disk0}"
    ref1="${STORAGE}:${vmid}/${disk1}"
  else
    ref0="${STORAGE}:${disk0}"
    ref1="${STORAGE}:${disk1}"
  fi
  mac="02:$(openssl rand -hex 5 | awk '{print toupper($0)}' | sed 's/\(..\)/\1:/g; s/.$//')"

  CREATED_VMIDS+=("$vmid")
  # CPU type 'host' is required: Elasticsearch 9 needs x86-64-v2 instructions.
  quiet qm create "$vmid" -agent 1 -tablet 0 -bios ovmf -cpu host -cores "${VM_CORES[$i]}" -memory "${VM_RAM[$i]}" \
    -name "$name" -tags elk,docker,elasticsearch \
    -net0 "virtio,bridge=${BRG},macaddr=${mac}${VLAN_TAG:+,tag=${VLAN_TAG}}" \
    -onboot 1 -ostype l26 -scsihw virtio-scsi-pci
  quiet pvesm alloc "$STORAGE" "$vmid" "$disk0" 4M
  # shellcheck disable=SC2086
  quiet qm importdisk "$vmid" "$image" "$STORAGE" $DISK_IMPORT
  quiet qm set "$vmid" \
    -efidisk0 "${ref0},efitype=4m" \
    -scsi0 "${ref1},${THIN}size=${disk}G" \
    -boot order=scsi0 \
    -serial0 socket
  quiet qm set "$vmid" -description "<div align='center'><h2>Debian 13 + Docker + Elastic Stack</h2><p>Role: ${VM_ROLES[$i]} (Docker Compose in /opt/elk)</p><p>Credentials: /opt/elk/.env inside the VM</p></div>"
  rm -f "$image"
}

# wait_for_ip <index>: sets VM_IPS[index] from the guest agent (empty if it never answers).
wait_for_ip() {
  local i="$1" ip=""
  for _ in $(seq 1 48); do
    ip="$(qm guest cmd "${VM_IDS[$i]}" network-get-interfaces 2>/dev/null |
      grep -oE '"ip-address" *: *"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' |
      grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v '^127\.' | head -n 1 || true)"
    if [ -n "$ip" ]; then break; fi
    sleep 5
  done
  VM_IPS[i]="$ip"
}

for i in "${!VM_NAMES[@]}"; do
  msg_info "Creating VM ${VM_IDS[$i]} (${VM_NAMES[$i]})"
  make_vm "$i"
  msg_ok "VM ${VM_IDS[$i]} (${VM_NAMES[$i]}) created"
done

if [ "$MODE" = "single" ]; then
  VMS_DONE="yes"
  if [ "$ASSUME_YES" != "yes" ]; then
    if whiptail --backtitle "$BACKTITLE" --title "START VM" --yesno "Start the VM now?" 9 60; then
      START_VM="yes"
    else
      START_VM="no"
    fi
  fi
fi

if [ "$START_VM" = "yes" ]; then
  for i in "${!VM_NAMES[@]}"; do
    quiet qm start "${VM_IDS[$i]}"
  done
  msg_info "Waiting for the VMs to report their IP addresses"
  for i in "${!VM_NAMES[@]}"; do
    wait_for_ip "$i"
  done
  if [ "$MODE" = "single" ]; then
    if [ -n "${VM_IPS[0]}" ]; then
      msg_ok "VM IP address: ${VM_IPS[0]}"
    else
      msg_warn "The VM did not report an IP address yet; look it up in the Proxmox console"
    fi
  else
    for i in "${!VM_NAMES[@]}"; do
      [ -n "${VM_IPS[$i]}" ] || die "VM ${VM_IDS[$i]} (${VM_NAMES[$i]}) did not report an IP address"
    done
    msg_ok "All VMs are up: ${VM_IPS[*]}"
  fi
fi

# ------------------------------------------------------- cluster install ----

# guest_run <vmid> <timeout> <command>: runs a command as root inside the VM
# through the guest agent. Sets GUEST_OUT (output on one line) and GUEST_RAW
# (output with \n escapes); succeeds if the command exited 0.
guest_run() {
  local result
  result="$(qm guest exec "$1" --timeout "$2" -- bash -c "$3" 2>/dev/null)" || true
  GUEST_RAW="$(sed -n 's/^ *"out-data" *: *"\(.*\)",\{0,1\} *$/\1/p' <<<"$result")"
  GUEST_OUT="${GUEST_RAW//\\n/}"
  grep -q '"exitcode" *: *0' <<<"$result"
}

# guest_push <vmid> <staging-dir>: copies the files below the staging
# directory to the same paths inside the VM, owned by root.
guest_push() {
  local vmid="$1" stage="$2" attempt result
  (cd "$stage" && find . -type f | tar czf "$TEMP_DIR/push.tgz" --owner=0 --group=0 -T -)
  for attempt in 1 2 3 4 5; do
    result="$(base64 -w0 "$TEMP_DIR/push.tgz" |
      qm guest exec "$vmid" --pass-stdin 1 --timeout 60 -- bash -c 'base64 -d | tar xzf - -C / --no-same-owner' 2>>"$WORK_LOG" || true)"
    if grep -q '"exitcode" *: *0' <<<"$result"; then
      return 0
    fi
    sleep $((attempt * 5))
  done
  return 1
}

# wait_for_install <index>...: waits until the installer finished on these VMs.
wait_for_install() {
  local i pending elapsed=0
  while [ "$elapsed" -lt 3600 ]; do
    pending=0
    for i in "$@"; do
      guest_run "${VM_IDS[$i]}" 30 "systemctl is-active elk-firstboot.service" || true
      case "$GUEST_OUT" in
      active) ;;
      failed)
        msg_error "The installation failed on ${VM_NAMES[$i]} (VM ${VM_IDS[$i]})"
        guest_run "${VM_IDS[$i]}" 30 "tail -n 15 /var/log/elk-install.log" || true
        printf '%b\n' "$GUEST_RAW" | sed 's/^/    /' >&2
        echo "    Inside that VM, see: journalctl -u elk-firstboot   and   /var/log/elk-install.log" >&2
        return 1
        ;;
      *) pending=$((pending + 1)) ;;
      esac
    done
    if [ "$pending" -eq 0 ]; then return 0; fi
    sleep 20
    elapsed=$((elapsed + 20))
  done
  msg_error "The installation did not finish within an hour"
  return 1
}

make_cert() { # <name> <hostname> <ip>
  local name="$1" dir="certs/$1"
  mkdir -p "$dir"
  quiet openssl req -newkey rsa:2048 -nodes -keyout "$dir/$name.key" -subj "/CN=$name" -out "$dir/$name.csr"
  printf 'subjectAltName=DNS:%s,DNS:%s,DNS:localhost,IP:127.0.0.1,IP:%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\n' \
    "$name" "$2" "$3" >"$dir/$name.ext"
  quiet openssl x509 -req -in "$dir/$name.csr" -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
    -days 1095 -sha256 -extfile "$dir/$name.ext" -out "$dir/$name.leaf"
  # Full chain, so clients can verify the certificate from the CA alone.
  cat "$dir/$name.leaf" certs/ca.crt >"$dir/$name.crt"
}

# stage_cert <staging-dir> <name>: lays out one service's certificate files
# the way the installer expects them.
stage_cert() {
  local target="$1/opt/elk/certs/$2"
  mkdir -p "$target/ca" "$target/$2"
  cp certs/ca.crt "$target/ca/ca.crt"
  cp "certs/$2/$2.crt" "certs/$2/$2.key" "$target/$2/"
}

start_install() { # <index> <staging-dir>
  guest_push "${VM_IDS[$1]}" "$2" || die "Could not copy the configuration to ${VM_NAMES[$1]}"
  guest_run "${VM_IDS[$1]}" 60 "systemctl enable elk-firstboot.service && systemctl start --no-block elk-firstboot.service" ||
    die "Could not start the installation on ${VM_NAMES[$1]}"
}

if [ "$MODE" = "cluster" ]; then
  VMS_DONE="yes"
  ES_INDEXES=()
  ES_HOSTS=""
  KIBANA_INDEX=0
  for i in "${!VM_NAMES[@]}"; do
    if [ "${VM_ROLES[$i]}" = "es" ]; then
      ES_INDEXES+=("$i")
      ES_HOSTS="${ES_HOSTS:+$ES_HOSTS,}$(printf 'es%02d' $((i + 1)))=${VM_IPS[$i]}"
    else
      KIBANA_INDEX="$i"
    fi
  done

  msg_info "Creating the certificate authority and certificates"
  umask 077
  mkdir -p certs
  cat >certs/ca.cnf <<'CA_EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Elastic Stack CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CA_EOF
  quiet openssl req -x509 -newkey rsa:4096 -nodes -days 3650 -sha256 -config certs/ca.cnf \
    -keyout certs/ca.key -out certs/ca.crt
  for i in "${ES_INDEXES[@]}"; do
    make_cert "$(printf 'es%02d' $((i + 1)))" "${VM_NAMES[$i]}" "${VM_IPS[$i]}"
  done
  make_cert kibana "${VM_NAMES[$KIBANA_INDEX]}" "${VM_IPS[$KIBANA_INDEX]}"
  make_cert fleet-server "${VM_NAMES[$KIBANA_INDEX]}" "${VM_IPS[$KIBANA_INDEX]}"
  msg_ok "Certificates created"

  msg_info "Starting the Elasticsearch installation"
  for i in "${ES_INDEXES[@]}"; do
    node="$(printf 'es%02d' $((i + 1)))"
    stage="stage-${VM_IDS[$i]}"
    mkdir -p "$stage/etc"
    stage_cert "$stage" "$node"
    {
      echo "ELK_ROLE=es"
      echo "ELK_NODE_NAME=${node}"
      echo "ELK_ES_HOSTS=${ES_HOSTS}"
      echo "ELK_HOST=${VM_IPS[$i]}"
      echo "ELASTIC_PASSWORD=${ELASTIC_PASSWORD}"
      if [ -n "${STACK_VERSION:-}" ]; then echo "STACK_VERSION=${STACK_VERSION}"; fi
    } >"$stage/etc/elk-install.env"
    start_install "$i" "$stage"
  done
  msg_ok "Elasticsearch is being installed on ${#ES_INDEXES[@]} VM(s) (about 10 minutes)"

  msg_info "Waiting for the Elasticsearch installation"
  wait_for_install "${ES_INDEXES[@]}" || exit 1
  msg_ok "Elasticsearch is installed on all nodes"

  msg_info "Waiting for the cluster to form"
  CLUSTER_OK="no"
  for _ in $(seq 1 20); do
    if guest_run "${VM_IDS[${ES_INDEXES[0]}]}" 120 "cd /opt/elk && pw=\$(sed -n 's/^ELASTIC_PASSWORD=//p' .env) && curl -s --max-time 90 --cacert ca.crt -u \"elastic:\$pw\" 'https://localhost:9200/_cluster/health?wait_for_nodes=${#ES_INDEXES[@]}&wait_for_status=yellow&timeout=60s' | grep -q '\"number_of_nodes\":${#ES_INDEXES[@]}'"; then
      CLUSTER_OK="yes"
      break
    fi
    sleep 15
  done
  [ "$CLUSTER_OK" = "yes" ] || die "The Elasticsearch nodes did not form a cluster. Check 'docker compose logs' in /opt/elk on the nodes."
  msg_ok "Elasticsearch cluster formed (${#ES_INDEXES[@]} node(s))"

  msg_info "Installing Kibana and Fleet Server (about 10 minutes)"
  stage="stage-${VM_IDS[$KIBANA_INDEX]}"
  mkdir -p "$stage/etc" "$stage/opt/elk/ca"
  stage_cert "$stage" kibana
  stage_cert "$stage" fleet-server
  # The CA key is kept on this VM (root only) for issuing certificates later.
  cp certs/ca.key certs/ca.crt "$stage/opt/elk/ca/"
  {
    echo "ELK_ROLE=kibana"
    echo "ELK_ES_HOSTS=${ES_HOSTS}"
    echo "ELK_HOST=${VM_IPS[$KIBANA_INDEX]}"
    echo "ELASTIC_PASSWORD=${ELASTIC_PASSWORD}"
    echo "KIBANA_PASSWORD=${KIBANA_PASSWORD}"
    if [ -n "${STACK_VERSION:-}" ]; then echo "STACK_VERSION=${STACK_VERSION}"; fi
  } >"$stage/etc/elk-install.env"
  umask 022
  start_install "$KIBANA_INDEX" "$stage"
  wait_for_install "$KIBANA_INDEX" || exit 1
  msg_ok "Kibana and Fleet Server are installed"
fi

# --------------------------------------------------------------- summary ----

echo
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
if [ "$MODE" = "single" ]; then
  HOST_LABEL="${VM_IPS[0]:-<vm-ip>}"
  ES_LABEL="$HOST_LABEL"
  echo "${GN}  ✅ VM ${VM_IDS[0]} (${VM_NAMES[0]}) created${CL}"
else
  HOST_LABEL="${VM_IPS[$KIBANA_INDEX]}"
  ES_LABEL="${VM_IPS[${ES_INDEXES[0]}]}"
  echo "${GN}  ✅ Elastic Stack cluster is running on ${#VM_NAMES[@]} VMs${CL}"
fi
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
echo
if [ "$MODE" = "cluster" ]; then
  echo "  ${BL}VMs${CL}"
  for i in "${!VM_NAMES[@]}"; do
    printf '    • VM %s  %-14s %s\n' "${VM_IDS[$i]}" "${VM_NAMES[$i]}" "${VM_IPS[$i]}"
  done
elif [ "$START_VM" = "yes" ]; then
  echo "  The Elastic Stack is now being installed inside the VM. This takes"
  echo "  about 10 minutes; the URLs below work once it has finished."
  echo "  Follow the progress inside the VM with:  journalctl -fu elk-firstboot"
else
  echo "  The VM is stopped. On its first boot it installs the Elastic Stack,"
  echo "  which takes about 10 minutes."
  echo "  Follow the progress inside the VM with:  journalctl -fu elk-firstboot"
fi
echo
echo "  ${BL}VM login${CL} (console or SSH)"
echo "    • User:          ${GN}debian${CL}  (sudo with password)"
echo "    • Password:      ${GN}${DEBIAN_PASSWORD}${CL}"
echo "    • Root password: ${GN}${ROOT_PASSWORD}${CL}  (console only)"
if [ -n "$SSH_PUBKEY_FILE" ]; then
  echo "    • SSH key:       ${SSH_PUBKEY_FILE} is authorized for 'debian'"
fi
echo
echo "  ${BL}Elastic Stack${CL}"
echo "    • Kibana:         ${YW}https://${HOST_LABEL}:5601${CL}"
echo "    • Elasticsearch:  ${YW}https://${ES_LABEL}:9200${CL}"
echo "    • Fleet Server:   ${YW}https://${HOST_LABEL}:8220${CL}"
echo "    • Username:       ${GN}elastic${CL}"
echo "    • Password:       ${GN}${ELASTIC_PASSWORD}${CL}"
echo
echo "  ${BL}Inside each VM${CL}"
echo "    • Settings and credentials:  /opt/elk/.env"
echo "    • CA certificate:            /opt/elk/ca.crt"
echo "    • Install log:               /var/log/elk-install.log"
echo "    • Status:                    cd /opt/elk && sudo docker compose ps"
echo
echo "  ${RD}Save these passwords now; they are not shown again.${CL}"
if [ "$MODE" = "cluster" ]; then
  echo "  The certificates and the cluster configuration use the addresses above,"
  echo "  so keep them fixed (static addresses or DHCP reservations)."
  echo "  The CA key is in /opt/elk/ca on ${VM_NAMES[$KIBANA_INDEX]} (root only)."
else
  echo "  The certificates are issued for the IP address the VM has on its first"
  echo "  boot, so give it a static address or a DHCP reservation."
fi
echo
