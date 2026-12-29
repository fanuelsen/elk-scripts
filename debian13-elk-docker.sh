#!/usr/bin/env bash
#
# Proxmox VE: create a Debian 13 VM that installs Docker + the Elastic Stack
# (Elasticsearch, Kibana, Fleet Server) on its first boot.
# Run on the Proxmox host as root. The stack itself is installed inside the VM
# by elk-docker-install.sh, taken from next to this script or from GitHub.
# License: MIT
#
# Usage:   bash debian13-elk-docker.sh [--yes]
#
# Optional environment variables (they also preset the interactive dialogs):
#   VMID             VM ID                              (default: next free ID)
#   VM_NAME          VM name and hostname               (default: elk-docker)
#   STORAGE          Storage pool for the disks         (default: asked, or the only one)
#   RAM_SIZE         Memory in MB, minimum 4096         (default: 8192)
#   DISK_SIZE        Disk size in GB, minimum 30        (default: 50)
#   CORE_COUNT       CPU cores                          (default: 4)
#   BRIDGE           Network bridge                     (default: vmbr0)
#   VLAN             VLAN tag                           (default: none)
#   START_VM         yes | no, with --yes               (default: yes)
#   SSH_PUBKEY_FILE  Public key to authorize for the 'debian' user
#   STACK_VERSION / ELK_NODES   passed on to the installer inside the VM
#   ELK_INSTALLER_URL           where to download elk-docker-install.sh from

set -Eeuo pipefail

INSTALLER_URL="${ELK_INSTALLER_URL:-https://raw.githubusercontent.com/fanuelsen/elk-scripts/refs/heads/main/elk-docker-install.sh}"
IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.qcow2"
BACKTITLE="Proxmox VE - Debian 13 + Elastic Stack"
# Resolved now, before the script changes directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"

ASSUME_YES="no"
for arg in "$@"; do
  case "$arg" in
  -y | --yes) ASSUME_YES="yes" ;;
  -h | --help)
    if [ -f "$0" ]; then
      sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
    else
      echo "Usage: debian13-elk-docker.sh [--yes]  (settings are described in the README)"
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
msg_error() { printf '\r\033[K  ❌ %s%s%s\n' "$RD" "$1" "$CL" >&2; }
die() {
  msg_error "$1"
  exit 1
}

TEMP_DIR=""
WORK_LOG=""
VM_CREATED="no"
VM_DONE="no"

cleanup() {
  if [ "$VM_CREATED" = "yes" ] && [ "$VM_DONE" != "yes" ]; then
    qm stop "$VMID" >/dev/null 2>&1 || true
    qm destroy "$VMID" --purge >/dev/null 2>&1 || true
    echo "  Removed the incomplete VM $VMID" >&2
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

get_valid_nextid() {
  local try_id
  try_id=$(pvesh get /cluster/nextid)
  while true; do
    if [ -f "/etc/pve/qemu-server/${try_id}.conf" ] || [ -f "/etc/pve/lxc/${try_id}.conf" ]; then
      try_id=$((try_id + 1))
      continue
    fi
    if grep -qE "(^|[-_])${try_id}($|[-_])" <<<"$(lvs --noheadings -o lv_name 2>/dev/null)"; then
      try_id=$((try_id + 1))
      continue
    fi
    break
  done
  echo "$try_id"
}

# ---------------------------------------------------------------- checks ----

header_info

[ "$(id -u)" -eq 0 ] || die "Please run this script as root on the Proxmox host."
command -v pveversion >/dev/null 2>&1 || die "This script must be run on a Proxmox VE host."
[ "$(dpkg --print-architecture)" = "amd64" ] || die "This script only supports amd64 hosts."

PVE_VER="$(pveversion | awk -F'/' '{print $2}' | awk -F'-' '{print $1}')"
PVE_MAJOR="${PVE_VER%%.*}"
if ! [[ "$PVE_MAJOR" =~ ^[0-9]+$ ]] || [ "$PVE_MAJOR" -lt 8 ]; then
  die "Proxmox VE ${PVE_VER} is not supported (8.0 or newer is required)."
fi

if [ "$ASSUME_YES" != "yes" ] && { [ ! -t 0 ] || ! command -v whiptail >/dev/null 2>&1; }; then
  die "No interactive terminal available; run with --yes (see --help for the settings)."
fi

# -------------------------------------------------------------- settings ----

VMID="${VMID:-$(get_valid_nextid)}"
HN="${VM_NAME:-elk-docker}"
RAM_SIZE="${RAM_SIZE:-8192}"
DISK_SIZE="${DISK_SIZE:-50}"
DISK_SIZE="${DISK_SIZE%[Gg]}"
CORE_COUNT="${CORE_COUNT:-4}"
BRG="${BRIDGE:-vmbr0}"
VLAN_TAG="${VLAN:-}"
STORAGE="${STORAGE:-}"
START_VM="${START_VM:-yes}"
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-}"
GEN_MAC="02:$(openssl rand -hex 5 | awk '{print toupper($0)}' | sed 's/\(..\)/\1:/g; s/.$//')"

show_settings() {
  echo "  ${BL}Settings${CL}"
  echo "    • VM ID:      ${VMID}"
  echo "    • Name:       ${HN}"
  echo "    • CPU:        ${CORE_COUNT} cores (type: host)"
  echo "    • RAM:        ${RAM_SIZE}MB"
  echo "    • Disk:       ${DISK_SIZE}GB"
  echo "    • Network:    ${BRG}${VLAN_TAG:+, VLAN ${VLAN_TAG}}"
  echo
}

show_settings

if [ "$ASSUME_YES" != "yes" ]; then
  if ! whiptail --backtitle "$BACKTITLE" --title "CONFIRM" --yesno \
    "Create a Debian 13 VM with Docker and the Elastic Stack\n(Elasticsearch, Kibana, Fleet Server) using the settings shown?" 10 70; then
    echo "  Cancelled"
    exit 0
  fi

  if whiptail --backtitle "$BACKTITLE" --title "CUSTOMIZE" --defaultno --yesno \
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

[[ "$VMID" =~ ^[0-9]+$ ]] || die "Invalid VM ID: $VMID"
if [ -f "/etc/pve/qemu-server/${VMID}.conf" ] || [ -f "/etc/pve/lxc/${VMID}.conf" ]; then
  die "VM ID $VMID is already in use."
fi
{ [[ "$RAM_SIZE" =~ ^[0-9]+$ ]] && [ "$RAM_SIZE" -ge 4096 ]; } || die "RAM must be a number of MB, at least 4096 (got: $RAM_SIZE)"
{ [[ "$DISK_SIZE" =~ ^[0-9]+$ ]] && [ "$DISK_SIZE" -ge 30 ]; } || die "Disk size must be a number of GB, at least 30 (got: $DISK_SIZE)"
{ [[ "$CORE_COUNT" =~ ^[0-9]+$ ]] && [ "$CORE_COUNT" -ge 2 ]; } || die "CPU cores must be a number, at least 2 (got: $CORE_COUNT)"
if [ -n "$VLAN_TAG" ]; then
  { [[ "$VLAN_TAG" =~ ^[0-9]+$ ]] && [ "$VLAN_TAG" -ge 1 ] && [ "$VLAN_TAG" -le 4094 ]; } || die "Invalid VLAN tag: $VLAN_TAG"
fi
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
      "Select the storage pool for ${HN}:\n" 16 $((MSG_MAX_LENGTH + 23)) 6 \
      "${STORAGE_MENU[@]}" 3>&1 1>&2 2>&3) || die "Cancelled"
  done
fi
msg_ok "Using ${STORAGE} for storage"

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

FILE="$(basename "$IMAGE_URL")"
echo "  Downloading ${IMAGE_URL}"
curl -f#SL -o "$FILE" "$IMAGE_URL" || die "Failed to download the Debian 13 image."
msg_ok "Downloaded ${FILE}"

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

# First boot: install Docker and the stack. Runs again on the next boot if it
# failed (for example without network), and never again once it succeeded.
cat >elk-firstboot.service <<'UNIT_EOF'
[Unit]
Description=Elastic Stack first-boot installation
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

msg_info "Customizing the image (packages, users, first-boot installer)"
CUSTOMIZE_ARGS=(-q -a "$FILE"
  --install "qemu-guest-agent,sudo,openssh-server,ca-certificates,curl"
  --hostname "$HN"
  --run-command "useradd -m -s /bin/bash -G sudo debian"
  --root-password "file:$TEMP_DIR/root.pw"
  --password "debian:file:$TEMP_DIR/debian.pw"
  --upload "$TEMP_DIR/installer.sh:/usr/local/sbin/elk-docker-install.sh"
  --chmod "0755:/usr/local/sbin/elk-docker-install.sh"
  --upload "$TEMP_DIR/elk-install.env:/etc/elk-install.env"
  --chmod "0600:/etc/elk-install.env"
  --upload "$TEMP_DIR/elk-firstboot.service:/etc/systemd/system/elk-firstboot.service"
  --run-command "systemctl enable elk-firstboot.service"
  --run-command "apt-get clean"
  --run-command "truncate -s 0 /etc/machine-id")
if [ -n "$SSH_PUBKEY_FILE" ]; then
  CUSTOMIZE_ARGS+=(--ssh-inject "debian:file:$SSH_PUBKEY_FILE")
fi
quiet virt-customize "${CUSTOMIZE_ARGS[@]}"
msg_ok "Image customized"

msg_info "Expanding the root partition to ${DISK_SIZE}GB"
quiet qemu-img create -f qcow2 expanded.qcow2 "${DISK_SIZE}G"
quiet virt-resize --expand /dev/sda1 "$FILE" expanded.qcow2
mv expanded.qcow2 "$FILE"
msg_ok "Expanded the image to ${DISK_SIZE}GB"

# -------------------------------------------------------------------- VM ----

STORAGE_TYPE="$(pvesm status -storage "$STORAGE" | awk 'NR>1 {print $2}')"
case "$STORAGE_TYPE" in
nfs | dir | cifs)
  DISK_EXT=".qcow2"
  DISK_REF="$VMID/"
  DISK_IMPORT="-format qcow2"
  THIN=""
  ;;
btrfs)
  DISK_EXT=".raw"
  DISK_REF="$VMID/"
  DISK_IMPORT="-format raw"
  THIN=""
  ;;
*)
  DISK_EXT=""
  DISK_REF=""
  DISK_IMPORT=""
  THIN="discard=on,ssd=1,"
  ;;
esac
DISK0="vm-${VMID}-disk-0${DISK_EXT}"
DISK1="vm-${VMID}-disk-1${DISK_EXT}"
DISK0_REF="${STORAGE}:${DISK_REF}${DISK0}"
DISK1_REF="${STORAGE}:${DISK_REF}${DISK1}"

msg_info "Creating the VM"
VM_CREATED="yes"
# CPU type 'host' is required: Elasticsearch 9 needs x86-64-v2 instructions.
quiet qm create "$VMID" -agent 1 -tablet 0 -bios ovmf -cpu host -cores "$CORE_COUNT" -memory "$RAM_SIZE" \
  -name "$HN" -tags elk,docker,elasticsearch \
  -net0 "virtio,bridge=${BRG},macaddr=${GEN_MAC}${VLAN_TAG:+,tag=${VLAN_TAG}}" \
  -onboot 1 -ostype l26 -scsihw virtio-scsi-pci
quiet pvesm alloc "$STORAGE" "$VMID" "$DISK0" 4M
# shellcheck disable=SC2086
quiet qm importdisk "$VMID" "$FILE" "$STORAGE" $DISK_IMPORT
quiet qm set "$VMID" \
  -efidisk0 "${DISK0_REF},efitype=4m" \
  -scsi0 "${DISK1_REF},${THIN}size=${DISK_SIZE}G" \
  -boot order=scsi0 \
  -serial0 socket
quiet qm set "$VMID" -description "<div align='center'><h2>Debian 13 + Docker + Elastic Stack</h2><p>Elasticsearch, Kibana and Fleet Server (Docker Compose in /opt/elk)</p><p>Credentials: /opt/elk/.env inside the VM</p></div>"
VM_DONE="yes"
msg_ok "VM created (ID: ${VMID})"

if [ "$ASSUME_YES" != "yes" ]; then
  if whiptail --backtitle "$BACKTITLE" --title "START VM" --yesno "Start the VM now?" 9 60; then
    START_VM="yes"
  else
    START_VM="no"
  fi
fi

VM_IP=""
if [ "$START_VM" = "yes" ]; then
  msg_info "Starting the VM"
  quiet qm start "$VMID"
  msg_ok "VM started"

  msg_info "Waiting for the VM to report its IP address"
  for _ in $(seq 1 36); do
    VM_IP="$(qm guest cmd "$VMID" network-get-interfaces 2>/dev/null |
      grep -oE '"ip-address" *: *"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"' |
      grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v '^127\.' | head -n 1 || true)"
    if [ -n "$VM_IP" ]; then break; fi
    sleep 5
  done
  if [ -n "$VM_IP" ]; then
    msg_ok "VM IP address: ${VM_IP}"
  else
    msg_error "The VM did not report an IP address yet; look it up in the Proxmox console"
  fi
fi
HOST_LABEL="${VM_IP:-<vm-ip>}"

# --------------------------------------------------------------- summary ----

echo
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
echo "${GN}  ✅ VM ${VMID} (${HN}) created${CL}"
echo "${GN}═══════════════════════════════════════════════════════════${CL}"
echo
if [ "$START_VM" = "yes" ]; then
  echo "  The Elastic Stack is now being installed inside the VM. This takes"
  echo "  about 10 minutes; the URLs below work once it has finished."
else
  echo "  The VM is stopped. On its first boot it installs the Elastic Stack,"
  echo "  which takes about 10 minutes."
fi
echo "  Follow the progress inside the VM with:  journalctl -fu elk-firstboot"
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
echo "    • Elasticsearch:  ${YW}https://${HOST_LABEL}:9200${CL}"
echo "    • Fleet Server:   ${YW}https://${HOST_LABEL}:8220${CL}"
echo "    • Username:       ${GN}elastic${CL}"
echo "    • Password:       ${GN}${ELASTIC_PASSWORD}${CL}"
echo
echo "  ${BL}Inside the VM${CL}"
echo "    • Settings and credentials:  /opt/elk/.env"
echo "    • CA certificate:            /opt/elk/ca.crt"
echo "    • Install log:               /var/log/elk-install.log"
echo "    • Status:                    cd /opt/elk && sudo docker compose ps"
echo
echo "  ${RD}Save these passwords now; they are not shown again.${CL}"
echo "  The certificates are issued for the IP address the VM has on its first"
echo "  boot, so give it a static address or a DHCP reservation."
echo
