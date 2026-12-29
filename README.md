# ELK Stack Deployment Scripts

Automated deployment of Elasticsearch, Kibana and Fleet Server with Docker.

## Overview

| Script | Run it on | What it does |
|--------|-----------|--------------|
| `elk-docker-install.sh` | Any Debian-based system (amd64) | Installs Docker and the Elastic Stack |
| `debian13-elk-docker.sh` | A Proxmox VE host (8.0 or newer) | Creates a Debian 13 VM that runs the installer above on its first boot |

Both end up with the same installation in `/opt/elk`.

## Quick start

### Existing Debian/Ubuntu system

```bash
curl -fsSLO https://raw.githubusercontent.com/fanuelsen/elk-scripts/refs/heads/main/elk-docker-install.sh
sudo bash elk-docker-install.sh
```

### Proxmox VE (new VM)

Run as root on the Proxmox host:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/fanuelsen/elk-scripts/refs/heads/main/debian13-elk-docker.sh)"
```

The script prints the VM login and the `elastic` password at the end. The stack
installs itself inside the VM on first boot, which takes about 10 minutes.
Follow it inside the VM with `journalctl -fu elk-firstboot`.

## What you get

| Component | Port | Notes |
|-----------|------|-------|
| Elasticsearch | 9200 (HTTPS) | 3 nodes with 8GB+ RAM, otherwise 1 node |
| Kibana | 5601 (HTTPS) | Log in as `elastic` |
| Fleet Server | 8220 (HTTPS) | Enrolled, with Fleet hosts and output preconfigured |
| Docker CE | - | With userns-remap when the installer installs Docker itself |

- Default version: Elastic Stack 9.6.0 (`STACK_VERSION` overrides it).
- All services use TLS certificates signed by a private CA created during
  installation. The CA certificate is saved as `/opt/elk/ca.crt`.
- Passwords and encryption keys are random and stored in `/opt/elk/.env`.
- The stack starts on boot (`elk-stack.service`).

## Requirements

| | Minimum | Recommended |
|---|---------|-------------|
| RAM | 4GB (single node) | 8GB+ (three nodes) |
| Free disk | 20GB | 50GB+ |
| CPU | 2 cores | 4+ cores, x86-64-v2 |

- Debian 11+, Ubuntu 20.04+ or a derivative, amd64, with internet access.
- For the Proxmox script: Proxmox VE 8.0 or newer. `libguestfs-tools` is
  installed on the host if missing.

## Installer options (`elk-docker-install.sh`)

Set these as environment variables, for example
`sudo ELK_NODES=1 bash elk-docker-install.sh --yes`.

| Variable | Default | Meaning |
|----------|---------|---------|
| `STACK_VERSION` | `9.6.0` | Elastic Stack version |
| `ELK_NODES` | `3` with 8GB+ RAM, else `1` | Elasticsearch nodes (1 or 3) |
| `ELK_HOST` | primary IPv4 address | IP or DNS name clients use to reach the host |
| `ELK_DIR` | `/opt/elk` | Installation directory |
| `BIND_ADDRESS` | `0.0.0.0` | Address the ports are published on |
| `ELK_USERNS_REMAP` | `auto` | `auto` enables it only on a fresh Docker install; `yes` / `no` |
| `ELK_SKIP_FLEET` | `no` | `yes` skips the Fleet Server setup |
| `ELASTIC_PASSWORD`, `KIBANA_PASSWORD` | random | Preset passwords for a new installation |

`--yes` skips the confirmation prompt.

The installer is safe to run again. It keeps the existing passwords, keys and
data, rewrites `docker-compose.yml` (the previous files are kept as `.bak`),
and retries the Fleet setup if that did not finish.

If Docker is already installed, its configuration is left alone, so
userns-remap is not enabled unless you ask for it with `ELK_USERNS_REMAP=yes`.
Enabling it on a host that already runs containers hides those containers,
images and volumes.

## Proxmox options (`debian13-elk-docker.sh`)

Interactive by default. With `--yes` it runs without dialogs, using these
environment variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `VMID` | next free ID | VM ID |
| `VM_NAME` | `elk-docker` | VM name and hostname |
| `STORAGE` | the only pool, otherwise required | Storage pool for the disks |
| `RAM_SIZE` | `8192` | Memory in MB (minimum 4096) |
| `DISK_SIZE` | `50` | Disk in GB (minimum 30) |
| `CORE_COUNT` | `4` | CPU cores |
| `BRIDGE` | `vmbr0` | Network bridge |
| `VLAN` | none | VLAN tag |
| `START_VM` | `yes` | Start the VM after creating it |
| `SSH_PUBKEY_FILE` | none | Public key to authorize for the `debian` user |
| `STACK_VERSION`, `ELK_NODES` | installer defaults | Passed on to the installer in the VM |

Example:

```bash
STORAGE=local-lvm RAM_SIZE=16384 SSH_PUBKEY_FILE=/root/.ssh/id_ed25519.pub bash debian13-elk-docker.sh --yes
```

The VM gets:

- User `debian` with a random password (sudo asks for it) and a random root
  password. Both are printed once at the end. Root can log in on the console
  only; SSH root login with a password is disabled by Debian's defaults.
- CPU type `host`, which Elasticsearch 9 requires.
- The installer in `/usr/local/sbin/elk-docker-install.sh`. If you run the
  Proxmox script from a clone of this repository it uses the local copy,
  otherwise it downloads it from GitHub.

The certificates are issued for the IP address the VM has on its first boot.
Give the VM a static address or a DHCP reservation.

## Enrolling Elastic Agents

1. Copy `/opt/elk/ca.crt` to the machine that will run the agent.
2. In Kibana, open **Fleet → Add agent**, pick a policy and copy the install
   command.
3. Add `--certificate-authorities=/path/to/ca.crt` to that command.

## Management

```bash
cd /opt/elk

docker compose ps          # status
docker compose logs -f     # logs

sudo systemctl stop elk-stack
sudo systemctl start elk-stack
```

Health checks (the password is in `/opt/elk/.env`):

```bash
curl --cacert /opt/elk/ca.crt -u elastic https://localhost:9200/_cluster/health?pretty
curl --cacert /opt/elk/ca.crt https://localhost:5601/api/status
curl --cacert /opt/elk/ca.crt https://localhost:8220/api/status
```

### Upgrading

```bash
cd /opt/elk
sudo nano .env                 # change STACK_VERSION
sudo docker compose pull
sudo docker compose up -d
```

Read the Elastic upgrade notes before moving to a new major version.

### Files

| Path | Description |
|------|-------------|
| `/opt/elk/.env` | Settings and credentials |
| `/opt/elk/docker-compose.yml` | Service definitions (generated) |
| `/opt/elk/instances.yml` | Names and addresses in the certificates |
| `/opt/elk/ca.crt` | CA certificate to give to browsers and agents |
| `/etc/systemd/system/elk-stack.service` | Starts the stack on boot |
| `/etc/sysctl.d/99-elasticsearch.conf` | `vm.max_map_count`, only if it had to be raised |
| `/var/log/elk-install.log` | Installer log |

## Security notes

- **Firewall:** ports published by Docker are not filtered by `ufw`. To limit
  access, set `BIND_ADDRESS` in `/opt/elk/.env` to one address of the host, or
  add rules to the `DOCKER-USER` iptables chain.
- **Certificates:** browsers show a warning until you import `/opt/elk/ca.crt`.
  For public access, put a reverse proxy with a trusted certificate in front
  of Kibana.
- **Credentials:** `/opt/elk/.env` is readable by root only. The `elastic`
  user is a superuser; create personal accounts in Kibana for daily use.

## Troubleshooting

**The installer failed.** The last lines of `/var/log/elk-install.log` are
printed. Fix the cause and run the installer again.

**The first boot of the Proxmox VM did not finish.** Check
`journalctl -u elk-firstboot`. The installation is retried on every boot until
it succeeds.

**A container keeps restarting.**

```bash
cd /opt/elk
docker compose ps
docker compose logs <service>
```

**Out of memory.** Lower `ES_MEM_LIMIT` in `/opt/elk/.env`, or use a single
node on a fresh installation (`ELK_NODES=1`), then run `docker compose up -d`.

**The host address changed.** The certificates no longer match. On a fresh
installation the simplest fix is to start over:

```bash
cd /opt/elk
sudo docker compose --profile fleet down -v   # deletes all Elasticsearch data
sudo rm /opt/elk/.env
sudo bash elk-docker-install.sh
```

## License

MIT, see [LICENSE](LICENSE).

These scripts are provided as-is. Review them before running them as root, and
test outside production first.

## Resources

- [Elasticsearch documentation](https://www.elastic.co/docs/reference/elasticsearch)
- [Fleet and Elastic Agent documentation](https://www.elastic.co/docs/reference/fleet)
- [Docker documentation](https://docs.docker.com/)
- [Proxmox VE documentation](https://pve.proxmox.com/pve-docs/)
