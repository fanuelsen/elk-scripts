# ELK Stack Deployment Scripts

Automated deployment of Elasticsearch, Kibana and Fleet Server with Docker.

## Overview

| Script | Run it on | What it does |
|--------|-----------|--------------|
| `elk-docker-install.sh` | Any Debian-based system (amd64) | Installs Docker and the Elastic Stack |
| `debian13-elk-docker.sh` | A Proxmox VE host (8.0 or newer) | Creates a Debian 13 VM that runs the installer above on its first boot |
| `debian13-elk-docker.sh --cluster` | A Proxmox VE host (8.0 or newer) | Creates one VM per Elasticsearch node plus one for Kibana and Fleet Server |

All of them end up with an installation in `/opt/elk` that is managed the
same way.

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

### Proxmox VE (cluster on separate VMs)

```bash
curl -fsSLO https://raw.githubusercontent.com/fanuelsen/elk-scripts/refs/heads/main/debian13-elk-docker.sh
bash debian13-elk-docker.sh --cluster
```

This creates three Elasticsearch VMs and one VM for Kibana and Fleet Server,
waits until the whole cluster is running (about 20 minutes) and prints the
addresses and passwords. See [Cluster on separate VMs](#cluster-on-separate-vms).

## What you get

| Component | Port | Notes |
|-----------|------|-------|
| Elasticsearch | 9200 (HTTPS) | 1 node, or 3 nodes with 16GB+ RAM |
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
| RAM | 4GB (single node) | 8GB (single node), 16GB+ (three nodes) |
| Free disk | 20GB | 50GB+ |
| CPU | 2 cores | 4+ cores, x86-64-v2 |

- 4GB is a bare minimum: everything runs, but with almost no memory to spare
  and a slow first start. Use 8GB for anything beyond a quick trial.
- Debian 11+, Ubuntu 20.04+ or a derivative, amd64, with internet access.
- For the Proxmox script: Proxmox VE 8.0 or newer. `libguestfs-tools` is
  installed on the host if missing.

## Installer options (`elk-docker-install.sh`)

Set these as environment variables, for example
`sudo ELK_NODES=1 bash elk-docker-install.sh --yes`.

| Variable | Default | Meaning |
|----------|---------|---------|
| `STACK_VERSION` | `9.6.0` | Elastic Stack version |
| `ELK_NODES` | `3` with 16GB+ RAM, else `1` | Elasticsearch nodes (1 or 3) |
| `ELK_HOST` | primary IPv4 address | IP or DNS name clients use to reach the host |
| `ELK_DIR` | `/opt/elk` | Installation directory |
| `BIND_ADDRESS` | `0.0.0.0` | Address the ports are published on |
| `ELK_USERNS_REMAP` | `auto` | `auto` enables it only on a fresh Docker install; `yes` / `no` |
| `ELK_SKIP_FLEET` | `no` | `yes` skips the Fleet Server setup |
| `ELASTIC_PASSWORD`, `KIBANA_PASSWORD` | random | Preset passwords for a new installation |
| `ELK_ROLE`, `ELK_NODE_NAME`, `ELK_ES_HOSTS` | `all` | Run only one part of a [cluster on separate VMs](#cluster-on-separate-vms) |

`--yes` skips the confirmation prompt. `--renew-certs` issues new TLS
certificates on an existing installation (see Troubleshooting).

Three nodes on one host do not add redundancy, they only use more memory, so
a single node is the default below 16GB.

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
| `RAM_SIZE` | `8192` | Memory in MB (minimum 4096; 16384 or more gives three nodes) |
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
Give the VM a DHCP reservation, or a static address from the start:

```bash
IP_ADDRESS=192.168.1.50/24 GATEWAY=192.168.1.1 bash debian13-elk-docker.sh --yes
```

`DNS` sets the DNS server and defaults to the gateway.

## Cluster on separate VMs

`debian13-elk-docker.sh --cluster` gives every Elasticsearch node its own VM
and puts Kibana and Fleet Server on another one. Each VM runs Docker with the
same `/opt/elk` layout as the single-VM setup, but only its own part of the
stack. Unlike three nodes inside one VM, this survives the loss of a VM, and
the nodes can be upgraded one at a time while the cluster keeps running.

| Variable | Default | Meaning |
|----------|---------|---------|
| `VM_PREFIX` | `elk` | VM names: `<prefix>-es01` ..., `<prefix>-kibana` |
| `ES_COUNT` | `3` | Elasticsearch VMs (1, 3 or 5) |
| `ES_RAM_SIZE`, `ES_DISK_SIZE`, `ES_CORE_COUNT` | `8192`, `50`, `4` | Size of each Elasticsearch VM (MB, GB, cores) |
| `KIBANA_RAM_SIZE`, `KIBANA_DISK_SIZE`, `KIBANA_CORE_COUNT` | `4096`, `30`, `2` | Size of the Kibana and Fleet Server VM |
| `CLUSTER_IPS` | DHCP | Static addresses, comma separated: Elasticsearch VMs first, Kibana VM last |
| `GATEWAY`, `DNS`, `IP_PREFIX` | none, the gateway, `24` | Network settings for `CLUSTER_IPS` |

`STORAGE`, `BRIDGE`, `VLAN`, `SSH_PUBKEY_FILE` and `STACK_VERSION` work as
above. The VMs get the next free VM IDs.

```bash
STORAGE=local-lvm GATEWAY=192.168.1.1 \
  CLUSTER_IPS=192.168.1.51,192.168.1.52,192.168.1.53,192.168.1.54 \
  bash debian13-elk-docker.sh --cluster --yes
```

The nodes find each other by IP address, and the certificates are issued for
those addresses. Use `CLUSTER_IPS`, or make DHCP reservations for the
addresses the VMs got, before you rely on the cluster.

How it is put together:

- The Proxmox script creates the CA and all certificates on the Proxmox host
  and copies each VM only its own key pair through the QEMU guest agent. The
  CA private key ends up in `/opt/elk/ca` on the Kibana VM, readable by root
  only, and is not kept on the Proxmox host.
- Elasticsearch publishes ports 9200 (HTTPS) and 9300 (transport, TLS) on
  each node VM. Kibana, Fleet Server and the agents use all nodes.
- Inside the VMs the same installer runs with `ELK_ROLE=es` or
  `ELK_ROLE=kibana`. `ELK_NODE_NAME` and `ELK_ES_HOSTS`
  (`es01=<ip>,es02=<ip>,...`) describe the cluster; they are stored in
  `/opt/elk/.env`.

### Upgrading a cluster

One VM at a time: the Elasticsearch nodes first, the Kibana VM last. On each
VM:

```bash
sudo STACK_VERSION=9.6.1 elk-docker-install.sh --yes
```

On an Elasticsearch node the installer refuses to start unless the cluster is
green, pauses shard allocation, restarts the node with the new version, and
waits until the node is back and the cluster is green again. Then move on to
the next VM. Since every VM is a small, single-purpose machine, you can also
take a Proxmox snapshot of it right before its upgrade.

### Replacing certificates in a cluster

The service certificates are valid for 3 years, the CA for 10. To replace
them, issue new ones with the CA in `/opt/elk/ca` on the Kibana VM, put them
in `/opt/elk/certs/<name>/` on the VM they belong to, and run
`sudo elk-docker-install.sh --renew-certs` there (Elasticsearch nodes one at a
time). Each of those directories holds `ca/ca.crt`, `<name>/<name>.crt`
(certificate followed by the CA certificate) and `<name>/<name>.key`.

## Enrolling Elastic Agents

1. Copy `/opt/elk/ca.crt` to the machine that will run the agent.
2. In Kibana, open **Fleet → Add agent**, pick a policy and copy the install
   command.
3. Add `--certificate-authorities=/path/to/ca.crt` to that command.

The agent needs the CA file to trust Fleet Server. Trust in Elasticsearch is
part of the Fleet output the installer configures, so nothing else is needed.
On a single-node installation, agent data is stored without replica shards
(`logs@custom`, `metrics@custom`, `traces@custom` and `synthetics@custom`
component templates), which keeps the cluster green.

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

This restarts everything at once, so the stack is down for a few minutes. A
[cluster on separate VMs](#upgrading-a-cluster) is upgraded one node at a
time instead. Read the Elastic upgrade notes before moving to a new major
version.

### Files

| Path | Description |
|------|-------------|
| `/opt/elk/.env` | Settings and credentials |
| `/opt/elk/docker-compose.yml` | Service definitions (generated) |
| `/opt/elk/instances.yml` | Names and addresses in the certificates (not in a cluster on separate VMs) |
| `/opt/elk/certs/` | Certificates of this VM (cluster on separate VMs only) |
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
  of Kibana. The CA is valid for 10 years and the service certificates for 3;
  the installer prints the expiry dates, and `--renew-certs` issues new ones.
- **Keys:** each container only gets the CA certificate and its own key pair.
  The CA private key stays in the `elk_certs` volume, which only the one-shot
  `setup` container mounts.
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

**Out of memory.** Change `ES_MEM_LIMIT` in `/opt/elk/.env` and run
`docker compose up -d`, or give the host more memory.

**The host address changed, or the certificates are about to expire.** Issue
new certificates for the current address. The CA stays the same, so enrolled
agents and imported CA certificates keep working. All containers restart.

```bash
sudo bash elk-docker-install.sh --renew-certs
```

To use a DNS name or a specific address, add it:
`sudo ELK_HOST=elk.example.com bash elk-docker-install.sh --renew-certs`.
Agents that were enrolled with the old address must be able to reach the new
one; re-enroll them if they cannot.

## License

MIT, see [LICENSE](LICENSE).

These scripts are provided as-is. Review them before running them as root, and
test outside production first.

## Resources

- [Elasticsearch documentation](https://www.elastic.co/docs/reference/elasticsearch)
- [Fleet and Elastic Agent documentation](https://www.elastic.co/docs/reference/fleet)
- [Docker documentation](https://docs.docker.com/)
- [Proxmox VE documentation](https://pve.proxmox.com/pve-docs/)
