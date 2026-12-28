# HAProxy Studio

Self-hosted administration interface for HAProxy.

[Документация на русском](README.md) · [Installation](docs/installation.ru.md) · [Changelog](CHANGELOG.md)

## Visual service publishing

The Russian-language wizard publishes HTTP/HTTPS, Exchange, RD Gateway, RD Web, RDP, SSH, mail protocols, databases and generic TCP/TLS services. It includes certificate import (PEM/CRT/KEY and PFX/P12), redirects, backend pools, health checks, source IP restrictions and edit/disable/delete workflows. [Wizard guide](docs/services.ru.md). OpenSSL CLI and system CA certificates are required for native certificate/TLS operations.

## Accounts and resource maintenance

Studio supports password changes, administrator and viewer accounts, certificate management and deletion of manually configured backend pools with dependency checks. Existing administrator credentials migrate without rotation. [Administration guide (Russian)](docs/administration.ru.md).

## HAProxy compatibility and readiness

Write mode accepts stable HAProxy 2.4–3.4. Syntax is tested against the 2.4, 2.6, 2.8, 3.0, 3.2, 3.3 and 3.4 branches using `python3 scripts/check-haproxy-matrix.py`. End-to-end RDS/Exchange and production deployment checks remain specific to your environment. Every apply still validates with the installed binary.

The `--check` diagnostic reports runtime settings without writing configuration. [Troubleshooting guide in Russian](docs/installation.ru.md#если-что-то-не-работает).

## Native installation

Studio uses Python 3.9+ and systemd for native installation. The guide covers Ubuntu 22.04, 24.04 and 26.04, Debian 12+, Rocky Linux 9, AlmaLinux 9 and CentOS Stream 9. CI exercises distribution userspace and HAProxy configuration validation. [Installation by OS](docs/installation.ru.md#шаг-1-выберите-свою-ос)

On a fresh Ubuntu server, install the dependencies, clone the repository and run the installer:

```sh
sudo apt update
sudo apt install -y git python3 openssl ca-certificates iproute2
git clone https://github.com/ITNetSystem/haproxy-studio.git
cd haproxy-studio
sudo sh scripts/install.sh
```

With HAProxy already installed, run `sudo sh scripts/install.sh --skip-haproxy`. Check the server paths in `/etc/haproxy-studio/config.json`, then use `sudo sh scripts/install.sh --skip-haproxy --manage` to enable write mode. On Debian install HAProxy via APT. On Rocky Linux, AlmaLinux and CentOS Stream use DNF. [Installer options](docs/installation.ru.md#параметры-установщика)

Sign in as `admin` at the URL printed by the installer. Read the initial password from `/var/lib/haproxy-studio/initial-password`. For direct HTTPS by IP, verify the displayed certificate fingerprint. For a loopback installation, use an [SSH tunnel](docs/installation.ru.md#шаг-5-проверьте-службу-и-войдите-в-панель).

[Update Studio](docs/installation.ru.md#обновление-установленной-панели) · [Publish Studio through HAProxy](docs/installation.ru.md#постоянный-доступ-по-https) · [Add backup HTTPS access by IP](docs/installation.ru.md#резервный-вход-по-ip)

## Configuration and portability

Copy `config.example.json` to a private file. Set `STUDIO_CONFIG` to its path.
Every host-specific path is configurable: executable (auto-detected with PATH plus
/usr/local/sbin and /usr/sbin fallbacks), config, extra config directory, runtime
socket, certificate directory, state directory, URL and port. Reload and health
checks are argument arrays, executed without a shell. A non-systemd host can use
its own command adapter. Runtime socket access requires appropriate file permissions.
The systemd unit allows writes under /etc/haproxy, /etc/haproxy-studio and the state directory.
If changing paths, update ReadWritePaths too. SELinux may require a local policy;
the installer never disables it. Windows/macOS are development/browser clients,
not native management targets for a Linux HAProxy service.

## Docker

```sh
docker compose up -d --build
docker compose exec studio cat /var/lib/haproxy-studio/initial-password
```

The provided container is a **read-only monitor** for the host HAProxy. Adjust bind
mounts and runtime socket path to your host. The image does not include a second
HAProxy binary and does not validate or apply host configs. A read-only bind mount
does not make Unix socket commands read-only: the application issues only `show info`
and `show stat`. No Docker socket, privileged container, host PID namespace or host
systemd mount is required. Docker Desktop cannot access a remote Linux HAProxy socket
through local mounts. For full control install natively on the HAProxy host.
For SELinux hosts use a reviewed local policy, not indiscriminate relabelling of
system HAProxy directories. The image builds locally and the test suite passes on its Debian/Python 3.12 base; host-mount deployment on other OSes is not yet verified.

## Changes and recovery

Write mode: configuration draft → HAProxy validation → redacted diff → explicit
apply. Applying rechecks the revision and validates again, stores a private backup,
replaces the file atomically, then gracefully reloads HAProxy. A failed reload
restores the previous file and attempts a recovery reload. The UI reports recovery
failure and keeps the backup. Backups and credentials live outside the repository.
Extra *.cfg files participate in revision checks and validation. The service wizard
and raw editor change the main file; manual backend deletion can also update
referencing rules and pools in conf.d with backup and rollback across changed files. Secrets stay masked with protected placeholders. The editor
preserves non-UTF-8 bytes in unchanged lines.

## Development

```sh
cp config.example.json config.json
# Set local state_dir and your public_url; keep read_only true.
STUDIO_CONFIG=./config.json python3 -m haproxy_studio
python3 -m unittest discover -s tests -v
```

## License and private data

MIT licensed. Server settings, account databases, certificates, private keys and
backups belong outside the source tree and are excluded from release archives.
The installer does not upload source or runtime data to GitHub.
