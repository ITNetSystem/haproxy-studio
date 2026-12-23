# HAProxy Studio

## Remote-access templates in 0.36.1

The broker-based RDP farm preset is hidden for new services; existing definitions and imports remain supported. RD Gateway remains available for mstsc over HTTPS. A single passthrough Gateway publication may also serve RD Web/HTML5 when the Windows roles share the same server and public name. Publishing the portal alone does not configure the Gateway role.

## Consistent editing steps in 0.36

Imported Exchange uses the same three editing steps as other services: name/type, publication settings, and review. Renaming a card preserves ACL and backend identifiers. Back/continue transitions retain entered values. The previous compatibility section is now called Additional settings and keeps its existing advanced options.

## Consistent imported Exchange editor in 0.35

Imported Exchange now follows the new-publication layout: listener, domain/certificate/service table, web services, mail and backends. Original ACL restrictions, separate pools and health checks remain intact. Existing shared listeners are shown read-only. Certificate selection uses the same OpenSSL-backed coverage result as the TLS report; missing metadata is reported as unknown rather than a definite mismatch.

## Manual fallback domain fix in 0.34.1

A manual default backend no longer inherits domain ACLs belonging to other pools on its shared listener. Grouping a fallback mail pool into Exchange by server addresses therefore does not add other tenants’ names to its card or search index. This changes discovery only; HAProxy routing remains unchanged and no re-import is required.

## Search and name editing in 0.34

Service search now covers both managed and manual publications using their own names, DNS names, server IPs and public ports. Each result explains the match; shared certificate files and legacy backend names are excluded. Newly added DNS names immediately show matching certificate checkboxes, and name/certificate changes are validated together. DNS fields are multiline, including third-level names. Passwords require at least eight characters.


## Service recognition in 0.14

One classifier identifies application purpose across all 24 wizard types using scoped routes, health checks and ports. It also classifies existing imports without rewriting configuration. Ambiguous services can be labelled manually at import or in the service editor; transport and routing remain unchanged. See [the recognition guide](docs/service-recognition.ru.md).

## Publication and import fixes in 0.13.1

HTTPS publication now discovers a proven local TLS listener behind TCP/SNI. Existing web portals can be explicitly replaced with the RD Web redirect preset. Expired certificates on an unchanged shared frontend are reported separately during ACL import; invalid candidate configurations remain blocked.

## Shared backend and ACL import

Version 0.13 adopts finite Host/SNI ACLs with AND/OR, bounded negation and named path/IP predicates while retaining shared backends verbatim. Routes keep their original positions; pool addresses are edited separately. See [the Russian guide and limitations](docs/acl-import.ru.md).

## Existing HAProxy infrastructure

Version 0.12 adds baseline/candidate diagnostics, a self-publication preset, RD Web redirects terminated at HAProxy, reviewed certificate rotation, and read-only discovery with partial pool address editing. See [the detailed Russian guide and limitations](docs/infrastructure-testing.ru.md). Arbitrary ACLs/shared pools are retained rather than approximated by the full importer; AWS-LC behavior is covered by simulated-build tests, not a native AWS-LC integration run.

[Русская инструкция — основной README](README.md)

Self-hosted Russian-language administration interface for an existing HAProxy.
Independent project: no commercial subscription, vendor account or external telemetry.

## Visual service publishing

The three-step Russian-language wizard publishes HTTP/HTTPS, WebSocket, RDP/RDS Connection Broker, SSH, SMTP/submission/SMTPS, IMAP/IMAPS, POP3/POP3S, ManageSieve, databases and generic TCP/TLS services. It includes certificate import (PEM/CRT/KEY and PFX/P12), redirects, backend pools, health checks, source IP restrictions and edit/disable/delete workflows. [Wizard guide](docs/services.ru.md). OpenSSL CLI and system CA certificates are required for native certificate/TLS operations.

## Accounts and resource maintenance

Version 0.4 adds password changes, administrator/viewer accounts, named certificate management and dependency-aware deletion of manually configured backend pools, including conf.d files. Existing administrator credentials migrate without rotation. [Administration guide (Russian)](docs/administration.ru.md).

## HAProxy compatibility and readiness

Write mode accepts stable HAProxy 2.4–3.4. Syntax is tested against the 2.4, 2.6, 2.8, 3.0, 3.2 and 3.4 branches using `python3 scripts/check-haproxy-matrix.py`. The matrix validates 36 synthetic configurations; it does not prove end-to-end RDS/Exchange behavior or each distribution integration. Every apply still validates with the installed binary.

Version 0.5.1 adds `--check` for non-mutating diagnostics and `Type=notify` readiness. Reinstall the unit and restart the service after updating; `enable --now` does not restart an already running process. See the [Russian troubleshooting guide](docs/installation.ru.md).

## Status

Initial development release. Linux is the administration target. Python 3.9+;
no Python runtime dependencies. Native installation targets Debian 12+, Ubuntu
22.04+, CentOS Stream 9, Rocky Linux 9 and AlmaLinux 9 with systemd. These are
targets, not a claim that production installation was verified on every OS.
CI includes distribution userspace and installed-HAProxy validation tests;
container tests do not verify a booted systemd host or SELinux policy.

## Native installation

Install Python 3.9+ and OpenSSL. On Ubuntu, the installer can install and start HAProxy when missing and prompts before upgrading an installed APT package. On other distributions, install HAProxy with your package manager.
Clone this repository or extract its source archive, then run:

```sh
sudo sh scripts/install.sh
sudoedit /etc/haproxy-studio/config.json
sudo systemctl enable --now haproxy-studio
sudo cat /var/lib/haproxy-studio/initial-password
```

On a fresh Ubuntu installation, open the HTTPS URL printed by the installer and
verify the displayed certificate fingerprint before trusting the self-signed
certificate. Use `--listen IP` to choose another interface. When Studio listens
on loopback, use `ssh -L 9130:127.0.0.1:9130 user@server` from your computer and
open `http://127.0.0.1:9130/haproxy-admin/`. Sign in as `admin`.
For permanent browser access, configure an HTTPS reverse proxy and set `public_url`
to its exact origin (for example `https://admin.example.org`, without the base path).
No firewall, DNS or public proxy rule is created by the installer.
The initial password is generated locally, never committed or printed in logs.

An ordinary reinstall preserves the Studio configuration. Use `--skip-haproxy` to manage the proxy package separately, and `--system-haproxy` to use only configured APT repositories. Native apply mode needs
privileges to read HAProxy dependencies, replace its config, and reload the service.
When the installer sets up both HAProxy and Studio on a fresh Ubuntu server, it enables management after validating the HAProxy configuration and checking service health. Pass `--read-only` for a fresh monitoring installation. To enable management on an existing native installation, run `sudo sh scripts/install.sh --skip-haproxy --manage`.

## Configuration and portability

Copy `config.example.json` to a private file. Set `STUDIO_CONFIG` to its path.
Every host-specific path is configurable: executable (auto-detected with PATH plus
/usr/local/sbin and /usr/sbin fallbacks), config, extra config directory, runtime
socket, certificate directory, state directory, URL and port. Reload and health
checks are argument arrays, executed without a shell. A non-systemd host can use
its own command adapter. Runtime socket access requires appropriate file permissions.
The systemd example permits writes only under /etc/haproxy and the state directory;
if changing paths, update ReadWritePaths too. SELinux may require a local policy;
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

## Exchange и общие TLS-порты

В версии 0.3 добавлены группы доменов, маршруты и проверки служб Exchange, перенаправление корня, HTTP-исключения, общие SMTPS/IMAPS/POP3S-порты с SNI и fallback. [Инструкция и ограничения STARTTLS](docs/exchange-sni.ru.md).

Version 0.5 adds an RDS Connection Broker template with native RDP forwarding and broker-token persistence to configured Session Hosts. [RDS guide (Russian)](docs/rds.ru.md).

Version 0.6 adds separate RD Gateway and RD Web Access HTTPS/443 templates using native TLS passthrough to Windows, source-IP affinity and optional shared SNI listeners. TCP only; UDP/3391 is not configured. The former broker template is explicitly named direct RDP/3389. [Russian guide](docs/rd-gateway.ru.md).

Version 0.7 adds typed compatibility controls for reviewed migrations of existing publications into Services: local HTTPS termination behind a TCP/SNI bridge, legacy redirects and path matching, server cookies, health-check HTTP/Host/TLS/PROXY settings and separate tunnel timeouts. Editing keeps service order. This does not automatically import arbitrary configurations; review the migration and validate routing before applying it. [Russian service guide](docs/services.ru.md).

Version 0.7.1 shows service names and backend addresses in monitoring. Service health aggregates the default pool when used and all backend route pools, including Exchange checks. Partial availability is reported separately; redirect-only HTTP services show a configured redirect instead of waiting for backend data. Technical HAProxy names remain unchanged. [Status meanings and update steps (Russian)](docs/services.ru.md#названия-серверов-и-статусы-мониторинга).

Version 0.8 adds **Services → Import configuration**: analyze the current main configuration or upload a file, select recognized publications and rename them, then validate and review the diff before applying. Supports simple HTTP/HTTPS, SNI, TCP default pools and HTTP redirects; complex rules remain manual with reasons. File upload replaces the main configuration after separate acknowledgement; certificates and external files are not copied. [Russian import guide and recognition limits](docs/import.ru.md).

Version 0.8.1 presents routes as service name, domain/path and actual destination. Redirects and denials are visible; internal TLS bridges receive descriptive labels. Technical names and ACLs remain available through details, and manual conditions are explicitly marked. Presentation changes do not rewrite the HAProxy configuration. [Russian guide](docs/services.ru.md#читаемые-маршруты-и-серверы).

Version 0.9 generates editable, readable backend and server names in the actual configuration (for example `be_website`, `be_exchange__owa`, `web01`). Existing models keep legacy names until a reviewed **Services → Readable configuration names** migration. Known main-file references are updated; external references and server-state need review. [Russian naming guide](docs/names.ru.md).

Version 0.10 makes routing service-centric: public addresses and port → actual backend destinations, live status and direct service editing. Readable rules use progressive disclosure; raw frontend/ACL details, internal TLS bridges and manual pools are kept in explicitly labelled administrator sections. It does not rewrite HAProxy configuration. Versioned asset URLs ensure a page reload loads the updated interface. [Russian guide](docs/services.ru.md#простой-вид-маршрутов-в-010).

Version 0.11 adds an explicit reviewed replacement of an existing HTTP(S) publication by RD Gateway/RD Web on the same domains and public port. It retains simple HTTP redirects optionally, requires acknowledgement that old HTTP path policy is removed, preserves source-IP restrictions by default and validates before atomic application. [Russian migration guide](docs/rd-gateway.ru.md#замена-уже-опубликованного-веб-портала-011).

Version 0.11.1 adds a persisted RD Web entry-page choice: standard `/RDWeb/` by default, or HTML5 `/RDWeb/webclient/`. The selected URL appears in the wizard, service list and routes; a shared RD Gateway can also expose the portal link. TLS passthrough remains unchanged; root redirects belong in IIS.

Imported ACL services now expose retained pool settings and scoped path edits in the wizard. Shared pool changes require explicit confirmation and a config preview. [Editing imported services (Russian)](docs/imported-service-editing.ru.md).

Version 0.16 preserves isolated complex pools and original TLS dependencies (`crt-list`, external and relative certificate paths) during ACL adoption. Indented section headers and malformed managed metadata handling are covered by regressions. [Project checks and limitations (Russian)](docs/project-check-0.16.ru.md).

0.16.1 supports uploading a ready Studio config with existing managed services and zero new candidates. Explicit replacement confirmation, native validation, diff review and the normal backed-up Apply flow remain required; ready files are preserved byte for byte.

0.17 provides one card and editor for recognized families of imported Exchange web services. Per-path domains, checks and retained pools are preserved; changes are reviewed and applied in one transaction. Existing imports are grouped automatically without reimport. [Unified Exchange editor (Russian)](docs/exchange-unified.ru.md).

0.18 groups overview checks by service and destination, preserving per-path status and connections in details. TLS-terminated RD Web publications can explicitly expose both interfaces, classic only or HTML5 only; existing publications default to both. [Details and limitations (Russian)](docs/overview-and-rdweb.ru.md).

0.18.1 shows one overview row per service, with all destination servers inside. Statically unreferenced backend and unmatched runtime entries remain available in collapsed diagnostics; configurations and raw counters are preserved. Dynamic references and extra config files are considered before deciding a backend is unused.


0.19 generates readable ACL names such as `acl_exchange_pmir_owa_host`. Existing ACLs change only through the reviewed **Readable configuration names** action; shared imported pools remain intact. Uploaded PEM filenames follow their labels (`mail.example.ru.pem`), with numeric collision suffixes. Certificate rename can optionally create a readable PEM alias and update direct configuration/model references after review. The old PEM is retained for rollback; directory and crt-list references require separate migration. See the [Russian naming guide](docs/names.ru.md).


0.20 groups Exchange HTTPS, IMAPS and SMTPS in one card. The Exchange wizard can publish both mail protocols in one reviewed transaction, retaining independent ports, SNI and TLS settings. Existing managed mail services join only an unambiguous matching Exchange domain group; raw unimported sections are unchanged. SMTP 25/587 remains separate. The configuration editor includes line numbers; generated blocks include readable service comments while retaining integrity IDs and hashes.


0.21 adds Exchange IMAP/143 and SMTP Submission/587, forwarding STARTTLS transparently. Legacy mail rules with an unambiguous Exchange association appear inside its card as partial management, with their original conditions and routing warnings. They are not falsely marked as fully imported and are not modified by managed group enable/disable/delete. New mail presets share consistent labels; direct RDP is distinguished from an RDS broker. Legacy RD Web passthrough is hidden for new publications but existing models remain editable.


0.21.1 prevents a new Exchange publication without an ID from matching an imported group without a native parent ID. New mail options start disabled and existing services remain isolated. All mail-add buttons include ports; endpoint labels distinguish external ports from destination servers. Routing warnings affect the Exchange card status. HTTPS listener selection is automatic by default, with manual selection under advanced options.


0.22 adds a reviewed STARTTLS repair wizard under Services. It replaces supported legacy SNI-on-587/143 rules with dedicated managed TCP endpoints, retaining DAG nodes, independent timeouts and logging. Equal pools merge; every distinct destination needs explicit HAProxy bind address/port input. No network addresses are guessed or assigned. Grouping uses current pool addresses and rejects contradictory domain/IP associations. Compound deletion and request validation, container healthcheck and CI prerequisites were fixed. See the [repair guide](docs/starttls-repair.ru.md) and [audit scope/results](docs/audit-0.22.ru.md).


0.22.1 adds reviewed backend deletion directly to Overview → Backends without routes, with current dependency checks and explicit blocking reasons. Refresh preserves expanded diagnostics and pauses during resource dialogs. STARTTLS conflict errors identify both destinations sharing the same HAProxy bind; SNI guidance distinguishes immediate TLS from standard SMTP/587 STARTTLS.


0.23 adds direct certificate upload in Certificates, including an empty certificate list. Replacement supports either a saved certificate or a new PEM/CRT+KEY/PFX/P12 upload. Upload alone leaves active publications unchanged; replacement requires the existing reviewed apply workflow. A canceled replacement retains the uploaded file for later use.


0.24 adds read-only TLS/certificate details to all service cards, including grouped Exchange and legacy inventory. Domain coverage is derived from actual bind crt/crt-list references, with labels, expiry, key algorithms and uncertainty warnings; unrelated uploaded files are not assigned. Passthrough, STARTTLS and application encryption remain explicitly unverified on the backend. This is configuration/file inspection, not a public TLS handshake check.

0.25 adds a persistent compact/comfortable density switch, searchable paged operator lists, collapsed infrastructure entries and certificate details, and explicit external-to-backend port labels in Exchange. The STARTTLS repair form can propose distinct ports on one HAProxy IP, skipping configured ports. Proposals only populate the form; validation, review and explicit apply remain required. Standard SMTP/587 and IMAP/143 cannot select independent backend pools using SNI.

0.26 adds current bind certificate display and additive certificate attachment in imported-service and grouped Exchange editors. Select stored PEM files independently for HTTPS, SMTPS and IMAPS inputs. Existing bind options, certificates, ACLs and backend settings remain intact. Shared inputs are deduplicated in the editor and their scope is stated in the reviewed change. All changes require native validation and explicit apply; upload alone does not activate a certificate.

0.27 organizes the imported Exchange editor into Domains, Certificates, Web services and Mail tabs, preserving all form values between tabs and revealing invalid fields. Sticky navigation/actions and a busy indicator reduce scrolling and repeated submissions. Group previews run one real validation of the final configuration instead of repeated intermediate/baseline checks; intermediate drafts never reach the user, and final validation, Studio self-publication protection and apply-time validation remain enforced.

0.28 separates updating PEM contents from migrating certificate references. Certificates → Move references rewrites direct bind references, managed service metadata and saved TLS baselines to another existing valid PEM, deduplicating repeated target crt options. Review and apply before deleting the now-unused old file. Domain coverage and the target key pair are checked; directory/crt-list loading and trust-store references require separate handling. Neither PEM is changed or deleted by the migration.

0.29 makes certificate selection reflect the actual TLS bind using checkboxes: unchecking detaches the file after review/apply and cleans related saved metadata. Retired domains and deleted publications trigger conservative cleanup of certificates on affected inputs. Files still needed by another service, disabled publication, manual policy or unsupported source remain attached with an explanation. Unchecking a required certificate is blocked. The PEM file itself is retained until explicitly deleted from Certificates.

0.30 restructures service cards into title/server availability, actions, domains/URLs and collapsed TLS/listeners. Real runtime checks color healthy/unhealthy nodes; missing data stays neutral, and Exchange checks across ports group by server host. Overview refresh preserves nested disclosures and summary focus by stable identity. Exchange has a dedicated publishing form, collapsed web/mail services (465/993/143/587), main-step balancing, optional route inheritance and separate mail balancing. Existing custom route algorithms stay unchanged until explicitly overridden. The listener catalog now includes actual generated inputs.


### 0.31: domain-based publication

New TLS web and Exchange publishing follows Listener → domain/certificate/protocol table → ACLs → Backend. Each domain row explicitly selects its certificate and protocols; one HTTPS row is primary for the publication. Existing shared-listener default certificates are preserved. Exchange uses eight standard web-service checkboxes: unchecked paths return 403. Backend naming has one field; upstream certificate verification and SNI default to off, with an always-visible disabled SNI input until enabled. Existing imported ACL editors retain complex source rules. Cards show plain inline domains and inline listener names, with no internal separator lines. See the [Russian guide](docs/publication-domains.ru.md).


### 0.32: simpler Exchange and certificate forms

HTTPS listener selection is automatic. New Exchange mail services inherit servers and balancing from the main backend while existing custom pools and transports are preserved. Certificate upload shows PEM, PFX/P12 or multiple separate files with contextual password fields, using the same component in publishing and resource maintenance. Cards show semantic health and service checks with external ports and destinations. Gateway publishing no longer offers portal page choices. See the [Russian RDS template guide](docs/rds-templates.ru.md).


### 0.33: publication registry and mixed TLS

A private SQLite registry stores publication definitions and per-domain certificate ownership independently of shared listener inventories. Migration leaves HAProxy untouched; external file drift requires explicit adoption, previews never commit the registry, and apply backs up both configuration and database. See [registry](docs/registry.ru.md). HTTPS and RD Gateway can share one public TCP/SNI listener with a loopback TLS terminator preserving existing HTTP rules and client addresses through PROXY v2. See [mixed TLS](docs/mixed-tls.ru.md). Compact cards place status beside the title and group checks by physical server.
