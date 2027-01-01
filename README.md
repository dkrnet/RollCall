# RollCall

**RollCall** is a distributed user-session tracking and reporting system for Red Hat Enterprise Linux 8 and 9, implemented in Python 3.9–3.12. It maintains a centralized, persistent view of sessions across participating hosts and provides login-time notifications, authorized on-demand queries, and reliable inventory reconciliation.

> **Project status:** Development foundation, central SQLite repository and reconciliation engine merged; authentication and authorization core merged; Phase 5 transport merged; Phase 6 standalone local discovery validated on RHEL 8.10 and 9.8; Phase 7 foreground host reporter merged; Phase 8 ordinary and administrative CLI basic live source deployment validated; Phase 9 native lifecycle and login notification implementations merged; Phase 10 RPM candidates exercised on RHEL 8/9, with all four PAM login notices passing on both under enforcing SELinux after PR #79. Replacement HTTPS enrollment and setup-time authorization groups are implemented in PR #81; actual RHEL PAM authentication and socket ACL qualification remain open, alongside other deployment and system acceptance gates. Do not rely on RollCall as an operational cybersecurity control until implementation and regression/integration tests are complete.

## Goals

- Track operating-system-recognized console, SSH, GDM and XRDP sessions, including closing sessions.
- Show users their individual network-wide sessions at login on a best-effort, bounded-time basis and on demand.
- Maintain persistent central records, correctly reconcile delayed and missed reports, and retain last-known sessions when hosts are unreachable.
- Enforce central authentication and role-based authorization for all protected operations.
- Avoid central SSH polling, mandatory local persistent inventory, unbounded background work and automatic age-based removal.

## Architecture

```text
Participating RHEL host
  systemd-logind D-Bus + PAM lifecycle signals
            |
  rollcall-client.service (events + complete inventories)
            |
            |  authenticated host reports / read-only queries
            |  versioned HTTPS REST / JSON
            v
  Apache httpd + mod_ssl + mod_wsgi
            | private Unix proxy socket
            v
  rollcall-server.service
    authenticate, authorize, reconcile
            |
            v
    SQLite (/var/lib/rollcall/)

  rollcall CLI / PAM login display  --> trusted local host identity attestation
  rollcall-admin (repository host)  --> protected local server interface
```

Hosts initiate asynchronous individual establishment, termination and change reports and periodic complete OS inventories. Incomplete enumeration is never evidence of absence. Ordering is per session: apply older nonconflicting observations, but never undo newer authoritative information. Known records and ordering metadata survive central restart. The [storage design](docs/storage-design.md) describes the initial SQLite schema, migration, transaction and backup/restore model. The Phase 3 [reconciliation design](docs/reconciliation-design.md) extends it with schema 2, ordered event/inventory reconciliation, replay/generation fencing, verified-instance transitions and audited administrative inventory overrides. Phase 4 [authentication and authorization](docs/authentication-design.md) adds schema 3, signed one-use host requests, trusted local identity/permission checks, enrollment/rotation/revocation, and independent instance approval. Phase 5 [transport design](docs/transport-design.md) implements the authenticated v1 HTTPS adapter, separate framed Unix interfaces, bounded client and central workers. Phase 6 [session discovery design](docs/session-discovery-design.md) provides a read-only logind adapter, change candidates, and a standalone diagnostic for live RHEL tests. Required live session-discovery coverage has been demonstrated on both targets, with opportunistic complete-empty and intermittent RHEL 8 deadline follow-up tracked for later integration. Phase 7 [host reporting design](docs/host-reporting-design.md) integrates local discovery with signed HTTPS generation/report delivery, bounded retries, periodic complete inventories, and local lifecycle hints. Phase 8 [CLI design](docs/cli-design.md) adds a restricted peer-authenticated host query helper, ordinary read CLI and protected repository-local administration. Phase 9 PAM integration and Phase 10 RPM packaging are implemented candidates; ongoing target validation is tracked below.

Host identities are centrally assigned and associated with an application-specific machine-ID-derived identifier, authenticated reporting identity and supporting hostname/network attributes. Session keys combine the internal host ID, Linux boot ID and OS session ID. Ambiguous identity, a bare claim of reboot, or revoked enrollment never authorizes automatic removal.

Session records are removed only on verified termination, absence from a newer complete authoritative inventory, verified reboot (prior-boot sessions), or an authorized audited repository-local override. Administrative removal never terminates the actual OS session; a newer authoritative observation may restore a record. No age-based removal is supported in the initial release.

## Host reporter development service

For current deployment use the [RPM deployment guide](docs/rpm-deployment.md); the source-test installer and guide are retained for historical troubleshooting and uninstall only.

The Phase 7 foreground reporter is intended for an explicitly enrolled host
and an already configured isolated repository HTTPS endpoint. It does not
automatically enroll, configure Apache/PAM, install service units or open
firewall ports. To prepare for later live integration, use a reviewed root-owned
checkout or installed package, set the repository HTTPS origin, assigned host
UUID, private key path and optional CA in a protected root-owned
`/etc/rollcall/client.conf` (see `config/client.conf.example`), and provision
the root-owned `/run/rollcall` runtime directory. Use system CA trust or a
protected explicit CA file. From a trusted Python installation:

```bash
# RHEL 8.10; on RHEL 9 use /usr/bin/python3.9
sudo /usr/bin/python3.12 -m rollcall.client.reporter --config /etc/rollcall/client.conf
```

The reporter holds an exclusive local runtime lock, logs only fixed operational
categories and has no persistent local session database. Root may signal its
main PID with SIGUSR1 to request an immediate OS re-observation; the signal
does not assert any login or logout. Do not change PAM stacks for this test.
See the design for recovery rules and live integration limitations.
For installed RPM operation, use the packaged service and setup commands below.

## Command-line use (Phase 8)

The development wheel provides `rollcall` and `rollcall-admin`; the same
commands can be invoked using the selected interpreter with
`-m rollcall.client.cli` and `-m rollcall.server.admin_cli`.
The ordinary CLI connects to the reporter's root-created query socket;
no ordinary user reads the SSH private key. The admin CLI connects to the
repository-local protected admin socket, not to HTTPS.

```bash
rollcall list
rollcall list --host workstation --verbose
rollcall list --all --user dave --uid 1000 --json
rollcall list --min-age 8h
rollcall list --all --min-age 7d --json
rollcall hosts --all --verbose
rollcall status --all
# On the repository host only (using an authorized local identity):
rollcall-admin hosts --all --json
rollcall-admin list --all --min-age 24h
rollcall-admin enrollment-status --host client.example --json
```

Own sessions are the default. All-session reads and writes are authorized
centrally. Both list commands support `--min-age AGE` (whole seconds or an integer with suffix `s`, `m`, `h`, `d`, `w`); only sessions at least that old since their known start, as of the repository clock, match. Unknown/invalid start times do not match; stale and closing sessions remain eligible and retain their freshness/state. Combine the filter with other list filters and any output format; it never removes or modifies sessions. Own-session listings (including PAM notices) are sorted by hostname, username, then session start time (oldest first). All-session listings sort by username, hostname, then start time. Unknown/invalid starts sort last within each group. Host filtering accepts exact UUID, hostname or FQDN. All `rollcall-admin` commands that take `--host` accept the same values; single-host administration requires a unique exact name match. Use a UUID when a name is ambiguous; no operation changes multiple enrolled hosts based on a name. The status distinguishes recent, stale, unknown,
incomplete, held and disabled hosts; zero known sessions on an unreported
host is not verified empty. JSON contains authorized actual values, not the
anonymized standalone discovery diagnostic. Do not export raw CLI inventories.

For exceptional manual enrollment or recovery, as local root run `rollcall enrollment-info` and
securely transfer the resulting derived machine identifier, independently
verified SSH **public** key and optional attributes to an enrollment
administrator on the repository host (never transfer the private key).
For example, on that repository host:

```bash
rollcall-admin enroll --machine-derivative DERIVED_SHA256 \
  --public-key /trusted/path/host.pub --hostname workstation \
  --json
```

Routine enrollment defaults the audited reason to "Initial host enrollment"; an explicit reason is required for duplicate-machine enrollment and all other privileged changes. Use the returned assigned host UUID in the client's protected configuration. Routine enrollment also returns the existing UUID when the same machine derivative and exact active trusted key (including key purpose) match an enabled host. A normal client uninstall/reinstall using its unchanged SSH host key therefore needs no manual UUID or unenrollment on an updated repository. It does not reactivate disabled hosts or revoked keys, rotate a changed key, or approve a boot/identity conflict. If a dedicated key was removed and regenerated, recover the original key securely or have the repository administrator resolve the key change explicitly.
Use `rollcall-admin --help`, and subcommand `--help` for rotation, revocation,
enable/disable, independently verified boot approval and reasoned inventory
removal. Bulk removal additionally requires `--confirm`; it never terminates
OS sessions. A failed or lost mutation response may be uncertain: verify
repository state before retrying.

These commands require a configured isolated repository service and trusted
TLS/IPC paths. The packaged systemd, Apache, SELinux and RPM setup is documented for Phase 10;
see [transport design](docs/transport-design.md) and
[CLI design](docs/cli-design.md). Do not modify production PAM or firewall
configuration to test these commands.

## Authentication and access

Hosts are explicitly enrolled using the optional HTTPS enrollment endpoint with a repository PAM-authenticated account in the enrollment group (including root). Local administrative recovery and credential management remain separate. Host reporting still uses application-scoped SSH host-key proof.

Read-only user queries and login displays use transparent trusted OS identity attestation from enrolled hosts. Users are identified by their exact OS-established username and numeric UID pair: matching pairs identify the same user even if independently managed, and a difference in either component identifies a separate user.

| Role | Default group | Permission |
| --- | --- | --- |
| Anonymous | — | No protected access |
| Standard | None | Read own sessions |
| Auditor | `rollcall_auditors` | Read all sessions |
| Session administrator | `rollcall_admins` | Read all; privileged session changes from the repository host only |
| Enrollment administrator | `rollcall_enrollment` | Routine enrollment via enabled HTTPS API or local CLI; credential and conflict management locally only; own-read by default |
| Repository-local root | None for session administration | Implicit all-session read and session administration; enrollment and credential management require the same enrollment group as other users |
| Reporter | Enrolled host credentials | Automated reports for its assigned host only |

The central service checks repository-host NSS group membership and matching username/UID for elevated read access. Groups are configurable and privileges cumulative. Local groups and centrally managed POSIX groups (for example, those from FreeIPA, Active Directory or LDAP exposed through SSSD) use the same NSS authorization interface; enrollment authenticates through the repository PAM stack. RollCall does not depend on a particular directory or SSSD itself. Participating-host root receives no implicit network-wide elevation. Session administration, credential changes and conflict resolution use a protected repository-local interface; only routine password-authenticated enrollment may additionally use HTTPS. Direct SQLite mutation is never supported. Ordinary users need no repository OS account.

A compromised privileged enrolled host can falsely attest user identities for read-only queries, including an identity with all-session read authorization. It cannot use attestation to authorize human writes. Enroll only hosts trusted within this model.

## Session information and planned interfaces

The OS determines whether a session exists. Each known record identifies the host, boot, session, owner, start time, service/type, remote origin, terminal/display, last-known OS state, idle information, state observation time and last verification where available. Unknown values remain unknown. Closing sessions remain visible; idle and verification freshness are separate from OS state. Human-readable idle durations use `HH:MM:SS`, with an elapsed-day prefix for periods of 24 hours or more (e.g. `yes (2d 03:04:05)`).

- Login: concise terminal or graphical notification after authentication/authorization, excluding the current login only when reliably identified. The default end-to-end PAM display deadline is two seconds; GUI dialogs are nonmodal by default and modality is configurable. Neither notification nor reporting prevents normal login/logout; logout never waits for the network.
- Query: `rollcall list` (own by default), authorized `--all`, combinable `--user`, `--uid`, `--host`, `--min-age`, plus `--verbose`, `--json`, `rollcall hosts`, `rollcall status`, help/version. Exact output and exit-code contracts remain to be designed.
- Administration: repository-local `rollcall-admin` for authorized session removal and independent host-management operations. Bulk removal requires explicit confirmation and all overrides require a reason and audit trail.

## Live testing — local session discovery

Phase 6 does not need a repository server, enrollment, RPM installation, or
PAM changes. From the trusted source checkout on an authorized RHEL test host:

```bash
# RHEL 8.10 (use /usr/bin/python3.9 on RHEL 9)
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --watch 120 --changes-only
```

The default output is an aggregate JSON summary with completeness and signal
hints. All diagnostic modes automatically anonymize sensitive values by default.
A local root operator using a reviewed root-owned checkout may add
`--details` for individual sessions and changes with consistent per-run
placeholders (including in watch mode). Add `--changes-only` to a positive
watch duration to skip unchanged successful snapshots while retaining the
initial inventory, events, signal hints, failures and recovery. Use
`--details --table --watch 120 --changes-only` for a readable, aligned
session listing and event summary when comparing with loginctl locally.
Its first five columns match `loginctl list-sessions` (SESSION, UID,
USER, SEAT, TTY), and rows retain the native logind enumeration order.
JSON remains the default for diagnostic logs. For exact local comparison
against loginctl, a root operator may explicitly add `--no-anonymize`.
That mode reveals real session values and labels the output UNREDACTED
(JSON: anonymized=false); keep it local. Omit the option when collecting
output for sharing, subject to local export policy. No service or PAM
configuration is modified. See the [full diagnostic instructions and required RHEL test
checklist](docs/session-discovery-design.md). Counts and recognized session
categories remain visible; share only as permitted by local security policy.
Both targets have now been tested; see the documented live results and follow-ups.

## RPM build and installation

The initial deployment runtime is Red Hat-maintained Python 3.12 on RHEL 8.10 and Python 3.9 on RHEL 9; source and regression tests remain compatible with Python 3.9–3.12. The single SPEC selects the interpreter and matching RPM dependencies for each distribution without altering the OS Python default.

One SPEC file, `packaging/rollcall.spec`, builds four RPMs:

| Package | Contents |
| --- | --- |
| `rollcall-common` | Shared Python modules and protocol definitions |
| `rollcall-server` | Central service, persistence and administrative CLI |
| `rollcall-client` | Host reporting service, ordinary query CLI, native PAM and terminal notices; no GUI dependencies |
| `rollcall-client-gui` | Optional GDM/XRDP graphical notice helpers and GTK3 dependency |

Build all four RPMs by default or explicitly with `rpmbuild -bb --with all packaging/rollcall.spec`; use `--with client` to build common, client and client-gui, or `--with server` to build common and server. The inverse `--without server` and `--without client` options are also supported. Server-only builds do not require PAM development headers. The SPEC manages private temporary directories inside the configured RPM build directory; no manual TMPDIR setting is required. See the [RPM build instructions](docs/rpm-deployment.md#select-the-rpms-to-build). Server and client depend on the exact matching common version/release, not each other. The optional GUI package requires the matching client. DNF can select it automatically when the client and GDM or XRDP are installed and the GUI RPM is available with weak dependencies enabled. For local RPM installation, explicitly include it on graphical hosts and omit it on headless systems; do not install every RPM by wildcard. On graphical upgrades include the matching add-on in the same transaction. Install both if the repository host should also report its own sessions. Service configuration defaults to `/etc/rollcall/server.conf` and `/etc/rollcall/client.conf`; runtime files to `/run/rollcall/`. Services use systemd, journald and least privilege. RHEL hosts may use SELinux enforcing, permissive or disabled; RollCall retains its dedicated contexts and label checks when SELinux is enabled and never changes the site's SELinux mode. Installation will not automatically change PAM, enroll hosts or modify firewall rules; upgrades must preserve configuration and data.

After installing the matching server and common RPMs, initialize the repository with existing canonical NSS group names (local or centrally managed). For an isolated test with no existing TLS credentials:

```bash
sudo rollcall-server-setup repository.example --generate-test-tls \
  --admins-group site-rollcall-admins \
  --auditors-group site-rollcall-auditors \
  --enrollment-group site-rollcall-enrollment \
  --enable-api-enrollment
```

For site-issued or certmonger-managed TLS, replace `--generate-test-tls` with
`--cert /absolute/server.crt --key /absolute/server.key --ca /absolute/ca-bundle.pem`.
Setup uses the original protected files in place, without persistent copies or
permission/label changes. Arrange for certmonger to reload the dedicated Apache
instance after renewal (or run `sudo systemctl restart rollcall-httpd.service`).
Standard RHEL CA bundles with PEM comment lines are accepted.

Group flags are optional; omitted settings retain configured defaults. `--local-group` can select an additional local socket-access group without granting a role. Setup configures the role groups and admin-socket ACL before the first service start, so existing members need no separate membership in rollcall_local or subsequent restart/reboot. Changed OS memberships still require a fresh login; changing a running repository's configured groups requires planned maintenance.

To completely restart the existing repository (all server services and sockets),
without changing configuration, TLS, enrollment or database:

```bash
sudo rollcall-server-setup --restart
```

To reset the server installation while retaining the RPMs and **all TLS files**
(including generated test TLS), first back up any required data, then run:

```bash
sudo rollcall-server-setup --uninstall --yes
```

This permanently deletes the configured repository database, including host
enrollments, session inventory and audit records; it stops/disables the server
stack, restores the server RPM configuration defaults and removes the
setup-managed admin socket override. It leaves clients, firewall rules,
credentials and other site files alone. Existing clients must be re-enrolled
against a newly initialized repository. Run before erasing server RPMs.

After installing the matching client and common RPMs, enroll using a repository account in the enrollment group:

```bash
sudo rollcall-setup repository.example --user enrollment-admin --enable-pam
```

This prompts for the password without echo; omit `--user` to prompt for both credentials. For provisioning, prefer `--password-stdin` or `--password-file PATH` with `--user`. A password file must be root-owned, regular, mode 0400 or 0600, not a symbolic or hard link, and contain one UTF-8 password line; RollCall does not remove it. Explicit `--password` with `--user` is also supported but may expose credentials in process arguments, sudo/audit logs or shell history. Do not combine password options. TLS validation uses the client system trust store or `--ca-file PATH --ca-sha256 TRUSTED_DIGEST`. There is no SSH connection or repository sudo. For enrollment denial details, inspect the repository journals with `sudo journalctl -u rollcall-server.service` and `sudo journalctl -u 'rollcall-enrollment-auth@*.service'`. The client receives generic errors; fixed diagnostic categories do not include credentials. Existing enrolled clients do not need reenrollment. See [RPM deployment](docs/rpm-deployment.md#recommended-rpm-server-setup) for complete setup, trust, group, automation and recovery instructions.

To enable the active, enrolled reporter at boot, run `sudo rollcall-setup --enable` or add `--enable` to the enrollment command (optionally with `--enable-pam`). Boot enablement remains opt-in and standalone enablement does not restart the reporter or reenroll the host. If the reporter is stopped, use `--restart` first.

PAM integration is explicitly activated using `sudo rollcall-setup --enable-pam` after initial setup, or by appending `--enable-pam` to the normal enrollment command. Use `sudo rollcall-setup --disable-pam` to deactivate notices without unenrolling the host or stopping the reporter. Standalone activation and deactivation need no repository argument. Existing site PAM configuration is preserved except for the exact optional RollCall entries and known hooks; see the deployment plan for recovery and live acceptance checks.

To restart the existing client without changing enrollment or PAM:

```bash
sudo rollcall-setup --restart
```

To uninstall the local client instance while keeping its RPMs installed:

```bash
sudo rollcall-setup --uninstall --yes
```

This disables RollCall PAM integration, stops/disables the reporter, resets
client configuration to RPM defaults, and deletes local enrollment metadata,
the pinned CA copy and the RollCall-generated dedicated key pair (if present).
System trust, SSH host keys, other site files, PAM backups and server-side
records remain unchanged. Run before erasing the RPMs. A subsequent enrollment
using the same SSH host key can recover its existing binding; if the old
enrollment used a deleted dedicated key, an authorized repository administrator
must resolve the changed key binding. See [RPM deployment](docs/rpm-deployment.md#client-and-pam).

## RPM deployment (Phase 10 candidate)

A single [SPEC](packaging/rollcall.spec) now defines matching
`rollcall-common`, `rollcall-server`, `rollcall-client` and `rollcall-client-gui` payloads,
conditional RHEL 8.10/9 interpreters, role-specific systemd units and isolated
Apache configuration. See the [Phase 10 RPM build and deployment plan](docs/rpm-deployment.md).
This is a **development candidate**, not a production release. The RPM-installed streamlined enrollment command is implemented for isolated regression testing; role-specific SELinux policy modules are installed, updated and removed automatically by the matching RPMs, with RPM-managed fapolicyd trust documented in the [confinement plan](docs/selinux-deployment.md). Owner-confirmed cross-version RPM operation and login-notice tests have passed; remaining enforcing-host, build/manifest, lifecycle and recovery qualification is tracked in the [Phase 10c checklist](docs/rpm-deployment.md#phase-10c-acceptance-checklist). Do not use the temporary source-test SELinux policy in
production. Package installation does not start services, activate PAM,
enroll or modify firewall settings.

RPM reporter troubleshooting: if the journal reports incomplete discovery, check the installed reporter domain and recent SELinux AVCs. The client policy scopes libffi memory-backed callback mappings to its own tmpfs type, and packaged Python workers retain isolated mode. Graphical correlation permits cgroup filesystem metadata and the RHEL 8 legacy hierarchy directory traversal without cgroup mutation; host IP/MAC collection executes the vendor ip tool in the reporter domain without net_admin. Verify complete inventory receipt, host attributes and all four login notices after installing or upgrading under enforcing SELinux.

## PAM integration (Phase 9 candidate)

The owner-approved native `pam_rollcall.so` sends nonblocking login/logout hints to the Python reporter; logind remains authoritative for session state. The optional notice path queries only the authenticated user's sessions and delivers a one-use token to an interactive helper. The graphical path uses verified logind correlation and an unprivileged GTK3 dialog (nonmodal by default). No login or logout should block on RollCall failure.

Use the RPM-installed `sudo rollcall-setup --enable-pam` and `--disable-pam` commands; the earlier source-test installer is retired for new installations. The owner confirmed all four services (console, SSH, GDM, XRDP) on RHEL 8 and 9 under enforcing RPM policy after PR #79. Creating `~/.hushlogin` explicitly suppresses RollCall terminal notices (including failure messages) for both console and SSH; session reporting and graphical notices are unchanged. See the [PAM design](docs/pam-integration-design.md) and the [RPM acceptance checklist](docs/rpm-deployment.md#phase-10c-acceptance-checklist) for remaining timing, lifecycle and security validation.

## Requirements and project files

- [development_roadmap.md](development_roadmap.md): implementation phases, approved design, unresolved gates and acceptance criteria.
- [requirements.md](requirements.md): authoritative functional, security and operational behavior.
- [requirements-dev.md](requirements-dev.md): Python implementation and development constraints.
- [regression_testing_requirements.md](regression_testing_requirements.md): mandatory regression-test coverage and isolation.
- [AGENTS.md](AGENTS.md): rules for automated/AI-assisted changes.
- [CONTRIBUTING.md](CONTRIBUTING.md): contribution workflow.
- [SECURITY.md](SECURITY.md): vulnerability reporting and security deployment guidance.

## Development foundation

The current development package is split into `rollcall.common`, `rollcall.server` and `rollcall.client`. It uses the explicitly approved Red Hat-packaged PyCA cryptography library for host-key proof (RHEL 8.10: python3.12-cryptography; RHEL 9: python3-cryptography); The central service, trusted-host transport, protected CLI and installed RPM candidates are implemented. Apache, mod_ssl and the matching Red Hat mod_wsgi RPM are server-only dependencies approved for Phase 10 packaging. The first version string, `0.1.0.dev0`, is a development placeholder, not an approved release version.

Use a supported development interpreter (for example, `python3.12` below), never change the system Python default, and install development/test tools only in an isolated virtual environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install ".[test]"
python -m pytest -q
```

The GitHub Actions workflow runs ordinary regression tests with each of Python 3.9, 3.10, 3.11 and 3.12. Tests marked `host_integration` are excluded by default; real host integration tests require a separately authorized, isolated RHEL environment.

[Server](config/server.conf.example) and [client](config/client.conf.example) INI examples contain only approved defaults and are not runnable deployments. An explicit loader reads a trusted local file and validates settings without starting services, creating directories, or modifying PAM. Paths must be absolute, durations finite and positive (zero inventory jitter is allowed), jitter less than the interval, connection timeout no longer than the total report timeout, and initial retry no greater than the maximum. Unknown/duplicate settings and invalid values are rejected; configuration values are not included in validation errors. The client configuration fixes report concurrency to one; modal dialog configuration defaults to false. Endpoint/credential settings, protected interfaces and bounded timing are integrated with the reporter and service.

## Remaining design work

The architectural baseline and distribution-specific Python runtime selections are approved and incorporated into the development foundation. Red Hat's published availability and lifecycle policies establish the runtime targets; compatible dependencies must be verified before dependent implementation, and actual target-host validation follows during development. Schema, internal ordering and authorization designs are documented in the storage, reconciliation and authentication designs. Actual RHEL/FIPS verification, installed HTTPS/local interface deployment, live host observation and trusted signing integration, PAM bridge and graphical delivery, configuration and operational limits, audit retention, and deployment validation remain phase-specific implementation gates. See the decision register in [requirements.md](requirements.md) and the roadmap. No production deployment is authorized yet.

## License

See the existing [LICENSE](LICENSE) file. The license is unchanged.
