# RollCall

**RollCall** is a planned distributed user-session tracking and reporting system for Red Hat Enterprise Linux 8 and 9, implemented in Python 3.9–3.12. It maintains a centralized, persistent view of sessions across participating hosts and provides login-time notifications, authorized on-demand queries, and reliable inventory reconciliation.

> **Project status:** Development foundation, central SQLite repository and reconciliation engine merged; authentication and authorization core merged; Phase 5 transport merged; Phase 6 standalone local discovery validated on RHEL 8.10 and 9.8; Phase 7 foreground host reporter merged; Phase 8 ordinary and administrative CLI basic live source deployment validated; Phase 9 native lifecycle and login notification implementations merged; Phase 10 RPM candidates exercised on RHEL 8/9, with all four PAM login notices passing on both under enforcing SELinux after PR #79. Remaining deployment and system acceptance gates are open. Do not rely on RollCall as an operational cybersecurity control until implementation and regression/integration tests are complete.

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

Hosts initiate asynchronous individual establishment, termination and change reports and periodic complete OS inventories. Incomplete enumeration is never evidence of absence. Ordering is per session: apply older nonconflicting observations, but never undo newer authoritative information. Known records and ordering metadata survive central restart. The [storage design](docs/storage-design.md) describes the initial SQLite schema, migration, transaction and backup/restore model. The Phase 3 [reconciliation design](docs/reconciliation-design.md) extends it with schema 2, ordered event/inventory reconciliation, replay/generation fencing, verified-instance transitions and audited administrative inventory overrides. Phase 4 [authentication and authorization](docs/authentication-design.md) adds schema 3, signed one-use host requests, trusted local identity/permission checks, enrollment/rotation/revocation, and independent instance approval. Phase 5 [transport design](docs/transport-design.md) implements the authenticated v1 HTTPS adapter, separate framed Unix interfaces, bounded client and central workers. Phase 6 [session discovery design](docs/session-discovery-design.md) provides a read-only logind adapter, change candidates, and a standalone diagnostic for live RHEL tests. Required live session-discovery coverage has been demonstrated on both targets, with opportunistic complete-empty and intermittent RHEL 8 deadline follow-up tracked for later integration. Phase 7 [host reporting design](docs/host-reporting-design.md) integrates local discovery with signed HTTPS generation/report delivery, bounded retries, periodic complete inventories, and local lifecycle hints. Phase 8 [CLI design](docs/cli-design.md) adds a restricted peer-authenticated host query helper, ordinary read CLI and protected repository-local administration. PAM integration, installed Apache/systemd configuration and packaging remain later phases.

Host identities are centrally assigned and associated with an application-specific machine-ID-derived identifier, authenticated reporting identity and supporting hostname/network attributes. Session keys combine the internal host ID, Linux boot ID and OS session ID. Ambiguous identity, a bare claim of reboot, or revoked enrollment never authorizes automatic removal.

Session records are removed only on verified termination, absence from a newer complete authoritative inventory, verified reboot (prior-boot sessions), or an authorized audited repository-local override. Administrative removal never terminates the actual OS session; a newer authoritative observation may restore a record. No age-based removal is supported in the initial release.

## Host reporter development service

For source-based RHEL 8.10/9 testing before RPM packaging, use the interactive or command-line-configured [test installer](scripts/install-test.sh) and [deployment quick start / end-to-end checklist](docs/manual-test-deployment.md#quick-start-recommended-interactive-installer). From the reviewed extracted source, run `sudo bash scripts/install-test.sh` (server, client, or both). For a streamlined client install with prerequisites already installed, use `sudo bash scripts/install-test.sh --client-repository repository.example.test` (optional `--port PORT`, default 8443; `--sudo-enrollment` if direct enrollment privileges are unavailable). This obtains the public CA over verified SSH and reuses the same administrator account/short-lived SSH connection for enrollment, automatically selects a compatible existing SSH host key or dedicated RollCall key, and saves the returned host UUID. For repeat tests, supply `--ssh-user ACCOUNT --yes --pam-test --activate-pam` with streamlined client mode; use `--role both --repository FQDN --port PORT --tls-mode test --ssh-key /etc/ssh/ssh_host_rsa_key --yes --pam-test --activate-pam` for a combined host. Uninstall with `--uninstall --yes`; see `--help` for all options. Credentials and verification of an unknown enrollment outcome remain interactive. The installer offers repository-local enrollment for a combined host and administrator SSH enrollment for a remote client (interactive SSH and sudo prompts, or direct enrollment with the authorized OS group; use `--batch-enrollment` for existing noninteractive SSH/sudo credentials). If automatic enrollment is declined or fails, it prints a ready-to-run manual enrollment command; rerun after manual enrollment with the assigned host UUID. Verify an unfamiliar SSH host key independently before accepting it. The test enrollment role uses `rollcall-test-enrollment` plus `rollcall-test-local` for direct access. On a server, the HTTPS prompt lists SELinux-authorized TCP ports without local listeners, preferring 8443 when available; select another approved port with `--port PORT`. Clients use the repository’s selected port. `--allow-existing-apache` permits coexistence with active Apache without touching its service or configuration (required RPMs must already be present; collision and SELinux checks still apply). The dedicated configuration in `/etc/httpd/conf/rollcall-test.conf` is loaded only by the RollCall service via `-f`; the test runtime directory is provisioned before Apache config checks. After starting the test Apache instance, the installer allows up to 30 seconds for HTTPS readiness, retrying transient connection/gateway failures without relaxing TLS or response validation. The `rollcall-admin` launcher is installed only on repository (server or combined) hosts; rerunning on an existing client-only host removes the unchanged legacy launcher and its installer-managed trust entry. If `fapolicyd` is running, the installer registers only its reviewed source, role-appropriate wrappers and server WSGI script in `/etc/fapolicyd/trust.d/rollcall-test-installer` before service startup; it does not install or disable fapolicyd, change its rules, or adopt manual trust files. `--uninstall` automatically handles both earlier and current Apache configuration layouts, archives only installer-owned test artifacts, removes its unchanged recorded fapolicyd trust file, archives the legacy RollCall-only trust file, removes exact test SELinux file contexts and the legacy `local_rollcall_test` module at priority 400, and **never removes any RPMs**. Mixed or modified trust files and unrelated site policy are preserved. No PAM changes by default; no firewall or SELinux enforcement changes.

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
The systemd unit/interpreter installation and PAM sender are later phases.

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
rollcall hosts --all --verbose
rollcall status --all
# On the repository host only (using an authorized local identity):
rollcall-admin hosts --all --json
rollcall-admin enrollment-status --host HOST_UUID --json
```

Own sessions are the default. All-session reads and writes are authorized
centrally. Host filtering accepts exact UUID, hostname or FQDN; only UUIDs
are accepted for mutations. The status distinguishes recent, stale, unknown,
incomplete, held and disabled hosts; zero known sessions on an unreported
host is not verified empty. JSON contains authorized actual values, not the
anonymized standalone discovery diagnostic. Do not export raw CLI inventories.

To prepare a test host, as local root run `rollcall enrollment-info` and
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
TLS/IPC paths. The actual systemd, Apache, SELinux and RPM setup is Phase 10;
see [transport design](docs/transport-design.md) and
[CLI design](docs/cli-design.md). Do not modify production PAM or firewall
configuration to test these commands.

## Authentication and access

Hosts are explicitly enrolled by authorized administrators on the repository host (including via SSH or restricted sudo). Enrollment is scriptable for external provisioning systems, such as Kickstart or Ansible; RollCall does not implement those integrations. Enrolled hosts prove possession of trusted SSH host keys through application-scoped challenge-response over validated HTTPS; a dedicated application key is supported when needed. No domain membership is required.

Read-only user queries and login displays use transparent trusted OS identity attestation from enrolled hosts. Users are identified by their exact OS-established username and numeric UID pair: matching pairs identify the same user even if independently managed, and a difference in either component identifies a separate user.

| Role | Default group | Permission |
| --- | --- | --- |
| Anonymous | — | No protected access |
| Standard | None | Read own sessions |
| Auditor | `rollcall_auditors` | Read all sessions |
| Session administrator | `rollcall_admins` | Read all; privileged session changes from the repository host only |
| Enrollment administrator | `rollcall_enrollment` | Manage hosts and credentials from the repository host only; own-read by default |
| Repository-local root | None | All administrative privileges through verified local credentials |
| Reporter | Enrolled host credentials | Automated reports for its assigned host only |

The central service checks repository-host NSS group membership and matching username/UID for elevated read access. Groups are configurable and privileges cumulative. Participating-host root receives no implicit network-wide elevation. All privileged human writes use a protected repository-local service interface, never remote HTTPS or direct SQLite access. Ordinary users need no repository OS account.

A compromised privileged enrolled host can falsely attest user identities for read-only queries, including an identity with all-session read authorization. It cannot use attestation to authorize human writes. Enroll only hosts trusted within this model.

## Session information and planned interfaces

The OS determines whether a session exists. Each known record identifies the host, boot, session, owner, start time, service/type, remote origin, terminal/display, last-known OS state, idle information, state observation time and last verification where available. Unknown values remain unknown. Closing sessions remain visible; idle and verification freshness are separate from OS state.

- Login: concise terminal or graphical notification after authentication/authorization, excluding the current login only when reliably identified. The default end-to-end PAM display deadline is two seconds; GUI dialogs are nonmodal by default and modality is configurable. Neither notification nor reporting prevents normal login/logout; logout never waits for the network.
- Query: `rollcall list` (own by default), authorized `--all`, combinable `--user`, `--uid`, `--host`, plus `--verbose`, `--json`, `rollcall hosts`, `rollcall status`, help/version. Exact output and exit-code contracts remain to be designed.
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

## Planned deployment

The initial deployment runtime is Red Hat-maintained Python 3.12 on RHEL 8.10 and Python 3.9 on RHEL 9; source and regression tests remain compatible with Python 3.9–3.12. The single SPEC selects the interpreter and matching RPM dependencies for each distribution without altering the OS Python default.

One SPEC file, `packaging/rollcall.spec`, will build three RPMs in Phase 10:

| Package | Contents |
| --- | --- |
| `rollcall-common` | Shared Python modules and protocol definitions |
| `rollcall-server` | Central service, persistence and administrative CLI |
| `rollcall-client` | Host reporting service, ordinary query CLI, PAM and graphical integration |

Build all three RPMs by default or explicitly with `rpmbuild -bb --with all packaging/rollcall.spec`; use `--with client` or `--with server` to build only that role and common. The inverse `--without server` and `--without client` options are also supported. Server-only builds do not require PAM development headers. See the [RPM build instructions](docs/rpm-deployment.md#select-the-rpms-to-build). Server and client depend on the exact matching common version/release, not each other. Install both if the repository host should also report its own sessions. Service configuration defaults to `/etc/rollcall/server.conf` and `/etc/rollcall/client.conf`; runtime files to `/run/rollcall/`. Services use systemd, journald, least privilege and SELinux enforcing. Installation will not automatically change PAM, enroll hosts or modify firewall rules; upgrades must preserve configuration and data.

Phase 10 will include a separately invoked client setup/enrollment utility in the client RPM. After installing the package, supply the repository hostname (optional HTTPS port) and a repository enrollment administrator account; verified SSH retrieves the public CA and invokes authorized repository-local enrollment with the same streamlined process exercised by the test installer. Interactive SSH/sudo, explicit batch mode and manual recovery will be supported. The package transaction itself will not enroll the host. The server RPM also provides `sudo rollcall-server-setup repository.example` to configure and start the repository with existing verified TLS files, or `--test-tls` for a newly generated isolated-test CA and certificate. Optional `--enable` and `--firewall-zone ZONE` are explicit actions after successful verification. See the [server setup instructions](docs/rpm-deployment.md#recommended-rpm-server-setup). The Phase 10b candidate provides `sudo rollcall-setup repository.example --ssh-user administrator` (default HTTPS port 8443; use `--port` to override). Add `--sudo` for repository-side sudo and `--batch` for explicitly noninteractive SSH. Setup reuses a private SSH connection and suppresses routine SSH output without collecting passwords. Passwordless authentication works without a password prompt; optionally specify a nondefault login key with `--identity-file /absolute/path` or show interactive diagnostics with `--show-ssh-output`. The reporter starts but is not enabled automatically. See the deployment plan for public CA publication, recovery and the remaining policy qualification gates.

PAM integration is explicitly activated using `sudo rollcall-setup --enable-pam` after initial setup, or by appending `--enable-pam` to the normal enrollment command. Use `sudo rollcall-setup --disable-pam` before uninstalling; it does not unenroll the host or stop the reporter. Standalone activation and deactivation need no repository argument. Existing site PAM configuration is preserved except for the exact optional RollCall entries and known hooks; see the deployment plan for recovery and live acceptance checks.

## RPM deployment (Phase 10 candidate)

A single [SPEC](packaging/rollcall.spec) now defines matching
`rollcall-common`, `rollcall-server` and `rollcall-client` payloads,
conditional RHEL 8.10/9 interpreters, role-specific systemd units and isolated
Apache configuration. See the [Phase 10 RPM build and deployment plan](docs/rpm-deployment.md).
This is a **development candidate**, not a production release. The RPM-installed streamlined enrollment command is implemented for isolated regression testing; role-specific SELinux policy modules are installed, updated and removed automatically by the matching RPMs, with RPM-managed fapolicyd trust documented in the [confinement plan](docs/selinux-deployment.md). Owner-confirmed cross-version RPM operation and login-notice tests have passed; remaining enforcing-host, build/manifest, lifecycle and recovery qualification is tracked in the [Phase 10c checklist](docs/rpm-deployment.md#phase-10c-acceptance-checklist). Do not use the temporary source-test SELinux policy in
production. Package installation does not start services, activate PAM,
enroll or modify firewall settings.

RPM reporter troubleshooting: if the journal reports incomplete discovery, check the installed reporter domain and recent SELinux AVCs. The client policy scopes libffi memory-backed callback mappings to its own tmpfs type, and packaged Python workers retain isolated mode. Graphical correlation permits cgroup filesystem metadata and the RHEL 8 legacy hierarchy directory traversal without cgroup mutation; host IP/MAC collection executes the vendor ip tool in the reporter domain without net_admin. Verify complete inventory receipt, host attributes and all four login notices after installing or upgrading under enforcing SELinux.

## PAM integration (Phase 9, in progress)

The owner-approved minimal native `pam_rollcall.so` sends nonblocking open/close lifecycle hints to the existing Python reporter; the reporter still derives session existence from logind. Build with the target distribution's compiler, make and PAM development headers using `make -C pam`. The optional terminal notice path queries only the NSS-verified PAM user's own sessions and sends an opaque one-use token to an interactive user-side helper; PAM does not carry session data or invoke an unbounded conversation. The source-test installer now offers explicit opt-in installation and reversible activation; production packaging remains separate. See the [PAM design and isolated validation plan](docs/pam-integration-design.md). The graphical candidate uses the same one-use own-session mechanism with additional logind session correlation (including the approved verified user-manager fallback for a unique same-UID graphical session), an unprivileged GTK3 dialog and default nonmodal behavior. The owner confirmed an automatic GDM popup after increasing the asynchronous NSS budget; the dialog initially sizes to fit the complete table as monitor space permits, without changing nonmodal automatic dismissal. Owner subsequently confirmed SSH, console, GDM and XRDP notices on RHEL 8 and on two RHEL 9 source-test hosts; a user's .hushlogin can suppress console output. Owner subsequently confirmed all four services under the RPM-installed enforcing client policy on RHEL 8/9 after PR #79; failure timing and remaining deployment/security cases are still live-validation gates. On an isolated client or combined host, run `sudo bash scripts/install-test.sh --pam-test` (also works with `--client-repository`). The installer builds the vendor-PAM module, registers its artifacts with active fapolicyd, installs the isolated-host console/SSH/GDM PAM SELinux test policy (including the observed temporary peer-domain datagram and console/SSH/GDM stream connect permissions, not suitable for production) and persistent file contexts, waits for the reporter and verifies both private PAM socket labels, and asks before appending optional entries to existing service-specific stacks. The reporter reapplies the labels on every start. Uninstall also removes the exact PAM test contexts and priority-400 policy module, including the earlier manual test module. Uninstall removes only its own entries and archives the module/hooks without removing any RPMs. See the [Phase 9 live checklist](docs/manual-test-deployment.md#phase-9--optional-pam-login-notification-testing).

The Phase 9 SSH follow-up uses the compact list table for login notices and
keeps CLI output tabular by default, without UID and OS state columns (use `--verbose` or `--json` for those details). Compact terminal tables use SID, FRESH and TTY/DISP headings and include ORIGIN only when the full aligned table fits the detected terminal width (80-column fallback); graphical, verbose and JSON output retain origin. Successful PAM notices start directly with the shortened coverage/data-as-of line. It reduces
identity-worker/startup overhead, verifies NSS canonical login names and
adds fixed failure categories. The owner confirmed SSH notice delivery and automatic test policy installation, and confirmed the GDM GTK dialog works when launched directly and the token is present in the desktop environment. GDM automatic delivery remains unresolved; fixed-stage graphical diagnostics are available in the system journal under rollcall-graphical and reporter PAM graphical messages. Cross-version restart/rollback and actual graphical delivery remain live gates. See [diagnostics](docs/pam-integration-design.md#ssh-live-test-follow-up).

## Requirements and project files

- [development_roadmap.md](development_roadmap.md): implementation phases, approved design, unresolved gates and acceptance criteria.
- [requirements.md](requirements.md): authoritative functional, security and operational behavior.
- [requirements-dev.md](requirements-dev.md): Python implementation and development constraints.
- [regression_testing_requirements.md](regression_testing_requirements.md): mandatory regression-test coverage and isolation.
- [AGENTS.md](AGENTS.md): rules for automated/AI-assisted changes.
- [CONTRIBUTING.md](CONTRIBUTING.md): contribution workflow.
- [SECURITY.md](SECURITY.md): vulnerability reporting and security deployment guidance.

## Development foundation

The current development package is split into `rollcall.common`, `rollcall.server` and `rollcall.client`. It uses the explicitly approved Red Hat-packaged PyCA cryptography library for host-key proof (RHEL 8.10: python3.12-cryptography; RHEL 9: python3-cryptography); Phase 5 provides the Python central service module and trusted-host transport primitives, but no fully deployed service or CLI yet. Apache, mod_ssl and the matching Red Hat mod_wsgi RPM are server-only dependencies approved for Phase 10 packaging. The first version string, `0.1.0.dev0`, is a development placeholder, not an approved release version.

Use a supported development interpreter (for example, `python3.12` below), never change the system Python default, and install development/test tools only in an isolated virtual environment:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install ".[test]"
python -m pytest -q
```

The GitHub Actions workflow runs ordinary regression tests with each of Python 3.9, 3.10, 3.11 and 3.12. Tests marked `host_integration` are excluded by default; real host integration tests require a separately authorized, isolated RHEL environment.

[Server](config/server.conf.example) and [client](config/client.conf.example) INI examples contain only approved defaults and are not runnable deployments. An explicit loader reads a trusted local file and validates settings without starting services, creating directories, or modifying PAM. Paths must be absolute, durations finite and positive (zero inventory jitter is allowed), jitter less than the interval, connection timeout no longer than the total report timeout, and initial retry no greater than the maximum. Unknown/duplicate settings and invalid values are rejected; configuration values are not included in validation errors. The client configuration fixes report concurrency to one; modal dialog configuration defaults to false. This is configuration only, not implemented reporting or graphical delivery. Later phases will add configured endpoint/credential settings, protected interfaces and timing enforcement in actual operations.

## Remaining design work

The architectural baseline and distribution-specific Python runtime selections are approved and incorporated into the development foundation. Red Hat's published availability and lifecycle policies establish the runtime targets; compatible dependencies must be verified before dependent implementation, and actual target-host validation follows during development. Schema, internal ordering and authorization designs are documented in the storage, reconciliation and authentication designs. Actual RHEL/FIPS verification, installed HTTPS/local interface deployment, live host observation and trusted signing integration, PAM bridge and graphical delivery, configuration and operational limits, audit retention, and deployment validation remain phase-specific implementation gates. See the decision register in [requirements.md](requirements.md) and the roadmap. No production deployment is authorized yet.

## License

See the existing [LICENSE](LICENSE) file. The license is unchanged.
