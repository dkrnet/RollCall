# RollCall — Initial Release Development Roadmap

Status: design baseline and deployment-runtime selection approved and merged; Phases 1–6 complete; Phase 7 host reporting implementation merged (live follow-up pending); Phase 8 CLI basic live source deployment validated (remaining live checks pending); Phase 9 functional RPM login matrix passed; Phase 10 RPM target qualification in progress, including replacement HTTPS enrollment and setup-time authorization group configuration under PR #81. Target: first operational release (version TBD).

This roadmap sequences development; it does not supersede [functional requirements](requirements.md), [development requirements](requirements-dev.md), [regression testing requirements](regression_testing_requirements.md), or [agent instructions](AGENTS.md). Approved policies are recorded in the authoritative requirements; remaining design choices are gates, not implementation authorizations. Maintain phase status and links to implementing PRs here as work progresses.

## Release scope and established decisions

Python 3.9–3.12 on RHEL 8 and 9; host-initiated individual establishment, termination and state-change reports plus recurring complete inventories; OS-authoritative session existence including closing; persistent central inventory and ordering state; no mandatory local inventory persistence; authenticated central authorization with own-read, all-read, repository-local session administration, separate enrollment authority (optional HTTPS enrollment; local credential management), and scoped reporting; best-effort bounded login reporting; on-demand queries. No deletion solely because a host is unreachable or data is stale. No session killing, web UI, built-in provisioning, historical analytics, non-RHEL support or high availability is in the first-release scope.

## Phase 0 — Design decisions

Status: complete. Consolidated policies and deployment targets are established; resolve the listed implementation details before their dependent phases. Perform small feasibility experiments where needed, especially on both target RHEL releases. The project owner reports that the existing Bash-based solution already handles the required console, SSH, GDM and XRDP session combinations; a separate session-discovery feasibility exercise is not a Phase 1 prerequisite. Use the existing solution as a comparative reference in later integration validation. This is owner-reported evidence, not a completed RollCall D-Bus/PAM integration test. Record approved decisions in the requirements, not just this roadmap.

| Decision | Approved baseline and outstanding implementation choices | Gate |
|---|---|---|
| Python runtime and dependencies | **Approved:** Python 3.9–3.12 source and test compatibility, aligned with Issues and ProvManager; Red Hat-maintained Python 3.12 on RHEL 8.10 and Python 3.9 on RHEL 9. Verify phase-specific dependencies | Phase 1 |
| OS source and event detection | **Approved:** systemd-logind D-Bus, supplemented by PAM lifecycle notifications; Phase 6 selects vendor systemd-libs sd-bus via Python ctypes; verify console, SSH, GDM, XRDP, closing and event coverage on both OS versions; resolve gaps before completion | Phase 6 |
| Central storage | **Approved:** SQLite, exclusively accessed by the central service for application operations, default data directory `/var/lib/rollcall/`; transactions, migrations, protected storage and backups; validate concurrency and scale | Phase 2 |
| Service and transport | **Approved:** Python central service, versioned HTTPS REST API with JSON, mandatory TLS validation, bounded requests and structured errors; host authentication and user attestation approved; Phase 5 owner-approved vendor Apache mod_ssl/mod_wsgi, network allowlist, separate protected local/proxy IPC and client deadline; actual TLS/socket configuration remains open; human mutations remain local except narrowly scoped PAM-authenticated HTTPS routine enrollment | Phase 5; contract before phase 3 |
| Host reporter | **Approved:** Python systemd-managed service, bounded single-flight asynchronous reporting; Phase 7 coalesced lifecycle hints, bounded event batch and serialized fresh-generation recovery; see host reporting design | Phase 7 |
| User authentication | **Approved for read-only:** trusted enrolled host attests locally established OS user identity for CLI and PAM queries; central identity resolution and authorization; no separate credentials or domain requirement. Canonical user identity is username + numeric UID; delegation mechanics remain open; privileged human writes require repository-host local OS authorization except separately PAM-authenticated HTTPS enrollment | Phase 4 |
| Host authentication | **Approved:** existing SSH host keys, application-scoped challenge-response over HTTPS, routine enrollment via optional password-authenticated HTTPS with repository PAM/NSS, or local OS authorization; credential and conflict management locally only; dedicated application key fallback; external provisioning automation; Phase 4 owner-approved PyCA cryptography RPMs and independent verification when boot continuity cannot be established; see [authentication design](docs/authentication-design.md) | Phase 4 |
| Groups and identities | **Approved:** central NSS, configurable rollcall_auditors, rollcall_admins, rollcall_enrollment; username + numeric UID; cumulative permissions, fail closed for elevated lookup; repository-local root implicitly authorized for session administration/read only; enrollment group required for root too; initial setup configures role-group ACLs | Phase 4 |
| Host and session keys | **Approved:** centrally assigned internal host ID + Linux boot ID + OS session ID; application-specific machine-ID-derived identifier, authenticated reporting identity, hostname/FQDN and available IP/MAC attributes; no domain requirement; ambiguous identity never permits removal. Enrollment/conflict resolution remains open; canonical user identity is username + numeric UID | Phase 2 |
| Ordering | **Approved:** sequential report IDs scoped to authenticated host/OS instance reporting streams; accept older nonconflicting information, newer authoritative observations win conflicts per session, including complete-inventory absence; durable ordering metadata. Generation/restart fencing and snapshot observation mechanics remain open | Phase 3 |
| Removal | **Approved:** verified termination, newer complete inventory absence, verified reboot, or audited local administrative removal; no age-based fallback in initial release; newer authoritative observation can restore records | Phase 3 |
| PAM integration | **Approved:** PAM session module for host lifecycle change reporting and login display in console, SSH, GDM and XRDP; bridge mechanism, stack placement, OS correlation and graphical delivery remain open | Phase 6/7/9 |
| Login and query UX | **Approved:** conventional rollcall CLI, human/JSON output; separate rollcall-admin; PAM terminal and graphical display; GUI modality configurable off by default. Phase 8 defines the CLI schema and protected read helper; graphical delivery remains open; client INI login.dialog_modal is established in Phase 1 | Phase 8/9 |
| Operational limits | **Approved:** DEV-TIME-001 defaults; exact queue/capacity limits, configuration validation and jitter algorithm remain open | Phase 5/7/9 |
| Packaging | **Approved:** single packaging/rollcall.spec for rollcall-common, rollcall-server, rollcall-client and optional rollcall-client-gui; matching common dependencies; independent installation, RHEL 8/9, systemd, SELinux enforcing/permissive/disabled (site-selected mode), dedicated service identity; build/runtime dependencies, scriptlets and SELinux policy remain open | Phase 10 |
| Audit and deployment | Administrative/security audit retention, privacy, backup/restore, upgrade and rollback, supported scale and acceptance thresholds | Phase 10/11 |

### Deployment runtime selection and evidence

Approved deployment targets (2026-12-18): RHEL 8.10 with Red Hat Python 3.12 and RHEL 9 with Red Hat Python 3.9. Red Hat lists both as full-life Application Streams for their respective distributions. On RHEL 9, Python 3.12 instead has a published retirement date of April 2027; Python 3.9 on RHEL 8 retired in November 2025. See the [Red Hat Application Streams Life Cycle](https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle), [RHEL 8 Python documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings), and [RHEL 9 Python documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/installing_and_using_dynamic_programming_languages/assembly_installing-and-using-python_installing-and-using-dynamic-programming-languages).

Foundation dependency gate: standard-library-only runtime (no new production dependencies); development build backend [setuptools 80.9–80.x](https://pypi.org/project/setuptools/80.10.2/) and test runner [pytest 8.4.x](https://pypi.org/project/pytest/8.4.2/) declare Python 3.9 or later. The four-version GitHub Actions matrix validates installation/test execution once run; that is distinct from this metadata check and actual RHEL RPM/OS tests.

The production runtime targets intentionally differ to obtain the longest vendor maintenance under the agreed source compatibility range. Keep the test matrix at Python 3.9, 3.10, 3.11 and 3.12, use an explicit version-specific interpreter and conditional Python dependencies in one SPEC; do not change the OS default Python. Published package availability/lifecycle is verified from vendor documentation, not installation or integration testing. Foundation dependency compatibility is established at the metadata level; Phase 1 passed the four-version CI matrix; test actual RHEL runtime combinations in the dependent phases.

### Approved component boundaries

- rollcall-server.service: central authentication, authorization, validation, reconciliation, persistence and query service.
- rollcall-client.service: local OS session discovery and host-initiated reporting.
- PAM session module (name TBD): lifecycle reporting and bounded best-effort login display; Python helpers may implement the underlying logic. Host reporter retains periodic inventory and OS state observation responsibilities.
- rollcall: read-only user CLI, including authorized all-session listing; permissions enforced centrally.
- rollcall-admin: repository-local administrative CLI; separate session-administration and enrollment roles, kernel-verified local credentials, all mutations mediated by the central service.
- rollcall-common: shared Python modules and protocol definitions.

### Data and reconciliation design

Required session fields (where available): centrally assigned internal host ID, display hostname, boot ID, session ID, canonical owner identity, username, numeric UID, session type, originating service, remote origin, terminal, graphical display, establishment time, OS state, idle indication and idle-since time, state observation time and last verification time. Derive durations where supported; reports must distinguish multiple sessions on a single host and identify the current login when reliable. Optional OS data must not be fabricated. Distinguish actual transition time from first observation, and OS state from freshness.

Host identification must distinguish live renames and network changes from reboots and clones. Duplicate machine IDs or even duplicate boot IDs are possible; corroborate with authenticated identity and observed attributes, and retain existing sessions when identification is ambiguous. Do not transmit raw machine IDs.

Define a precise report protocol covering complete versus incomplete enumeration, event/snapshot observation ordering, duplicate and replay handling, missed events, concurrent OS changes during enumeration, reporter restart within a boot, authenticated boot transitions and central restart. A stale snapshot must never erase a newer session; an old establishment must never resurrect a terminated session. Do not discard otherwise valid older reports merely because a higher sequence has arrived; apply nonconflicting information per session. Newer authoritative absence from a complete inventory also supersedes older establishment reports. Preserve termination markers and complete-inventory boundaries or equivalent metadata. Periodic complete inventories repair missed events. Persist enough ordering metadata to prevent resurrection even after deletion or restart, without requiring full historical session records.

Administrative removal is restricted to a repository-local authorized actor; scopes are individual session, exact username/UID on a specified host, or entire host. Reason, timestamp, affected IDs, attribution and explicit bulk confirmation are required, including noninteractive confirmation. Removal is atomic with audit metadata and does not terminate OS sessions. Newer authoritative observations can restore records; older/replayed reports cannot. Define the precise administrative ordering boundary and audit retention. No age-based or other fallback deletion is authorized in the initial release. Closing remains present; stale or potentially stuck labels never cause removal.

### Approved configurable timing defaults

| Parameter | Default |
|---|---|
| Complete inventory interval | 60 seconds |
| Scheduling jitter | ±10 seconds |
| Individual changes | Immediate asynchronous attempt |
| Connection deadline | 2 seconds |
| Total report deadline | 5 seconds |
| Total login notification deadline | 2 seconds |
| Stale host threshold | 3 minutes |
| Potentially stuck closing threshold | 15 minutes |
| Concurrent outgoing reports per host | 1 |
| Initial retry delay | 5 seconds |
| Maximum retry delay | 60 seconds |

Use monotonic elapsed deadlines covering authentication, IPC, network and retry work; connection timeout is subordinate to the total report deadline. Bound all retries, work queues and subprocess lifetimes. Exponential randomized backoff and a fresh complete inventory on recovery are required. Logout never waits for the network; GUI delivery must not block PAM or desktop initialization. Determine queue bounds, jitter algorithm, capacity and configuration validation before dependent implementation.

### Approved interfaces and deployment

CLI: rollcall list (own by default), authorized --all, combinable --user, --uid, --host, --min-age, --verbose and --json; hosts/status/help/version. Use rollcall-admin for repository-local privileged operations. Define output fields, ordering, exit status, JSON schema, administrative command syntax and globally unambiguous session keys. Display closing and stale verification separately; distinguish unavailable from empty results and disclose incomplete coverage. Console/SSH and GDM/XRDP login notifications must exclude the current login only when reliably identified. GUI modality defaults off and may not wait for acknowledgment on the PAM path; deferred graphical delivery timing remains open.

Deployment: one `packaging/rollcall.spec` builds `rollcall-common`, `rollcall-server`, `rollcall-client` and `rollcall-client-gui` with exact matching dependencies, without server/client dependency on each other. Only the optional GUI add-on requires GTK3; it requires the matching base client. Use approved paths and service names in DEV-PKG-001. Protect configuration, database, backups and credentials; use an unprivileged server account, minimal client privileges, systemd/journald and SELinux enforcing/permissive/disabled (site-selected mode). Installation does not modify PAM, enroll hosts or change firewall rules. Audit administrative/security actions rather than retaining full session history; preserve data/configuration on upgrade.

**Exit gate:** consolidated requirements and approved runtime strategy reviewed and merged; Red Hat deployment runtime availability and lifecycle established from vendor documentation; compatible foundation dependencies and test matrix confirmed before runtime code; remaining implementation choices explicitly assigned to dependent phase gates below. Resolve each gate before its dependent work; owner approval is required as specified in requirements-dev.md §10. No production integration before security and acceptance gates.

### Remaining gate decisions and ownership

The owner has approved the policies in the requirements. Resolve implementation choices consistent with them in the relevant phase PR, with explicit owner approval for the matters specified in requirements-dev.md §10.

| Before phase | Remaining gate |
|---|---|
| 1 | Confirm compatible foundation dependencies and the Python 3.9–3.12 test matrix against the approved RHEL 8.10/Python 3.12 and RHEL 9/Python 3.9 targets; no further runtime selection needed |
| 2 | Host/instance identity bindings, conflict and reinstall handling, SQLite schema, transaction/migration and backup model; coordinate identity/ordering metadata with Phases 3–4 |
| 3 | Report contract, ordering/generation fencing, verified boot transitions, concurrent observations, absence/termination metadata, administrative ordering boundary and audit model |
| 4 | Signing/challenge and optional token lifecycle, key rotation/revocation, local peer identity, central NSS lookup/cache behavior, trust delegation; identity binding and conflict policy from Phase 2. Treat compromised enrolled hosts as a read-only attestation risk, including for centrally elevated reader identities |
| 5 | HTTPS framework, endpoint schemas, TLS configuration, local IPC/service interface, validation and capacity/deadline limits |
| 6–7 | D-Bus binding, target OS coverage, observation completeness, reporter queue/retry mechanics and PAM bridge/lifecycle intake |
| 8–9 | CLI schema/exit status, PAM bridge approval and stack placement, correlation, graphical delivery/timing, modality setting and safe bounded UX |
| 10–11 | RPM build dependencies/scriptlets, SELinux policy, permissions, audit retention, supported scale and operational acceptance measurements |

## Implementation phases

Each phase is a focused development task with regression tests, a branch and pull request. Dependencies refer to completed gates, not merely started work. Phases may be split into smaller PRs.

| Phase | Status | Dependencies | Deliverables and acceptance gate |
|---|---|---|---|
| 0. Finalize design | Complete | Foundation documentation and approved design PRs | Consolidation merged in PR #20; approved runtime strategy and discovery validation merged in PR #21; foundation introduces no additional runtime dependencies and compatible build/test versions were verified by published metadata; remaining choices assigned to dependent phase gates |
| 1. Development foundation | Complete | 0 exit gate met | Python package layout, configuration, logging, versioning, build/dependency setup, pytest fixtures and CI; repeatable build/import/test on supported runtimes; PR #22 merged after all four Python CI jobs passed |
| 2. Central repository | Complete | 1, identity and storage schema/operational gates | Persistent host/session/ordering model, migrations, atomic transactions, restart recovery and backup/restore; [storage design](docs/storage-design.md); isolated tests and four-version CI passed; PR #23 merged |
| 3. Reconciliation engine | Complete | 2, report contract/order and removal gates | Pure/testable event and inventory reconciliation, complete-empty distinction, closing retention, ordering, replay, verified-instance decision interface, boot transition, internal administrative override/audit and concurrency tests; [reconciliation design](docs/reconciliation-design.md); isolated tests and four-version CI passed; PR #24 merged; no network required |
| 4. Authentication and authorization | Complete | 1, enrollment/identity/credential and local authorization gates; 2–3 for integration | Internal host-key challenge-response, trusted user attestation, central NSS group/root policy, kernel local peer authorization, host-scoped reporting, local enrollment management and independent boot approval; [authentication design](docs/authentication-design.md); negative, replay and cross-host tests; four-version CI passed; PR #25 merged; actual RHEL/FIPS validation later |
| 5. Central service | Complete | 3, 4, transport/local interface gate | Authenticated versioned HTTPS report/query API and protected repository-local enrollment/administration interface, input validation, deadlines, concurrency, diagnostics; [v1 transport design](docs/transport-design.md); isolated TLS, framed IPC and bounded worker tests; final four-version CI passed, PR #26 merged; installed Apache/systemd/SELinux and RHEL platform validation remain Phase 10/11 |
| 6. Local OS session discovery | Complete | 1, OS source gate | systemd-logind D-Bus adapter and event/property observation; [standalone diagnostics and live test results](docs/session-discovery-design.md); required console, SSH, GDM, XRDP, closing, concurrency and failure/recovery coverage demonstrated on RHEL 8.10 and 9.8 with owner-confirmed local loginctl comparison; complete-empty observation opportunistic; initial RHEL 8 deadline behavior tracked in Phase 7 |
| 7. Host reporting service | Implementation merged (PR #35; live follow-up pending) | 5, 6 | [Host reporting design](docs/host-reporting-design.md): startup, root-only lifecycle hint intake (PAM bridge Phase 9), OS state changes, periodic complete inventories, bounded retries and restart recovery; isolated multi-host signed API outage tests; observe RHEL 8 discovery deadlines under session activity and verify safe bounded recovery without false absence in live integration |
| 8. Command-line utilities | Implementation candidate | 5, 7, UX gate | [CLI design](docs/cli-design.md): kernel-authenticated local helper integrated with reporter, signed own/all queries, combinable filters including read-only minimum session age, authorized host/status and human/JSON output; repository-local rollcall-admin enrollment, boot approval and session administration; isolated authorization, audit and unavailable/empty regressions; owner-confirmed basic live source deployment with RHEL 8 and 9 repositories and mixed-version clients ([results](docs/cli-design.md#owner-confirmed-source-deployment-baseline-2026-12-20)); remaining live integration checks pending |
| 9. Login integration | Source and installed-RPM functional login matrix passed (remaining integration gates open) | 7, 8, login identity/UX gate | Owner-approved minimal native [PAM bridge design](docs/pam-integration-design.md); first stage root-authenticated nonblocking lifecycle hints; second stage root-authenticated own-session query with identity-bound one-use notification token and interactive terminal helper; third stage graphical token handoff, verified logind session association and bounded GTK3 presentation; source-test installer opt-in with service-specific rollback and live checklist; owner confirmed SSH notice after manual SELinux socket policy/labeling and subsequent automatic test install; observed SSH/GDM lifecycle datagram, GDM socket-file and SSH client-only stream connect permissions documented as isolated-test-only; owner confirmed SSH stream fix, equivalent GDM stream rule added for tests pending client-only validation; GDM direct GTK dialog and token handoff confirmed, fixed-stage diagnostics isolated slow NSS lookup and increased async claim budget; owner confirmed automatic GDM popup and nonmodal auto dismissal, adaptive dialog sizing follows; RHEL 8 combined SSH/console/GDM/XRDP passed after manual socket policy fixes; RHEL 9 SSH passed after reenrollment, GDM lacked direct logind association even in desktop terminal; owner approved unique UID-owned graphical user-manager fallback, owner subsequently confirmed SSH/console/GDM/XRDP on two RHEL 9 clients; cross-version restart/relabel and cleanup require live validation on RHEL 8/9; owner confirmed all four RPM-installed login services on both RHEL 8 and 9 under enforcing SELinux after PR #79; bounded failure and negative disclosure cases remain live acceptance gates |
| 10. Packaging and deployment | In progress (10c target acceptance; basic deployment and PAM matrix passed) | 7–9, deployment gate | Single SPEC building all four RPMs; optional graphical add-on headless/graphical DNF installation and upgrade qualification pending; exact common dependencies, independent/combined installs, systemd, sample PAM and rollback, permissions, SELinux, install/upgrade/uninstall, backup/restore and rollback instructions; clean test installs on both platforms without automatic PAM/enrollment/firewall changes; separate RPM-installed REST client setup and server setup-time NSS group/ACL configuration (FR-ENROLL-004, DEV-ENROLL-003, DEV-SETUP-GROUP-001, RT-ENROLL-003/004, RT-SETUP-GROUP-001); new HTTPS enrollment (interactive, explicit stdin, protected password file or warned command-line password; standard library only) and group access live qualification pending |
| 11. System acceptance and initial release | Pending | 10 | Controlled multi-host RHEL 8/9 acceptance, complete regression suite, security review, documentation, release artifacts and approved version/tag |

## Phase execution workflow

1. Read current requirements, AGENTS.md, relevant source/tests and this roadmap.
2. Identify the phase scope, dependencies, applicable requirement IDs and acceptance tests; resolve blocking decisions before coding.
3. Establish regression cases before or alongside implementation; reproduce defects before fixing them where practical.
4. Implement only the assigned functionality, using deterministic isolated tests and small reviewable changes.
5. Run targeted tests and the complete existing regression suite; record actual results and any skipped tests or platform limitations.
6. Review security boundaries, failure behavior, persistence and ordering; update affected documentation and roadmap status.
7. Commit to a development branch and open a PR against protected main. Review and merge before starting dependent work.
8. Record merged PR links and completion evidence. A phase is complete only when its acceptance gate is met, not simply when code is written.

## Phase 10 delivery sequence

- **10a — payload candidate:** single SPEC, independent role manifests, inactive
  units, explicit Apache configuration and PAM examples; isolated staged
  payload tests for both interpreter paths. See [RPM deployment](docs/rpm-deployment.md).
  No automatic service, PAM, firewall or enrollment activation.
- **10b — operational integration:** replace the previously tested administrator SSH-based enrollment with separately invoked, verified HTTPS client setup and root-owned PAM helper (new live acceptance pending); apply site-selected NSS authorization groups and the local socket ACL before first server startup; explicit server-only repository initialization command with validated TLS, scoped Apache configuration, and verified service startup (basic live workflow reported working); production narrow SELinux process/socket policy for
  repository/HTTPS and client/PAM interfaces (RPM-managed role modules; eight login combinations passed),
  RPM-managed trust and explicit activation/recovery/upgrade procedure. See
  [confinement plan](docs/selinux-deployment.md). Do not reuse the broad
  temporary source-test policy. Enforcing live qualification remains required.
- **10c — target qualification:** build on vendor RHEL 8.10 and RHEL 9,
  inspect dependencies, role manifests and scriptlets; perform isolated
  installation, upgrade, erasure, login and enrollment acceptance with
  SELinux and fapolicyd enforcing where configured. Verify coexistence and
  persistence; only then mark Phase 10 complete.

Owner live source-install confirmations: SSH, console, GDM and XRDP login
notices worked on RHEL 8 and on two RHEL 9 client hosts; .hushlogin can
suppress console notice. Both OS versions served as the repository in
earlier successful tests; PR #66 repeat enrollment was confirmed by an
uninstall/reinstall of a RHEL 9 client against the updated RHEL 8
repository. These are source-install observations, not RPM qualification.

Owner-confirmed RPM deployment results (2026-12-21): basic repository/reporter
operation in all four RHEL 8/9 server/client version combinations; FreeIPA
group access after restarting the services/sockets and refreshing login
credentials; successful client re-enrollment after an updated repository and
a RHEL 9 client reinstall; console, SSH, GDM and XRDP notices on both client
versions with enforcing SELinux following [PR #78](https://github.com/dkrnet/RollCall/pull/78)
and [PR #79](https://github.com/dkrnet/RollCall/pull/79). The latter's
[GitHub regression run](https://github.com/dkrnet/RollCall/actions/runs/50910018588)
completed successfully. These are functional observations, not proof of every
security or reliability case. Continue with the staged
[Phase 10c acceptance checklist](docs/rpm-deployment.md#phase-10c-acceptance-checklist);
Phase 10 remains open and Phase 11 has not started.

## Initial release acceptance checklist

- [ ] All required functional and regression requirements implemented and traced to passing tests.
- [ ] Actual RHEL 8 and 9 console, SSH, GDM and XRDP coverage validated, including closing sessions.
- [ ] Multiple users/hosts, canonical identity pairs, all access roles, forged identities, cross-host reports and unauthorized queries tested; remote human writes denied and repository-local privileged operations audited.
- [ ] Lost, duplicated, delayed, incomplete and reordered reports, reporter/central restart, host reboot and network interruption tested.
- [ ] Persistent records and ordering survive restart; stale sessions remain visible; valid complete empty inventory reconciles correctly.
- [ ] Login/logout availability and bounded failure behavior measured; no unbounded process/queue growth.
- [ ] Four RPMs from one SPEC, independent/combined installation, matching common dependencies, SELinux enforcing/permissive/disabled (site-selected mode), permissions, credential handling, backup/restore, upgrade and rollback verified.
- [ ] Operational limits and supported scale documented and tested.
- [ ] Security review completed; no unresolved release-blocking defects; release notes and version approved.

## Progress tracking

Foundational documentation: merged in [PR #1](https://github.com/dkrnet/RollCall/pull/1). Protected default branch established. Approved architectural design through [PR #19](https://github.com/dkrnet/RollCall/pull/19) is incorporated into the consolidated baseline merged in [PR #20](https://github.com/dkrnet/RollCall/pull/20). The approved deployment-runtime and OS validation clarifications are merged in [PR #21](https://github.com/dkrnet/RollCall/pull/21). Phase 1 foundation merged in [PR #22](https://github.com/dkrnet/RollCall/pull/22) after all four [CI jobs](https://github.com/dkrnet/RollCall/actions/runs/50406365717) passed (14 tests per interpreter). Phase 2 central storage merged in [PR #23](https://github.com/dkrnet/RollCall/pull/23) after all four [CI jobs](https://github.com/dkrnet/RollCall/actions/runs/50408183857) passed (26 tests per interpreter). Phase 3 reconciliation merged in [PR #24](https://github.com/dkrnet/RollCall/pull/24) after all four [CI jobs](https://github.com/dkrnet/RollCall/actions/runs/50409745240) passed (46 tests per interpreter). Phase 4 authentication/authorization merged in [PR #25](https://github.com/dkrnet/RollCall/pull/25) after all four [CI jobs](https://github.com/dkrnet/RollCall/actions/runs/50412123610) passed (71 tests per interpreter). Phase 5 central service merged in [PR #26](https://github.com/dkrnet/RollCall/pull/26) after all four [final CI jobs](https://github.com/dkrnet/RollCall/actions/runs/50414306940) passed (83 tests per interpreter). Phase 6 implements local read-only logind discovery, bounded signal hints, normalization and anonymized standalone diagnostics. Owner-provided RHEL 9.8 live snapshots and watch output validate SSH/console/GDM/XRDP discovery and lifecycle, supported same-user and different-user concurrency, user idle/state changes, natural closing retention and safe recovery from incomplete captures. Owner-provided RHEL 8 live output also validates SSH/GDM/XRDP discovery, supported concurrency, idle/state changes and natural closing retention, with safe recovery from five inconsistent and five deadline captures. RHEL 8.10 follow-up validated concurrent console lifecycle and owner-reported local loginctl agreement; exact vendor package versions are documented. Quiet timeout runs yielded 149/149 complete at five seconds and 185/185 at 15 seconds with no failures; prior intermittent deadlines were not reproduced and the default remains unchanged. The owner confirmed RHEL 8 short-lived interactive and noninteractive SSH and same-desktop XRDP reconnect. Owner confirmed RHEL 9 noninteractive SSH, same-desktop XRDP reconnect and local loginctl agreement. Required Phase 6 standalone discovery coverage is complete on both targets; opportunistic complete-empty and the intermittent RHEL 8 deadline follow-up under activity are tracked for subsequent live integration. See [PR #34](https://github.com/dkrnet/RollCall/pull/34). See the [live results and remaining checklist](docs/session-discovery-design.md). Actual vendor RPM/FIPS/Apache/socket/SELinux deployment, OS observation and privileged helper integration, production capacity, audit retention and operational controls remain dependent gates. Update the phase table with In progress / Blocked / Complete and supporting PR/test evidence as development proceeds.

Pending RPM qualification: server setup now configures NSS role groups and the local admin socket ACL before first startup; verify local and centrally managed users with distinct roles on enforcing RHEL 8/9, including socket recreation and unauthorized access denial.

Phase 10c follow-up: verify in-place certmonger/site TLS paths, commented RHEL CA bundles, and redacted repository/PAM-helper enrollment denial diagnostics on both RHEL targets, including renewal/reload and retained generic remote errors.

Phase 10c follow-up: qualify explicit server setup --restart and confirmed --uninstall on enforcing RHEL 8/9. Verify complete server-unit cycling without data loss, offline repository reset without RPM or TLS removal, and successful reinitialization/re-enrollment.

Phase 10c follow-up: qualify explicit client setup --restart and confirmed --uninstall on enforcing RHEL 8/9, including PAM cleanup, preservation of system credentials/repository state, fresh enrollment and dedicated-key recovery.
