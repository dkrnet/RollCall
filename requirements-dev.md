# RollCall Development and Implementation Requirements

**Status:** consolidated initial-release development baseline. **Language:** Python. Functional behavior is defined in `requirements.md`; tests in `regression_testing_requirements.md`. Requirement IDs are stable.

## 1. Python and supported platforms

**DEV-001** The application, host reporting components, central service, administrative/query tools, and automated tests shall be implemented in Python. Avoid using shell scripts for core session reconciliation or authorization logic. The PAM bridge may require an explicitly approved minimal native shim (DEV-PAM-001).

**DEV-002** Support Red Hat Enterprise Linux **8 and 9** using Python **3.9 through 3.12**, inclusive. Python 3.9 is the minimum language and standard-library API baseline. Do not use newer syntax or APIs (for example, use `datetime.timezone.utc`, not `datetime.UTC`). Python 3.13 and later are outside the supported range until an intentional, coordinated runtime upgrade across RollCall, Issues and ProvManager. Do not introduce a dependency on the deprecated `cgi` module. The approved production deployment targets are the Red Hat-maintained Python 3.12 package on RHEL 8.10 and the Red Hat-maintained Python 3.9 package on RHEL 9. Use the version-specific interpreter; do not replace, change the system default of, or install RollCall dependencies into the OS Python environment outside the selected RPM package management strategy. Maintain source compatibility and tests across the full Python 3.9–3.12 range; production deployment does not require every interpreter on each OS. Verify compatible dependencies for each deployed interpreter before introducing them.

**DEV-003** Prefer Python's standard library when practical. Additional runtime packages shall be explicitly declared, version-constrained appropriately, licensed compatibly, and justified by their function. The Phase 1 foundation has no third-party runtime dependencies. Developer builds use setuptools >=80.9,<81 (MIT), and the isolated test extra uses pytest >=8.4.2,<9 (MIT); both support Python 3.9–3.12 according to their published package metadata. These are development/build dependencies, not production runtime or RPM dependencies. Review constraints, transitive compatibility and security updates as dependencies evolve.

**DEV-004** Isolate OS-specific session enumeration/event handling behind a small adapter so the core reconciliation and authorization code can be tested without a live login manager or PAM deployment.

**DEV-005** Keep the host reporter, central reconciliation, persistent storage, and querying interfaces logically independent; distribute shared/server/client functionality as specified in DEV-PKG-001. The Phase 1 src-layout Python package separates rollcall.common, rollcall.server and rollcall.client. Development builds use one wheel; the three independently deployable RPMs remain a Phase 10 deliverable. The package version comes from rollcall.__version__; 0.1.0.dev0 is only a development placeholder.

**DEV-027** Project-owned Python source/test files shall use a project-appropriate SPDX identifier consistent with the existing `LICENSE`. Preserve the original license file; do not claim a license identifier until verified against it.

## 2. Central storage, session correctness and reconciliation

**DEV-010** The central repository shall own authentication, authorization, report validation, report ordering, and record mutation. Never trust a client-asserted user/host merely because a request contains that field.

**DEV-011** Implement report acceptance and reconciliation as **atomic operations**. Validate the authenticated reporter, schema, complete/incomplete flag, host instance, generation order, and host scope before applying changes.

**DEV-012** Distinguish host identity and per-boot instance identity; assign monotonically increasing report sequence IDs within an ordered reporting generation. Sequence order shall represent authoritative observation order, not merely transmission order. Reconcile per session rather than rejecting all reports below a host-wide high-water mark. Persist per-session ordering and termination markers and complete-inventory absence boundaries (or equivalent durable metadata) sufficient to prevent stale resurrection and rollback. Define generation fencing, reporter restart and concurrent snapshot observation semantics before implementation; ambiguous order must not authorize removal. A delayed snapshot must never cancel a later session event. Phase 2 persists session positions, dispositions and complete-inventory boundaries; its structural non-regression guard is not the Phase 3 reconciliation policy.

**DEV-013** Use SQLite for centralized persistent storage, with atomic transactions, concurrency controls, schema migrations and safe backup/recovery procedures. Restart must not lose already committed inventory records. All application database access shall be mediated by the central RollCall service; clients and host reporters shall not access the database directly. The default persistent data directory shall be `/var/lib/rollcall/`, configurable for deployment and isolated testing. Restrict database, journal/WAL, backup and directory access to authorized service/maintenance identities. Phase 2 uses the standard-library SQLite adapter in rollcall.server.storage, schema version 1, SQLite 3.24+ SQL, private service-owned storage, rollback journal with FULL synchronization, foreign keys, explicit read/write transactions and bounded lock waits. Migration and verified staged SQLite backups do not overwrite an existing restoration target. See [storage design](docs/storage-design.md). Verify actual RHEL libraries, provision access controls and document operator-approved recovery in later platform/deployment phases.

**DEV-014** An empty *complete* inventory is a valid authoritative update. An incomplete, failed, or timed-out enumeration must not be accepted as a complete inventory for removal purposes.

**DEV-015** Retain raw OS-reported session state in a stable representation. Treat `closing` as present; timestamps shall distinguish OS event time, reporter observation time, and central receipt time where necessary.

**DEV-018** Local inventories may be transient; never build a second mandatory per-user or host-side persistent inventory store unless an approved need emerges.

**DEV-REMOVE-001** Mediate administrative removals through the protected repository-local service interface. Atomically apply removal and audit metadata, preserve ordering safeguards, and require explicit bulk confirmation (including an explicit noninteractive confirmation mechanism). Record actor, reason, timestamp and affected session identifiers; retain only necessary audit and reconciliation metadata, not full session history. Do not invoke OS session termination. Ensure later authoritative observations can restore administratively removed sessions without allowing delayed/replayed older observations to resurrect records. Define precise administrative ordering boundary and audit retention before implementation.

## 3. Host identification and OS discovery

**DEV-HOST-001** Persist centrally assigned host IDs and their authenticated identity bindings separately from mutable observed attributes. Use an application-specific derivation of the Linux machine ID rather than transmitting the raw machine ID. Use Linux boot ID and OS session ID in the composite session key. Define safe enrollment, credential binding, clone/conflict detection and resolution, reinstall handling and boot verification before implementing reconciliation. IP/MAC observations are corroborating signals, not authentication or sufficient proof of a reboot. Do not assume domain membership or globally unique machine/boot IDs. Phase 2 stores independent central UUIDs, opaque unique credential references and separately mutable corroborating attributes; identical machine/boot identifiers are representable. Storage alone neither authenticates nor resolves enrollment conflicts or verifies reboots.

**DEV-SESSION-001** Use systemd-logind through its D-Bus interface as the authoritative OS session source, supplemented by PAM lifecycle notifications. Enumerate complete OS-recognized inventories and observe session creation, removal and relevant state/property changes. Validate completeness and property availability on RHEL 8 and 9 for console, SSH, GDM and XRDP; do not silently omit unsupported sessions or treat incomplete enumeration as complete. Resolve coverage gaps explicitly before release. Select a Python 3.9–3.12-compatible D-Bus binding during dependency design.

**DEV-SESSION-002** Preserve OS-reported values and distinguish unavailable fields, idle hints, session state and verification freshness. Derive durations only from valid timestamps and do not interpret idle hints as proof of inactivity or disconnection. PAM notifications trigger observation/reporting but do not override OS existence.

## 4. Communication protocol and security

**DEV-020** Verify requester identity at the central trust boundary. Distinguish human users from reporting hosts and restrict reporters to assigned hosts.

**DEV-021** Enforce authorization on every protected server operation and data field, not merely in a CLI or UI. Use repository-host NSS for group-based elevation as specified in DEV-GROUP-001; specify lookup/cache behavior and test group changes and lookup failures.

**DEV-022** Transport network reporting and query data over validated HTTPS as specified in DEV-API-001. Never include credentials or secrets in repository files, command arguments when avoidable, diagnostic output, or fixtures.

**DEV-023** Validate report payload sizes, types, identities, timestamps, sequencing and state values. Use parameterized SQLite queries; never interpolate untrusted fields into shell commands.

**DEV-024** Run components with least privilege. OS session discovery may require elevated access, but it shall not imply unrestricted central write or arbitrary execution privileges.

**DEV-025** Protect session information (including usernames, remote origins, and time patterns) as security-sensitive. Minimize logs, redact secrets, and control repository/backup permissions.

**DEV-026** Log authentication/authorization failures, rejected/stale reports, administrative mutations, and unexpected reconciliation outcomes without enabling an attacker to flood unlimited logs.

**DEV-API-001** Use a versioned HTTPS REST API with JSON request and response bodies for network host reports and read-only session queries, including the host authentication exchange. Require TLS certificate and hostname validation; do not permit plaintext or disabled verification. PAM may use a bounded local helper or IPC to reach the API. Privileged human mutations and enrollment use the protected repository-local interface (DEV-ADMIN-001, DEV-ENROLL-002), not remote HTTPS endpoints. Specify endpoint schemas, application framework, authentication exchange details and TLS deployment configuration before dependent implementation.

**DEV-API-002** Define structured errors, request size limits, bounded connection/request deadlines, safe retries and idempotent report processing. Enforce authorization centrally on every operation; distinguish unavailable or incomplete results from empty inventories. Preserve report observation order across retries.

## 5. Enrollment, user attestation and privileged administration

**DEV-ENROLL-001** Use existing SSH host keys for application-scoped challenge-response over validated HTTPS, with fresh single-use challenges, replay resistance and explicit RollCall domain separation. Never transmit private keys, weaken existing key permissions or expose unrestricted signing. Use narrowly scoped privileged signing access where necessary; support compatible algorithms and RHEL FIPS operation. Short-lived scoped authentication tokens may be used; specify token lifecycle, key rotation and revocation semantics before implementation.

**DEV-ENROLL-002** Implement privileged local administrative enrollment through a protected central-service interface, not direct SQLite mutation. Authorize using repository-host OS identity/privileges, including restricted sudo automation. Require trusted public-key input or an explicitly trusted existing key source; do not trust unauthenticated keyscan alone. Keep internal host identity stable during authorized rotation. Treat duplicated keys and machine IDs as potential conflicts. Do not expose a remote enrollment API or implement Kickstart/Ansible integration in the initial release.

**DEV-USERAUTH-001** Use a trusted privileged host component to establish and attest local user identity for read-only operations. For CLI requests, use kernel-verified Unix socket peer credentials (SO_PEERCRED) or an equivalently trusted mechanism; for PAM use authenticated transaction identity through a protected integration. Bind assertions to the authenticated host, operation and request; prevent unprivileged impersonation and replay. Central identity resolution and authorization remain mandatory. Use the exact OS-established username and numeric UID pair as canonical identity, independent of host/domain. Resolve both components when checking repository-side group membership; do not grant elevated access on username or UID alone. Missing or ambiguous identity must fail closed for protected queries. Privileged human writes require repository-host local OS authorization. Do not collect user passwords or private keys.

**DEV-ADMIN-001** Implement privileged human writes via a protected local central-service interface with kernel-verified local credentials and server-side privilege checks. Do not expose privileged human mutation operations through remote HTTPS or grant them through host attestation. Do not bypass central reconciliation or directly mutate SQLite. Support authorized SSH/sudo-based automation; audit the authenticated administrative actor and operation.

**DEV-GROUP-001** Resolve primary and supplementary group membership using repository-host NSS, with configurable group names defaulting to rollcall_auditors, rollcall_admins and rollcall_enrollment. Never trust client group claims. Enforce local execution for privileged human mutations independently of group membership. Fail closed for elevated privileges on lookup failure; ordinary authenticated own-session reads do not require a repository OS account. Group lookup/cache mechanics remain to be specified; root policy is defined in DEV-ROOT-001.

**DEV-ROOT-001** Grant implicit root administrative authority only through kernel-verified UID 0 credentials on the protected repository-local service interface. Never infer local root authority from remote attestation, supplied UID, username, or host credentials. Audit local root operations and enforce normal reconciliation and administrative mutation rules.

## 6. Reporting and availability

**DEV-016** Avoid indefinite queues, unbounded retries, overlapping workers, unrestricted subprocesses, or jobs that can block OS login/logout paths. Enforce configurable limits and safe defaults.

**DEV-017** Fail open for **login availability** and fail closed for **unauthenticated/unauthorized data access or modification**. On session-query errors, return an explicit unavailable status rather than an empty-success inventory.

**DEV-TIME-001** Configurable initial defaults: Complete inventory interval 60 seconds; inventory jitter ±10 seconds; immediate asynchronous establishment, termination and state-change reporting; connection timeout 2 seconds; total report request timeout 5 seconds; end-to-end PAM display deadline 2 seconds; stale host threshold 3 minutes; prolonged closing threshold 15 minutes; one concurrent outgoing reporting request per host; initial retry delay 5 seconds; maximum retry delay 60 seconds. Enforce elapsed-time deadlines using a monotonic clock, including all authentication, IPC, network and retry work within the applicable total deadline. Connection timeout is subordinate to total request deadline. Use bounded exponential backoff with randomized jitter and bounded pending report resources; reconcile using a fresh complete authoritative inventory on recovery. Do not block PAM on reporting or accumulate an unbounded queue. Phase 1 validates the approved numeric defaults and basic duration relationships (DEV-032), and fixes the configured outgoing report concurrency to one; runtime execution is implemented later. Exact queue limits, jitter algorithm, further operational bounds and service capacity limits remain dependent implementation decisions.

## 7. PAM and user-facing interfaces

**DEV-PAM-001** Provide a PAM-loadable session integration for the supported service stacks, with reporting and display delegated to Python components compatible with the established runtime baseline. The exact PAM bridge (existing module versus minimal native shim) requires approval; do not assume PAM can load Python directly. Avoid unnecessary native application logic.

**DEV-PAM-002** Define safe PAM stack placement, session identity correlation, privilege boundaries, trusted user delegation, bounded local IPC/helper execution, and graphical delivery timing. Treat PAM conversation support and actual visibility as service-dependent; verify GDM and XRDP behavior independently. Never expose credentials or trust unverified environment variables as identity. Do not modify production PAM stacks during development.

**DEV-UI-001** Provide a conventional rollcall CLI with list, hosts, status, help/version and list filters --all, --user, --uid, --host, --verbose and --json; use separate rollcall-admin for privileged local operations. Enforce authorization centrally for every query. Adapt terminal presentation to available width and support color-free output and stable machine-readable results. Implement graphical notification delivery outside blocking PAM execution; support configurable dialog modality default false, with desktop-specific capability handling. The PAM deadline bounds synchronous work, not modal acknowledgment; define bounded deferred notification delivery when the desktop is not yet ready. The client INI option [login] dialog_modal defaults to false; exact GUI toolkit, delivery mechanism and CLI schema remain implementation decisions.

## 8. Packaging and deployment

**DEV-PKG-001** Use a single SPEC file at `packaging/rollcall.spec` to build `rollcall-common`, `rollcall-server` and `rollcall-client` from the same source and version/release. Server and client require the exactly matching common package, not each other. Common contains shared Python modules/protocol definitions; server includes the central service and administrative CLI; client includes host reporting, user CLI and PAM/graphical integration. Both may be installed on the repository host if its own sessions are tracked. Support RHEL 8/9 and approved Python 3.9–3.12 compatibility, SELinux enforcing, systemd and journald. Use distribution-conditional Python RPM requirements, install paths and interpreter invocation within the single SPEC (DEV-002); RHEL 8.10 uses Python 3.12 and RHEL 9 uses Python 3.9. Do not require a change to the system Python default. Default paths: `/etc/rollcall/server.conf`, `/etc/rollcall/client.conf`, `/var/lib/rollcall/`, `/run/rollcall/`, `/usr/bin/rollcall`, `/usr/sbin/rollcall-admin`, `/usr/libexec/rollcall/`, `/usr/share/doc/rollcall/`. Services: `rollcall-server.service` and `rollcall-client.service`. Server runs as dedicated unprivileged rollcall account; client uses minimum required privileges. Preserve configuration/data on upgrades and support versioned schema migrations. Provide sample console/SSH/GDM/XRDP PAM configurations; installation must not automatically modify PAM, enroll hosts or modify firewall rules. Document installation, enrollment, configuration, backup, recovery and troubleshooting. Initial release exclusions are in FR-075. Exact build/runtime dependencies, SELinux policy and RPM scriptlets remain implementation decisions.

## 9. Maintainability and repository workflow

**DEV-030** Separate business rules from I/O. Core decision functions for event application, inventory reconciliation, ordering, freshness, and authorization should be independently testable.

**DEV-031** Use typed interfaces where useful, clear module boundaries, actionable error messages, bounded logging, and stable serialized schemas with explicit versioning.

**DEV-032** Use configuration for secrets paths, identity/group settings, host enrollment, reporting intervals, timeouts, and persistence locations. Provide approved defaults; do not hard-code deployment-specific paths, hostnames, account names, or credentials. Phase 1 uses explicit, trusted local UTF-8 INI configuration files, separate for server and client, exemplified under config/. Validate unknown/duplicate sections and options, nonempty single-line values, absolute paths, finite positive durations (zero jitter permitted), and timing relationships. Disable interpolation and never echo configuration values in errors. Configuration loading does not create files/directories or perform service actions. Add transport/credential settings, trusted configuration access controls, and further operational limits in the dependent phases.

**DEV-033** Support deterministic startup/restart and safe recovery of interrupted database transactions and stale in-flight communications.

**DEV-034** Maintain the authoritative documentation together: any behavioral change updates `requirements.md`; implementation/runtime decisions update this file; regression scenarios update `regression_testing_requirements.md`; user-facing setup changes update `README.md`. Keep AGENTS.md and development_roadmap.md aligned with the applicable decisions and phase status.

**DEV-035** Use isolated development branches and pull requests; do not push ordinary changes directly to `main`.

**DEV-036** Do not introduce live host logins, account/group changes, privileged OS configuration modifications, remote network calls, production database writes, or system service changes as part of automated tests.

## 10. Implementation gates and approval

Before writing runtime code, confirm and document compatibility of the dependencies required for the relevant phase with the approved deployment Python runtimes in DEV-002. The runtime selection and vendor availability/lifecycle rationale are recorded in the roadmap; actual deployment and OS integration validation remain separate phase gates. The approved architectural choices in this baseline cover the OS source, session/host/user identity, transport, authentication, central group and root policy, storage engine, ordering semantics, timing, removal and packaging. Before implementing each dependent feature, specify its unresolved details identified by OPEN-001 through OPEN-007 and the gates in development_roadmap.md.

Implementation details consistent with approved policy may be selected and documented in focused phase PRs; obtain explicit owner approval for changes to functional/security policy, supported platforms/runtimes, major runtime dependencies or architecture, the PAM bridge, or any relaxation of acceptance gates. Do not infer permission to change requirements from a feasibility problem. No production integration is authorized by the design baseline.
