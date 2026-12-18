# RollCall — Initial Release Development Roadmap

Status: proposed roadmap; foundational documentation merged. Target: first operational release (version TBD).

This roadmap sequences development; it does not supersede [functional requirements](requirements.md), [development requirements](requirements-dev.md), [regression testing requirements](regression_testing_requirements.md), or [agent instructions](AGENTS.md). Recommendations below are not approved architectural decisions until recorded in the appropriate requirements. Maintain phase status and links to implementing PRs here as work progresses.

## Release scope and established decisions

Python 3.9–3.12 on RHEL 8 and 9; host-initiated individual establishment, termination and state-change reports plus recurring complete inventories; OS-authoritative session existence including closing; persistent central inventory and ordering state; no mandatory local inventory persistence; authenticated central authorization with own-read, all-read, and all-write human roles; best-effort bounded login reporting; on-demand queries. No deletion solely because a host is unreachable or data is stale. No session killing, web UI, or high availability is proposed for the first release.

## Phase 0 — Design decisions

Status: pending. Resolve the following before dependent implementation. Perform small feasibility experiments where needed, especially on both target RHEL releases. Record approved decisions in the requirements, not just this roadmap.

| Decision | Proposed starting point | Gate |
|---|---|---|
| Python runtime and dependencies | **Approved:** Python 3.9–3.12 inclusive, aligned with Issues and ProvManager; verify deployment runtime availability, lifecycle and dependencies on both RHEL versions | Phase 1 |
| OS source and event detection | **Approved:** systemd-logind D-Bus, supplemented by PAM lifecycle notifications; verify console, SSH, GDM, XRDP, closing and event coverage on both OS versions; resolve gaps before release | Phase 6 |
| Central storage | **Approved:** SQLite, exclusively accessed by the central service for application operations, default data directory `/var/lib/rollcall/`; transactions, migrations, protected storage and backups; validate concurrency and scale | Phase 2 |
| Service and transport | **Approved:** Python central service, versioned HTTPS REST API with JSON, mandatory TLS validation, bounded requests and structured errors; endpoint schema and authentication remain open | Phase 5; contract before phase 3 |
| Host reporter | Python systemd-managed service, bounded single-flight reporting | Phase 7 |
| User authentication | **Approved for read-only:** trusted enrolled host attests locally established OS user identity for CLI and PAM queries; central identity resolution and authorization; no separate credentials or domain requirement. Canonical user identity is username + numeric UID; delegation mechanics remain open; privileged human writes require repository-host local OS authorization | Phase 4 |
| Host authentication | **Approved:** existing SSH host keys, application-scoped challenge-response over HTTPS, privileged local enrollment on repository host using OS authorization; dedicated application key fallback; external provisioning automation; signing/token details, rotation and conflict handling remain to be specified | Phase 4 |
| Groups and identities | **Approved:** central NSS, configurable rollcall_auditors, rollcall_admins, rollcall_enrollment; username + numeric UID; cumulative permissions, fail closed for elevated lookup; repository-local root implicitly administrative; lookup mechanics open | Phase 4 |
| Host and session keys | **Approved:** centrally assigned internal host ID + Linux boot ID + OS session ID; application-specific machine-ID-derived identifier, authenticated reporting identity, hostname/FQDN and available IP/MAC attributes; no domain requirement; ambiguous identity never permits removal. Enrollment/conflict resolution remains open; canonical user identity is username + numeric UID | Phase 2 |
| Ordering | **Approved:** sequential report IDs scoped to authenticated host/OS instance reporting streams; accept older nonconflicting information, newer authoritative observations win conflicts per session, including complete-inventory absence; durable ordering metadata. Generation/restart fencing and snapshot observation mechanics remain open | Phase 3 |
| Removal | **Approved:** verified termination, newer complete inventory absence, verified reboot, or audited local administrative removal; no age-based fallback in initial release; newer authoritative observation can restore records | Phase 3 |
| PAM integration | **Approved:** PAM session module for host lifecycle change reporting and login display in console, SSH, GDM and XRDP; bridge mechanism, stack placement, OS correlation and graphical delivery remain open | Phase 6/7/9 |
| Login and query UX | CLI with human and JSON output; PAM terminal and graphical display after authentication/session authorization | Phase 8/9 |
| Operational limits | Configurable deadlines, cadence, jitter, queue limits, stale and stuck labels | Phase 5/7/9 |
| Packaging | **Approved:** single SPEC, common/server/client RPMs, RHEL 8/9, systemd, SELinux enforcing, dedicated service identity | Phase 10 |
| Audit and deployment | Administrative/security audit retention, privacy, backup/restore, upgrade and rollback, supported scale and acceptance thresholds | Phase 10/11 |

### Proposed component boundaries

- rollcalld: central authentication, authorization, validation, reconciliation, persistence and query service.
- rollcall-report: local OS session discovery and host-initiated reporting.
- PAM session module (name TBD): lifecycle reporting and bounded best-effort login display; Python helpers may implement the underlying logic. Host reporter retains periodic inventory and OS state observation responsibilities.
- rollcall: ordinary user, auditor and administrator CLI; permissions enforced centrally.

### Data and reconciliation design

Proposed session fields: centrally assigned internal host ID, display hostname, boot ID, session ID, canonical owner identity, username, numeric UID, session type, originating service, remote origin, terminal, graphical display, establishment time, OS state, idle indication and idle-since time, state observation time and last verification time. Derive durations where supported; reports must distinguish multiple sessions on a single host and identify the current login when reliable. Optional OS data must not be fabricated. Distinguish actual transition time from first observation, and OS state from freshness.

Host identification must distinguish live renames and network changes from reboots and clones. Duplicate machine IDs or even duplicate boot IDs are possible; corroborate with authenticated identity and observed attributes, and retain existing sessions when identification is ambiguous. Do not transmit raw machine IDs.

Define a precise report protocol covering complete versus incomplete enumeration, event/snapshot observation ordering, duplicate and replay handling, missed events, concurrent OS changes during enumeration, reporter restart within a boot, authenticated boot transitions and central restart. A stale snapshot must never erase a newer session; an old establishment must never resurrect a terminated session. Do not discard otherwise valid older reports merely because a higher sequence has arrived; apply nonconflicting information per session. Newer authoritative absence from a complete inventory also supersedes older establishment reports. Preserve termination markers and complete-inventory boundaries or equivalent metadata. Periodic complete inventories repair missed events. Persist enough ordering metadata to prevent resurrection even after deletion or restart, without requiring full historical session records.

Define administrator override reason/evidence and audit attribution, and what happens when a later authoritative inventory rediscovers a manually removed session. No fallback deletion policy is authorized yet. Closing remains present; stale or potentially stuck labels never cause removal.

### Proposed configuration defaults (subject to testing and approval)

| Parameter | Candidate |
|---|---|
| Complete inventory interval | 60 seconds |
| Scheduling jitter | 10 seconds |
| Individual changes | Immediate attempt |
| Connection deadline | 2 seconds |
| Total report deadline | 5 seconds |
| Total login notification deadline | 2 seconds |
| Stale verification threshold | 3 minutes |
| Potentially stuck closing threshold | 15 minutes |
| Concurrent outgoing reports per host | 1 |

Bound all retries, work queues and subprocess lifetimes. Define failure behavior and total deadlines rather than relying solely on socket timeouts.

### Proposed interfaces and deployment

CLI candidates: rollcall, rollcall list, rollcall list --user USER, rollcall list --host HOST, rollcall list --all, rollcall hosts, rollcall status, rollcall remove SESSION_KEY. Define filtering, ordering, output fields, exit status, JSON schema, administrative confirmation and globally unambiguous session keys. Display closing and stale verification separately; distinguish unavailable from empty results and disclose incomplete coverage.

Approved persistent data directory: /var/lib/rollcall/. Candidate configuration and runtime paths: /etc/rollcall/ and /run/rollcall/. Journal logging, dedicated unprivileged central account, separate rollcall-server and rollcall-client RPMs. Protect configuration, database, backups and credentials; do not require disabling SELinux. Audit administrative/security actions rather than retaining a full session history.

**Exit gate:** approved design and updated requirements sufficient for dependent implementation; unresolved choices explicitly assigned to later gates. No production integration before security and acceptance gates.

## Implementation phases

Each phase is a focused development task with regression tests, a branch and pull request. Dependencies refer to completed gates, not merely started work. Phases may be split into smaller PRs.

| Phase | Status | Dependencies | Deliverables and acceptance gate |
|---|---|---|---|
| 0. Finalize design | Pending | Foundation documentation | Approved decisions and synchronized requirements; feasibility checks on target platforms |
| 1. Development foundation | Pending | 0 runtime deployment/dependency gate | Python package layout, configuration, logging, versioning, build/dependency setup, pytest fixtures and CI; repeatable build/import/test on supported runtimes |
| 2. Central repository | Pending | 1, identity and storage schema/operational gates | Persistent host/session/ordering model, migrations, atomic transactions, restart recovery; isolated storage tests pass |
| 3. Reconciliation engine | Pending | 2, protocol and removal gates | Pure/testable event and inventory reconciliation, complete-empty distinction, closing retention, ordering, replay, boot transition and concurrency tests; no network required |
| 4. Authentication and authorization | Pending | 1, identity gate; 2–3 for integration | Central identity adapters and policy enforcement, all human roles and host-scoped reporting; negative and cross-host tests pass |
| 5. Central service | Pending | 3, 4, transport gate | Authenticated versioned API, input validation, deadlines, concurrency, diagnostics; simulated clients can report/query safely |
| 6. Local OS session discovery | Pending | 1, OS source gate | systemd-logind D-Bus adapter and event/property observation; verify console, SSH, GDM, closing and failure semantics on RHEL 8/9 |
| 7. Host reporting service | Pending | 5, 6 | Startup, PAM lifecycle notification intake, OS state changes, periodic full inventories, bounded retries and restart recovery; multi-host simulated outage tests pass |
| 8. Command-line utility | Pending | 5, UX gate | Own/all queries, filters, host status, administrative removal, human/JSON output; authorization and unavailable/empty distinctions verified |
| 9. Login integration | Pending | 7, 8, login identity/UX gate | PAM session module open/close lifecycle reporting and graphical/terminal display for console, SSH, GDM and XRDP; successful authentication unaffected by service failures or slow networks; failed authentication does not disclose data |
| 10. Packaging and deployment | Pending | 7–9, deployment gate | RPMs, systemd, PAM service configuration and rollback, permissions, SELinux, install/upgrade/uninstall, backup/restore and rollback instructions; clean test installs on both platforms |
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

## Initial release acceptance checklist

- [ ] All required functional and regression requirements implemented and traced to passing tests.
- [ ] Actual RHEL 8 and 9 console, SSH, GDM and XRDP coverage validated, including closing sessions.
- [ ] Multiple users/hosts, all access roles, forged identities, cross-host reports and unauthorized queries tested.
- [ ] Lost, duplicated, delayed, incomplete and reordered reports, reporter/central restart, host reboot and network interruption tested.
- [ ] Persistent records and ordering survive restart; stale sessions remain visible; valid complete empty inventory reconciles correctly.
- [ ] Login/logout availability and bounded failure behavior measured; no unbounded process/queue growth.
- [ ] Deployment, SELinux enforcing, permissions, credential handling, backup/restore, upgrade and rollback verified.
- [ ] Operational limits and supported scale documented and tested.
- [ ] Security review completed; no unresolved release-blocking defects; release notes and version approved.

## Progress tracking

Foundational documentation: merged in [PR #1](https://github.com/dkrnet/RollCall/pull/1). Protected default branch established. No implementation phase has been completed. Update the phase table with In progress / Blocked / Complete and supporting PR/test evidence as development proceeds.

Privileged human session mutations and enrollment operations require authorized local execution on the repository host; remote SSH login to that host is permitted. Session administration and enrollment administration are separate privileges. Remote host reporting remains scoped to its enrolled host.

**Approved user identity:** exact OS-established username and numeric UID pair, independent of host/domain membership. Matching pairs intentionally identify the same user even for independently managed accounts. Different username or UID identifies a different user. Central elevated group lookup must match both components.

**Approved group authorization:** repository-host NSS primary and supplementary membership, configurable defaults rollcall_auditors, rollcall_admins and rollcall_enrollment; cumulative privileges, independent enrollment/session administration, matching username/UID, fail closed for elevated access. Repository-local root implicitly holds all administrative privileges; lookup/cache implementation remains open.

**Approved root policy:** repository-local root implicitly holds all administrative privileges; participating-host root receives no implicit network-wide elevation. Distinguish kernel-verified local UID 0 from remote attestation. Group lookup/cache mechanics remain open.

**Approved removal policy:** verified OS termination, newer complete inventory absence, verified reboot for prior-boot sessions, or authorized repository-local administrative removal. No age-based fallback in initial release. Administrative scopes: individual session, exact username/UID on host, entire host; reason and audit required, bulk confirmation, no OS termination, restoration by newer authoritative observation. Administrative ordering boundary and audit retention remain implementation decisions.

**Approved timing defaults:** Complete inventory interval 60 seconds; inventory jitter ±10 seconds; immediate asynchronous establishment, termination and state-change reporting; connection timeout 2 seconds; total report request timeout 5 seconds; end-to-end PAM display deadline 2 seconds; stale host threshold 3 minutes; prolonged closing threshold 15 minutes; one concurrent outgoing reporting request per host; initial retry delay 5 seconds; maximum retry delay 60 seconds. Use monotonic elapsed deadlines, bounded retry/backoff and pending resources, fresh inventory on recovery, and informational-only staleness/closing thresholds. Exact queue limits, jitter algorithm and service capacity limits remain implementation decisions.

**Approved user-facing presentation:** concise console/SSH and GDM/XRDP notifications, current-login exclusion when reliable, distinct state/idle/freshness, configurable GUI dialog modality off by default without blocking PAM or desktop initialization; conventional rollcall CLI with combinable filters, verbose/JSON, hosts/status/help/version, separate rollcall-admin. Exact GUI toolkit, delivery, configuration key and CLI schema remain implementation decisions.

**Approved deployment and packaging:** Use a single SPEC file at packaging/rollcall.spec to build rollcall-common, rollcall-server and rollcall-client from the same source and version/release. Server and client require the matching common package, not each other. Support RHEL 8/9 and approved Python 3.9–3.12 compatibility, SELinux enforcing, systemd and journald. Default paths: /etc/rollcall/server.conf, /etc/rollcall/client.conf, /var/lib/rollcall/, /run/rollcall/, /usr/bin/rollcall, /usr/sbin/rollcall-admin, /usr/libexec/rollcall/, /usr/share/doc/rollcall/. Services: rollcall-server.service and rollcall-client.service. Server runs as dedicated unprivileged rollcall account; client uses minimum required privileges. Preserve configuration/data on upgrades and support versioned schema migrations. Provide sample console/SSH/GDM/XRDP PAM configurations; installation must not automatically modify PAM, enroll hosts or modify firewall rules. Document installation, enrollment, configuration, backup, recovery and troubleshooting. Initial release excludes HA clustering, web UI, built-in provisioning, non-RHEL platforms, historical analytics and remote OS session termination. Implement in Phase 10; exact build dependencies, SELinux policy, runtime selection and RPM scriptlets remain implementation decisions. Conduct a requirements consistency review before Phase 1.
