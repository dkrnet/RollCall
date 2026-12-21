# RollCall Regression Testing Requirements

**Status:** consolidated initial test specification, to be implemented alongside the Python application. This document defines tests of the behavior in `requirements.md`, following development constraints in `requirements-dev.md`. Requirement IDs are stable.

## 1. Framework, scope and isolation

**RT-001** Tests shall be implemented in Python using **pytest** as the primary framework, with dependencies documented when introduced.

**RT-002** Unit and ordinary integration tests shall run on development systems without root privileges, live PAM logins, a working domain controller, real SSH connections, or actual GDM sessions.

**RT-003** Replace OS enumeration, time, identity/group resolution, transport, and persistence dependencies with deterministic fakes/test adapters where needed.

**RT-004** Tests shall use temporary isolated databases and directories; never connect to production hosts, identities, services, or the production session repository.

**RT-005** Each test shall have independent state. Include repeatable fixtures for host identities, operating instances, session IDs, OS session states, report ordering and access roles.

**RT-006** Maintain traceability between functional requirements and tests (in test identifiers, cases, or a requirements-to-tests map). When behavior changes, update tests and requirements together.

## 2. OS semantics, collection and events

**RT-010** Verify an OS-recognized session is included even if `closing`, idle, online, opening, or otherwise not interactively usable.

**RT-011** Verify a session that disappears from a complete authoritative OS snapshot is recognized as terminated in central reconciliation.

**RT-012** Verify creation, termination, and state-change event construction independently; missing a change is repaired by a subsequent complete inventory.

**RT-013** Verify successfully complete **zero-session** inventory is accepted and distinct from failed, partial, timed-out, interrupted, or malformed enumeration.

**RT-014** Verify host snapshots include all appropriate session types and preserve OS state and available session origin/terminal data.

**RT-015** Verify `closing` remains reportable indefinitely until authoritative absence is established; a stuck-session threshold may flag but never delete a record.

**RT-SESSION-001** Verify systemd-logind D-Bus enumeration and event/property observation using deterministic adapters and explicitly authorized RHEL 8/9 integration tests for console, SSH, GDM and XRDP. Test closing, missed signals, incomplete enumeration, missing properties and PAM/OS lifecycle timing. On both RHEL 8 and 9, exercise concurrent sessions for different users, multiple sessions for one user where the login mechanism permits them, and mixed session types for one user on the same host (for example, GDM and SSH). In the target GDM configuration, test concurrent sessions for different users; multiple concurrent GDM sessions for the same user are not required. Test XRDP concurrency according to its configuration. RollCall must report OS-recognized sessions individually, not enforce login concurrency. Where available, compare observed sessions and properties against the existing Bash-based implementation and the authoritative OS source; do not treat the Bash implementation as a replacement for D-Bus and PAM regression testing. Phase 6 tests/test_discovery.py exercises fake source/race/epoch/failure/timeout cases and real typed libsystemd message decoding on a private socketpair, not live logind. Verify optional changes-only watch output suppresses unchanged successful captures but retains initial inventories, events, metadata changes, hints, failures and resynchronization without changing capture/event semantics or anonymization. Verify shortened final signal waits preserve the normal collection allowance where time permits without suppressing real failures. Follow the [live validation checklist](docs/session-discovery-design.md) and record actual results on both target RHEL releases before completing Phase 6. Required standalone coverage was demonstrated; retain opportunistic live complete-empty and intermittent RHEL 8 deadline observations for subsequent host-reporting integration, without weakening completeness or bounded recovery tests.

## 3. Host and session identification

**RT-HOST-001** Verify stable internal host identity and session keys across live hostname/FQDN changes, IP changes and adapter replacement; verify distinct OS instances across authenticated, verified reboots and reused OS session IDs.

**RT-HOST-002** Exercise independently booted clones with duplicate machine IDs, running VM clones with duplicate machine and boot IDs, hostname/IP/MAC reuse, missing network attributes and OS reinstall. Verify conflicting evidence cannot cause automatic removal or cross-host mutation, and existing sessions remain visible pending resolution.

**RT-HOST-003** Verify domain-member and non-domain enrollment scenarios using the approved authentication mechanism; reject spoofed host attributes and unauthorized identity bindings. Verify raw machine ID is not transmitted and persistent identity mappings survive central restart.

## 4. Persistence, reconciliation and ordering

**RT-020** Verify new events add sessions, duplicates do not duplicate records, valid updates change session state, and termination removes only the intended matching session.

**RT-021** Verify full inventory adds missing sessions, updates present sessions, and removes absent sessions **only** within the inventory's authenticated host/instance scope.

**RT-022** Verify incomplete/invalid inventories never delete known sessions, including when represented by an empty list.

**RT-023** Simulate the race: older empty snapshot created, newer session event created, event received first, snapshot received last. Session must remain present.

**RT-024** Simulate the opposite race: termination received before an older establishment event. The old event must not resurrect the session.

**RT-025** Verify replayed report IDs and duplicate snapshots are idempotent. Out-of-order sequences shall apply older nonconflicting per-session observations while preventing rollback, stale resurrection, and conflicts with newer authoritative observations (RT-ORDER-001 through RT-ORDER-003).

**RT-026** Verify same session identifier on two hosts or after a verified reboot does not cross-contaminate sessions.

**RT-027** Verify reports from an unverified/new host instance cannot erase records for another instance; verified instance transition is reconciled according to the approved rule.

**RT-028** Verify transactions are atomic under validation errors, persistence exceptions, and concurrent event/snapshot processing. Phase 3 tests/test_reconciliation.py covers RT-020–029 and RT-ORDER-001–003 with normalized trusted caller fixtures, all permutations of a small event/snapshot history, replay/receipt limits, unknown/ambiguous boot, injected audit failures, current-boot reporting status and concurrent SQLite transactions. The real authentication, proof and OS observation capture are not exercised.

**RT-029** Verify previously committed central inventory and ordering state survive central service restart and persistent-store reopen.

**RT-STORAGE-001** Exercise the actual SQLite persistence adapter using isolated temporary directories. Verify schema initialization/migration, transaction atomicity, concurrent requests, restart recovery, backup/restore and preservation of session and ordering metadata. Phase 2 tests in tests/test_storage.py exercise schema v0→v1, migration rollback, rejection of foreign/newer databases, write-lock contention, atomic rollback/savepoints, reopen, checked backup/restore, independent host/boot/session keys, exact owner matching, and durable absence/boundary/report markers. Phase 3 tests schema v1→v2 rollback, backup/restore and preservation of prior state, including replay ledger, generation, audit and per-instance status, and tests actual reconciliation transactions with concurrent event/snapshot processing. Future schema upgrades, capacity and real service concurrency require additional tests.

**RT-STORAGE-002** Verify the default persistent directory is `/var/lib/rollcall/`, configuration overrides work, deployment permissions protect database and auxiliary files, and application clients/reporters cannot directly access the central database. Ordinary tests shall not create or modify the production directory. Phase 2 tests assert the default path without opening it, use isolated directories, and reject insecure file/directory modes, symbolic links and hard links. Real service identity, SELinux, sidecar and client-access isolation remain deployment/integration requirements.

**RT-ORDER-001** Deliver establishment, state and termination reports in differing orders across multiple sessions. Verify older nonconflicting observations are applied and conflicting observations resolve to newer authoritative information. Verify duplicate delivery is idempotent.

**RT-ORDER-002** Verify a newer complete inventory suppresses delayed establishment of an absent session, including previously unknown sessions; an older complete inventory cannot erase a newer establishment. Incomplete inventories cannot establish absence. Verify ordering and absence/termination metadata survive central restart.

**RT-ORDER-003** Exercise reporter restart, sequence reset, generation fencing, concurrent snapshot observation and delayed prior-boot reports. Verify ambiguous ordering cannot authorize removal and no stale report resurrects terminated sessions.

## 5. Network protocol, authentication and role-based access

**RT-API-001** Verify versioned JSON requests/responses for host reporting and read-only queries, structured errors, schema validation, request limits, authorization, certificate and hostname validation, rejection of plaintext, bounded deadlines, and safe retry/idempotency behavior using isolated test services. Verify unavailable results are distinct from empty results and retries preserve report ordering. Verify no remote human mutation/enrollment endpoints grant write access. Phase 5 tests strict v1 schemas, real isolated TLS trust/hostname rejection, framed Unix transport, network/local route separation, kernel proxy peer identity, replay/duplicate report recovery, body bounds and slow responses. Actual RHEL Apache/mod_wsgi/socket activation/SELinux integration remains a Phase 10/11 gate.

**RT-030** Verify anonymous access to all protected query and mutation endpoints is denied; unauthenticated authentication-exchange initiation shall not disclose session information or authorize changes.

**RT-031** Verify Standard users read their own sessions only, including attempts to request another user's ID directly or through bulk filters.

**RT-032** Verify a user with only Auditor elevation reads all sessions but cannot add, update, remove or submit inventories. Test independent cumulative privileges separately.

**RT-033** Verify Administrator users can read all sessions and perform appropriately attributable authorized changes only through the protected local service interface on the repository host.

**RT-034** Verify Reporter identities can mutate only their assigned authenticated host records, not other hosts or administrative overrides.

**RT-035** Verify hostile client-supplied usernames, group memberships, or host identifiers cannot substitute for server-established identity.

**RT-036** Verify role/group changes, missing membership, identity-provider failure, and authentication expiry do not permit unintended privilege.

**RT-037** Verify unauthorized bulk reconciliation is rejected **before** any record is modified.

**RT-ENROLL-001** Verify authorized local enrollment and noninteractive automation, denial of unauthorized local/remote enrollment, trusted key registration, challenge freshness and replay resistance, application signature separation, wrong-key rejection, dedicated application-key fallback, key rotation/revocation, scoped token behavior if used, and no private key disclosure or weakened permissions. Exercise standalone and domain hosts and supported FIPS algorithms. Phase 4 tests/test_authentication.py exercises real ephemeral RSA/ECDSA/Ed25519 key signatures, supported algorithm policy (not certified FIPS mode), domain and body binding, malformed/wrong keys, key file permissions, bounded/expired challenges, replay, local credential-role policies, rotation/revocation, authority revisions and failed audit rollback. Real vendor RPMs, FIPS, deployed HTTPS and automation remain integration tests.

**RT-ENROLL-002** Verify enrollment operations use protected central service access, audit attribution, stable host IDs across authorized key rotation, and no session removal merely from disablement/revocation or duplicated key conflicts. Use isolated keys, identities and service fixtures; do not change production SSH/sudo configuration. Phase 4 verifies changed boot identity holds, duplicate identity refusal, local independent exact-instance approval and expiry, contradictory claims, generation fencing and atomic approved reboot; verifies schema v2→v3 rollback and preserved credentials/holds/audit via isolated backup. Actual external trusted verification is an operator/provisioning responsibility; no production changes in tests.

**RT-ENROLL-003** Verify the separately invoked RPM-installed client setup command provides feature parity with the source-test enrollment workflow on RHEL 8 and 9, against both repository versions. Normal setup shall require only repository hostname/optional port, one authorized repository administrator account and applicable SSH/sudo/first-use verification prompts, with no separate CA/hash/key transfer. Cover verified SSH CA retrieval, pinning and mismatch refusal, direct enrollment, sudo and explicitly selected batch authentication, compatible host key or dedicated fallback, public-key-only transfer, protected UUID/configuration persistence, reporter startup, repeatable resume, decline/failure and uncertain-result recovery without duplicate writes, and documented manual fallback. Verify no passwords/private keys are persisted or transmitted by the utility, no remote privileged API or client rollcall-admin is introduced, and RPM installation/upgrade itself never attempts enrollment or prompts for enrollment information. Use isolated fixtures in CI and controlled live cross-version package deployment for acceptance.

**RT-USERAUTH-001** Verify transparent read-only CLI and PAM authentication using trusted local identity, authenticated host binding and central authorization. Reject forged username/UID/group claims, unprivileged impersonation, replay, unauthenticated hosts and missing or ambiguous username/UID identity mappings. Verify read-only attestation cannot authorize administrative writes through remote host attestation. Exercise standalone and domain environments using isolated fixtures. Phase 4 covers signed identity/filter tampering, exact own-read across hosts, uncached NSS elevation failure and local SO_PEERCRED on isolated socketpairs. Phase 8 tests/test_cli.py verifies actual isolated Unix peer UID binding, forged identity/operation rejection before signing, mismatch rejection, bounded slots, signed view/filter integrity and own/all host projections. Installed RHEL local listener and PAM attestation delivery remain dependent tests.

**RT-USERID-001** Verify same username/UID pairs across hosts (including local/domain combinations) share own-session access; same username with different UID and same UID with different username do not. Verify missing identity fails closed, account rename/UID change does not reassign existing records, and elevated central group lookup requires matching username and UID.

**RT-GROUP-001** Verify default and configured group names, primary and supplementary membership, cumulative permissions, independent enrollment/session administration (enrollment-only does not confer all-session read), username/UID match, lookup failure, unknown repository account, forged client group claims, and remote privileged mutation denial even for members of administrative groups. Verify a valid attested ordinary user retains own-read access when there is no matching repository-host account or group lookup fails. Use isolated NSS fixtures.

**RT-ROOT-001** Verify repository-local root can exercise all administrative roles without group membership, remote root receives no implicit elevated read or write privileges, explicitly authorized remote root can read according to ordinary group policy, remote root cannot perform human mutations, and local root mutations remain audited and service-mediated. Use isolated credential fixtures.

**RT-ADMIN-001** Verify authorized local session administration and separately authorized enrollment administration, including SSH/sudo-equivalent test identities. Reject unauthorized local callers and all remote human mutation attempts, including attested administrator/root identities. Verify scoped host reporting remains functional and privileged local operations are audited and mediated by the central service.

## 6. Administration, removal, auditing and privacy

**RT-050** Verify allowed manual removals preserve administrative attribution, mandatory reason, timestamp and affected session identifiers and do not falsely assert OS verification.

**RT-051** Verify there is no initial-release fallback or age-based removal mechanism or configuration beyond the explicit removal conditions in FR-REMOVE-001; test positive and negative cases in RT-REMOVE-001 and RT-REMOVE-002.

**RT-052** Verify operational diagnostics show zero sessions vs missing reporting as distinct states.

**RT-053** Verify sensitive origin/user/host information is not disclosed to unauthenticated or insufficiently privileged users.

**RT-054** Verify malformed report inputs, excessive payloads, injection strings, malicious state values and untrusted IDs are rejected without code execution, query injection or partial mutation.

**RT-055** Verify protected logs and response messages redact credentials and unnecessary sensitive details. Verify the standalone discovery diagnostic automatically anonymizes by default usernames, UIDs, session identifiers, IPv4/IPv6 addresses, hostnames, terminals, displays, seats, leaders, timestamps and unknown category strings; preserve recognized categories, unknown/null semantics, separate username/UID relationships, event correlation across a watch invocation, and reset aliases on a new invocation. Verify alias exhaustion fails closed without printing raw data, detailed output remains root-only, and internal authoritative observations are unchanged. Verify optional human-readable tables in aggregate, detailed and changes-only watch modes use the same anonymized aliases and recognized categories, clearly distinguish successful zero sessions from incomplete results, preserve signals and verified termination, and retain the detail privilege check and exit status. Verify the detailed table uses loginctl's SESSION, UID, USER, SEAT, TTY leading columns and native enumeration order; reordering alone must not cause an inconsistent capture or session event. Verify explicit --no-anonymize is root-only even without --details, emits a sensitive-output warning and per-record privacy marker, exposes exact permitted diagnostic values in JSON and table output, escapes unsafe/non-ASCII table characters, preserves event correlation and failures, never leaks source epochs, and does not disable anonymization in later default invocations.

**RT-REMOVE-001** Verify verified termination, newer complete inventory absence, verified reboot and authorized administrative removal; retain records on incomplete inventory, unverified logout, closing, age, unreachable/silent hosts, revoked enrollment and identity conflict. Verify no age-based deletion configuration in initial release.

**RT-REMOVE-002** Verify individual, exact user/host and whole-host administrative removal scopes, required reason and explicit bulk confirmation (including noninteractive confirmation), timestamp, affected IDs, audit attribution and atomicity, remote/unauthorized denial, no OS termination, restoration on newer authoritative observation, and rejection of delayed/replayed older observations. Use isolated fixtures. Phase 3 tests the internal removal engine using a trusted administrator context, exact owner/host/single-key scopes, confirmation and mandatory reason, audit persistence/rollback, generation fencing and fresh restoration. Actual kernel-local privilege verification, remote endpoint denial and CLI confirmation are later integration tests.

## 7. Best-effort behavior and failures

**RT-040** Verify central-service or transport unavailability does not prevent or materially delay an otherwise successful login.

**RT-041** Verify a failed login-time session query does not claim "no sessions" and does not hang beyond configured limits.

**RT-042** Verify dropped establishment, termination, and state-change reports are eventually corrected by a later complete snapshot.

**RT-043** Verify host unreachability, absent reports, expired verification age, partial snapshots, and service restart do **not** delete known sessions without an approved removal condition.

**RT-044** Verify bounded timeouts, retry limits, worker concurrency and queue capacity under network hangs and repeated failures.

**RT-045** Verify communication restoration and new complete inventory recover without stale reports rolling back newer state.

**RT-046** Verify session listing shows stale/unknown verification distinctly from reported OS state, including a stale `closing` session.

**RT-047** Verify success-empty and error-unavailable responses remain distinguishable to clients.

**RT-TIME-001** Verify configurable defaults and elapsed-time bounds, including slow/trickling responses, authentication, IPC, retries, unavailable local service and repository, login success and no logout network wait. Verify immediate asynchronous reporting, single-flight reporting, bounded retry/backoff and pending resources, fresh inventory on recovery, and no deletion due to stale/prolonged closing thresholds. Use controlled clocks and isolated fault fixtures. Phase 5 verifies monotonic trickling frame cutoff, supervised HTTPS total deadline, finite worker saturation/independent local slots and bounded NSS failure. Phase 7 tests/test_reporter.py exercises deterministic capture/sequence order, coalesced hints, closing and complete empty, incomplete and changed-source captures, event overflow, proactive renewal, retry growth and maximum, stop and total batch deadline; a two-host signed API fixture checks isolation during outage and recovery from lost acknowledgements after commit. Verify actual vendor deployment, OS resource supervision, live RHEL 8 collection deadlines under session activity and PAM deadlines in dependent integration.

## 8. PAM integration and user-facing presentation

**RT-PAM-001** Test open_session and close_session handling, identity correlation, repeated/missing callbacks, callbacks before OS session creation or before final removal, and closing-state retention. Verify no duplicate or premature removal and eventual inventory reconciliation. Phase 9 lifecycle tests/test_pam_hint.py covers exact native open/close callback behavior with mocked syscalls, nonblocking flags, invalid configuration, nonroot sender, absent/full IPC, strict datagram framing and kernel credential checks, ancillary FD rejection/closure, private socket lifecycle and no adoption of unknown paths; test_reporter.py verifies a received close hint cannot remove a still-closing session. Compile the module against genuine Linux-PAM headers in CI and target RHEL build environments. Named datagram tests may skip only when an execution sandbox prohibits socket creation; live PAM acceptance remains required.

**RT-PAM-002** In explicitly authorized isolated RHEL 8 and 9 integration environments, validate PAM configuration and actual user-visible login display for console, SSH, GDM and XRDP. Verify correct user authorization, terminal and graphical delivery, failure/unavailable messaging, and no disclosure on failed authentication.

**RT-PAM-003** Verify bounded reporting and display under unavailable helpers, central service/network failures and slow or unavailable graphical delivery. Confirm login/logout remain functional, no orphaned work accumulates, and configuration rollback restores original PAM stacks. Ordinary CI shall use mocks and shall not modify live PAM configuration. Test installer opt-in and role restrictions, service allowlist and absent/unsupported services, optional stack entries, idempotent activation/rollback, exact original backup, preservation of later edits, refusal of unowned or modified PAM entries, and refusal to remove a referenced module. Verify the opt-in SELinux test CIL grants only the selected sshd_t and xdm_t domain socket-file write to the dedicated PAM socket type and observed datagram sendto toward unconfined_service_t (documented isolated-test-only, not production policy), the two exact file contexts, repeatable installation and conflicting module rejection, label verification before stack activation, automatic bounded relabeling of newly bound private sockets on reporter restart, best-effort startup failure, non-PAM unit omission, and exact test module/context cleanup including the manual version. Live RHEL tests must independently verify module and fapolicyd/SELinux compatibility, actual notice delivery, restart and rollback.

**RT-SESSION-002** Verify multiple sessions for one user on one host remain individually identifiable in login and CLI output using available session ID, establishment time, service, remote origin, terminal/display, state and idle information. Exercise forgotten/long-lived sessions, unknown fields, stale verification and reliable current-session correlation. Verify idle and closing never cause deletion.

**RT-UI-001** Verify console/SSH and GDM/XRDP notifications, reliable current-session exclusion, closing-session inclusion and unverified visibility, separate state/idle/freshness in detailed output, unavailable information handling, default nonmodal and configured modal graphical behavior, and no PAM or desktop initialization blocking, including when the desktop is not ready or acknowledgment is delayed. Verify compact table default even at narrow widths, omission of UID and OS state from default CLI and login tables while retaining both in verbose and JSON CLI output, adaptive origin omission on terminal displays with short headers, full header/row/spacing width calculation, exact-fit inclusion and over-width omission, actual claimant PTY sizing and fallback, invalid width rejection without token consumption, unchanged graphical/verbose/JSON origin visibility, bounded login table and truncation, no success greeting and a compact coverage/data-as-of line fitting 80 columns for all own-scope coverage states, explicit verbose details, canonical NSS alias round-trip, fixed non-PII failure categories and no cross-account token redemption. Verify CLI filters individually and combined, authorization, JSON, verbose, help/version, narrow terminal and color-free/noninteractive behavior, and separate privileged local administration. Phase 8 tests/test_cli.py covers CLI parsing, combined filters, legacy signed query compatibility, JSON failures, narrow escaped output, recent zero versus unknown/stale/incomplete host, protected local roles, explicit bulk confirmation, public-key-only enrollment, default and explicit audit reasons for routine enrollment, required explicit reason for duplicate-machine enrollment and other administrative mutations, independent boot approval confirmation and unknown-outcome writes. Phase 9 test_pam_notice.py verifies root-only binary login requests, fixed own scope, name mismatch refusal, bounded native IPC with verified root peer, PAM_SILENT, opaque token handoff, exact UID/name redemption, expiry, capacity, single use, query-unavailable and terminal-only safe output. Verify terminal profile/PAM environment propagation and noninteractive SSH/SCP/SFTP silence on actual RHEL before enabling by default. Graphical candidate tests cover separate bounded asynchronous claim timing (including the original terminal frame/claim limits, acceptance-relative deadline and unchanged identity checks), fixed non-PII launcher/claim and worker-failure diagnostics, absent token, claim deadline/rejection, unsuccessful dialog initialization, successful dialog completion, and GDM/XRDP native service routing and greeter exclusion, graphical/terminal channel isolation, matching session ID/start/epoch, mismatched or absent correlation, configurable modality, bounded user worker, no text in argv, malformed response rejection and ordinary nonmodal GTK loop. Validate actual graphical visibility and correct session-local token propagation independently on each RHEL desktop, including when a shared user manager is active; a missed dialog remains an integration failure. Deployed RHEL validation remains outstanding.

## 9. Packaging and deployment

**RT-PKG-001** Verify a single SPEC builds the three RPMs, exact matching common dependencies, independent server/client and combined installation, RHEL 8/9 compatibility (RHEL 8.10/Python 3.12 and RHEL 9/Python 3.9), correct conditional Python dependencies and version-specific interpreter invocation without changes to the system Python default, package contents and approved service/path names, systemd service behavior, SELinux enforcing, dedicated unprivileged server account and least-privilege permissions, upgrade preservation and migrations, and no automatic PAM, enrollment or firewall modifications. Verify documented installation and recovery in isolated environments. The temporary Phase 8 source installer has separate unprivileged guards in tests/test_test_installer.py: shell syntax, validated role/DNS/IP/UUID, pre-existing path refusal, identical-file resume and changed-file refusal, no-marker refusal, owned test artifact archival with no RPM removal, failure propagation, manual enrollment pause and copyable command, operator-confirmed local enrollment and SSH administrator enrollment with verified SSH host key policy, interactive PTY/prompt relay without consuming SSH stdin or persisting authentication transcripts, explicit batch mode, direct and sudo authorization, public-key-only transfer, structured result parsing with CRLF and duplicate-result refusal, manual command only on decline/failure, UUID persistence and resume without unconfirmed repeated writes, failed/uncertain enrollment recovery and explicitly verified retry, parseable generated configurations and distinct proxy/local socket groups; configurable HTTPS port, saved audience/legacy compatibility, explicit existing-Apache opt-in, listener collision refusal, read-only SELinux port checks, server port menu intersection of authorized policy and unused listeners (ranges, preference for 8443, nonstandard fallback, no available port, failed queries), client-local policy independence, standalone conf/ Apache configuration outside the standard conf.d include glob with explicit distribution MIME table, WSGI working directory for the home-less proxy account, and matching dedicated service paths, refusal to adopt old/unowned Apache configuration on install, automatic cleanup of original conf/, guarded conf.d/, and current standalone conf/ Apache layouts while preserving files outside their reserved scope, explicit server runtime directory creation/labeling and retention, bounded server HTTPS readiness retries (transient connection and gateway failures, immediate success, deadline/per-request cap, immediate certificate and invalid-response refusal, unchanged client single-attempt probe), and no package transaction while existing Apache is active; active fapolicyd detection and exact path/size/hash trust registration for only installed Python modules, the role-appropriate wrappers and server WSGI entry point before startup, server/combined-only rollcall-admin installation and trust registration, safe legacy client launcher removal and exact trust manifest migration (including interrupted migration and changed-file refusal), inactive no-op, repeatable registration, refusal to adopt pre-existing trust files, removal and database refresh for only unchanged installer-owned trust, legacy RollCall-only trust file archival and active database refresh (including resume), preservation of mixed site trust and modified installer-owned files, exact legacy SELinux module name/priority removal and matching all-files test context cleanup while retaining unrelated or differing policy, no fapolicyd rule or service changes; verified SSH public CA retrieval with bounded transfer, no sudo for CA retrieval, manual/hash verification fallback and pinned CA reuse/change rejection, streamlined client endpoint arguments and DNS resolution, one account for CA and direct enrollment, compatible existing SSH key or dedicated fallback, bounded shared SSH connection. Verify real SSH connection reuse, CA validation and streamlined deployment on RHEL 8/9. Validate the generated trust file and nonroot import on real RHEL with active fapolicyd. Live isolated coexistence must verify the existing site and service remain unaffected by install, restart and uninstall. Live target execution remains required; this utility does not replace the RPM acceptance gate.

## 10. CI and acceptance

**RT-060** The project provides a repeatable command for fast, unprivileged Python tests (`python -m pytest -q` after installing the test extra in an isolated supported Python virtual environment), documented in README.md. Phase 1 tests verify package version, Python 3.9 syntax and source license headers, independent configuration defaults, overrides, invalid inputs, and explicit logging configuration. They do not establish that the corresponding runtime reporting, authorization or timing functionality is implemented.

**RT-061** Tests shall run against Python 3.9, 3.10, 3.11 and 3.12 and, where feasible, RHEL 8/9 environments or suitable CI images. Validate the production runtime combinations specifically on RHEL 8.10 with Red Hat Python 3.12 and RHEL 9 with Red Hat Python 3.9; the source compatibility matrix is not a requirement to install every version on each RHEL release.

**RT-062** All mandatory regression tests shall pass before merging implementation changes. No tests may be weakened merely to match a failing implementation.

**RT-063** Separately marked privileged host integration tests may exercise real OS session sources and login integration in a controlled non-production environment; these shall never run implicitly in ordinary CI. The host_integration marker is excluded by default from the pytest configuration; overriding it requires an explicitly authorized isolated environment.

**RT-064** Every fixed security, ordering, or session-deletion defect shall add a regression case showing the failed scenario and corrected behavior.

**RT-065** CI uses the four-version Python matrix for ordinary test/build/import checks. Add isolated target-platform jobs when implementation and access permit. Do not claim passing tests that have not been run.

## 11. Functional requirements traceability

This is a topic-level planning crosswalk between the functional baseline and regression requirements, not evidence of executed tests. Individual test cases must trace the specific requirements they exercise (RT-006). Development-only constraints and out-of-scope features also require source/configuration/packaging review where an executable test is not applicable. OPEN IDs are decision-register entries, not test cases.

| Topic | Functional requirements | Regression requirements |
| --- | --- | --- |
| OS scope/existence, state and coverage | `FR-001`, `FR-002`, `FR-003`, `FR-004`, `FR-005`, `FR-006`, `FR-043`, `FR-044` | `RT-010`, `RT-011`, `RT-013`, `RT-014`, `RT-015`, `RT-SESSION-001`, `RT-046`, `RT-REMOVE-001` |
| Scope exclusions | `FR-075` | `RT-REMOVE-002`, `RT-PKG-001` |
| Host collection and recovery | `FR-010`, `FR-011`, `FR-012`, `FR-013`, `FR-014`, `FR-015`, `FR-016`, `FR-017`, `FR-018` | `RT-012`, `RT-013`, `RT-014`, `RT-021`, `RT-022`, `RT-034`, `RT-042`, `RT-044`, `RT-045`, `RT-ORDER-001`, `RT-TIME-001` |
| Persistent central inventory, ordered reconciliation and removal | `FR-020`, `FR-021`, `FR-022`, `FR-023`, `FR-024`, `FR-025`, `FR-026`, `FR-027`, `FR-028`, `FR-029`, `FR-030`, `FR-031`, `FR-032`, `FR-REMOVE-001`, `FR-REMOVE-002` | `RT-020`, `RT-021`, `RT-022`, `RT-023`, `RT-024`, `RT-025`, `RT-026`, `RT-027`, `RT-028`, `RT-029`, `RT-STORAGE-001`, `RT-STORAGE-002`, `RT-ORDER-001`, `RT-ORDER-002`, `RT-ORDER-003`, `RT-043`, `RT-050`, `RT-051`, `RT-052`, `RT-REMOVE-001`, `RT-REMOVE-002` |
| Host, user and session identity and presentation data | `FR-040`, `FR-HOST-001`, `FR-HOST-002`, `FR-HOST-003`, `FR-USERID-001`, `FR-041`, `FR-042`, `FR-SESSION-001` | `RT-HOST-001`, `RT-HOST-002`, `RT-HOST-003`, `RT-USERID-001`, `RT-026`, `RT-SESSION-001`, `RT-SESSION-002`, `RT-046`, `RT-UI-001` |
| Host enrollment and authentication | `FR-ENROLL-001`, `FR-ENROLL-002`, `FR-ENROLL-003`, `FR-ENROLL-004` | `RT-API-001`, `RT-ENROLL-001`, `RT-ENROLL-002`, `RT-ENROLL-003`, `RT-HOST-003`, `RT-ADMIN-001` |
| User authentication and central authorization | `FR-050`, `FR-051`, `FR-052`, `FR-053`, `FR-054`, `FR-055`, `FR-056`, `FR-057`, `FR-USERAUTH-001`, `FR-USERAUTH-002`, `FR-GROUP-001`, `FR-ROOT-001`, `FR-ADMIN-001`, `FR-ADMIN-002` | `RT-030`, `RT-031`, `RT-032`, `RT-033`, `RT-034`, `RT-035`, `RT-036`, `RT-037`, `RT-USERAUTH-001`, `RT-USERID-001`, `RT-GROUP-001`, `RT-ROOT-001`, `RT-ADMIN-001`, `RT-053`, `RT-REMOVE-002` |
| Login and interactive queries | `FR-PAM-001`, `FR-PAM-002`, `FR-PAM-003`, `FR-PAM-004`, `FR-060`, `FR-061`, `FR-062`, `FR-063`, `FR-064`, `FR-UI-001`, `FR-UI-002` | `RT-PAM-001`, `RT-PAM-002`, `RT-PAM-003`, `RT-SESSION-002`, `RT-040`, `RT-041`, `RT-046`, `RT-047`, `RT-TIME-001`, `RT-UI-001` |
| Robustness and operations | `FR-070`, `FR-071`, `FR-072`, `FR-073`, `FR-074`, `FR-TIME-001` | `RT-028`, `RT-029`, `RT-042`, `RT-043`, `RT-044`, `RT-045`, `RT-052`, `RT-054`, `RT-055`, `RT-API-001`, `RT-TIME-001` |
| Deployment | `FR-PKG-001` | `RT-PKG-001`, `RT-STORAGE-002`, `RT-PAM-003` |
