# RollCall Regression Testing Requirements

**Status:** initial test specification, to be implemented alongside the Python application. This document defines tests of the behavior in `requirements.md`, following development constraints in `requirements-dev.md`.

## 1. Framework, scope, and isolation

**RT-001** Tests shall be implemented in Python using **pytest** as the primary framework, with dependencies documented when introduced.

**RT-002** Unit and ordinary integration tests shall run on development systems without root privileges, live PAM logins, a working domain controller, real SSH connections, or actual GDM sessions.

**RT-003** Replace OS enumeration, time, identity/group resolution, transport, and persistence dependencies with deterministic fakes/test adapters where needed.

**RT-004** Tests shall use temporary isolated databases and directories; never connect to production hosts, identities, services, or the production session repository.

**RT-005** Each test shall have independent state. Include repeatable fixtures for host identities, operating instances, session IDs, OS session states, report ordering and access roles.

**RT-006** Maintain traceability between functional requirements and tests (in test identifiers, cases, or a requirements-to-tests map). When behavior changes, update tests and requirements together.

## 2. OS semantics, collection, and events

**RT-010** Verify an OS-recognized session is included even if `closing`, idle, online, opening, or otherwise not interactively usable.

**RT-011** Verify a session that disappears from a complete authoritative OS snapshot is recognized as terminated in central reconciliation.

**RT-012** Verify creation, termination, and state-change event construction independently; missing a change is repaired by a subsequent complete inventory.

**RT-013** Verify successfully complete **zero-session** inventory is accepted and distinct from failed, partial, timed-out, interrupted, or malformed enumeration.

**RT-014** Verify host snapshots include all appropriate session types and preserve OS state and available session origin/terminal data.

**RT-015** Verify `closing` remains reportable indefinitely until authoritative absence is established; a stuck-session threshold may flag but never delete a record.

## 3. Reconciliation and ordering

**RT-020** Verify new events add sessions, duplicates do not duplicate records, valid updates change session state, and termination removes only the intended matching session.

**RT-021** Verify full inventory adds missing sessions, updates present sessions, and removes absent sessions **only** within the inventory's authenticated host/instance scope.

**RT-022** Verify incomplete/invalid inventories never delete known sessions, including when represented by an empty list.

**RT-023** Simulate the race: older empty snapshot created, newer session event created, event received first, snapshot received last. Session must remain present.

**RT-024** Simulate the opposite race: termination received before an older establishment event. The old event must not resurrect the session.

**RT-025** Verify replayed report IDs, out-of-order sequences, and duplicate snapshots are safely rejected/ignored.

**RT-026** Verify same session identifier on two hosts or after a verified reboot does not cross-contaminate sessions.

**RT-027** Verify reports from an unverified/new host instance cannot erase records for another instance; verified instance transition is reconciled according to the approved rule.

**RT-028** Verify transactions are atomic under validation errors, persistence exceptions, and concurrent event/snapshot processing.

**RT-029** Verify previously committed central inventory and ordering state survive central service restart and persistent-store reopen.

## 4. Authentication and role-based access

**RT-030** Verify anonymous access to all query and mutation endpoints is denied.

**RT-031** Verify Standard users read their own sessions only, including attempts to request another user's ID directly or through bulk filters.

**RT-032** Verify Auditor users read all sessions but cannot add, update, remove, or submit inventories.

**RT-033** Verify Administrator users can read and perform appropriately attributable authorized changes.

**RT-034** Verify Reporter identities can mutate only their assigned host(s), not other hosts or administrative overrides.

**RT-035** Verify hostile client-supplied usernames, group memberships, or host identifiers cannot substitute for server-established identity.

**RT-036** Verify role/group changes, missing membership, identity-provider failure, and authentication expiry do not permit unintended privilege.

**RT-037** Verify unauthorized bulk reconciliation is rejected **before** any record is modified.

## 5. Best-effort behavior and failures

**RT-040** Verify central-service or transport unavailability does not prevent or materially delay an otherwise successful login.

**RT-041** Verify a failed login-time session query does not claim "no sessions" and does not hang beyond configured limits.

**RT-042** Verify dropped establishment, termination, and state-change reports are eventually corrected by a later complete snapshot.

**RT-043** Verify host unreachability, absent reports, expired verification age, partial snapshots, and service restart do **not** delete known sessions without an approved removal condition.

**RT-044** Verify bounded timeouts, retry limits, worker concurrency and queue capacity under network hangs and repeated failures.

**RT-045** Verify communication restoration and new complete inventory recover without stale reports rolling back newer state.

**RT-046** Verify session listing shows stale/unknown verification distinctly from reported OS state, including a stale `closing` session.

**RT-047** Verify success-empty and error-unavailable responses remain distinguishable to clients.

## 6. Administration, auditing, and privacy

**RT-050** Verify allowed manual removals preserve administrative attribution, reason/evidence when policy requires it, and do not falsely assert OS verification.

**RT-051** Verify fallback removal rules are not activated until documented and approved; test positive and negative cases once policy exists.

**RT-052** Verify operational diagnostics show zero sessions vs missing reporting as distinct states.

**RT-053** Verify sensitive origin/user/host information is not disclosed to unauthenticated or insufficiently privileged users.

**RT-054** Verify malformed report inputs, excessive payloads, injection strings, malicious state values and untrusted IDs are rejected without code execution, query injection or partial mutation.

**RT-055** Verify protected logs and response messages redact credentials and unnecessary sensitive details.

## 7. CI and acceptance

**RT-060** The project shall provide a repeatable command for fast, unprivileged Python tests (planned: `python3 -m pytest -q`), documented once package/dependency choices are made.

**RT-061** Tests shall run against Python 3.9, 3.10, 3.11 and 3.12 and, where feasible, RHEL 8/9 environments or suitable CI images.

**RT-062** All mandatory regression tests shall pass before merging implementation changes. No tests may be weakened merely to match a failing implementation.

**RT-063** Separately marked privileged host integration tests may exercise real OS session sources and login integration in a controlled non-production environment; these shall never run implicitly in ordinary CI.

**RT-064** Every fixed security, ordering, or session-deletion defect shall add a regression case showing the failed scenario and corrected behavior.

**RT-065** CI may initially be documentation-only while no executable code exists; add test jobs when code and dependencies are introduced. Do not claim passing tests that have not been run.

## PAM integration coverage

**RT-PAM-001** Test open_session and close_session handling, identity correlation, repeated/missing callbacks, callbacks before OS session creation or before final removal, and closing-state retention. Verify no duplicate or premature removal and eventual inventory reconciliation.

**RT-PAM-002** In explicitly authorized isolated RHEL 8 and 9 integration environments, validate PAM configuration and actual user-visible login display for console, SSH, GDM and XRDP. Verify correct user authorization, terminal and graphical delivery, failure/unavailable messaging, and no disclosure on failed authentication.

**RT-PAM-003** Verify bounded reporting and display under unavailable helpers, central service/network failures and slow or unavailable graphical delivery. Confirm login/logout remain functional, no orphaned work accumulates, and configuration rollback restores original PAM stacks. Ordinary CI shall use mocks and shall not modify live PAM configuration.

## Central SQLite storage coverage

**RT-STORAGE-001** Exercise the actual SQLite persistence adapter using isolated temporary directories. Verify schema initialization/migration, transaction atomicity, concurrent requests, restart recovery, backup/restore and preservation of session and ordering metadata.

**RT-STORAGE-002** Verify the default persistent directory is `/var/lib/rollcall/`, configuration overrides work, deployment permissions protect database and auxiliary files, and application clients/reporters cannot directly access the central database. Ordinary tests shall not create or modify the production directory.

## Host and session identification coverage

**RT-HOST-001** Verify stable internal host identity and session keys across live hostname/FQDN changes, IP changes and adapter replacement; verify distinct OS instances across authenticated, verified reboots and reused OS session IDs.

**RT-HOST-002** Exercise independently booted clones with duplicate machine IDs, running VM clones with duplicate machine and boot IDs, hostname/IP/MAC reuse, missing network attributes and OS reinstall. Verify conflicting evidence cannot cause automatic removal or cross-host mutation, and existing sessions remain visible pending resolution.

**RT-HOST-003** Verify domain-member and non-domain enrollment scenarios using the approved authentication mechanism; reject spoofed host attributes and unauthorized identity bindings. Verify raw machine ID is not transmitted and persistent identity mappings survive central restart.

## OS discovery and session distinguishability

**RT-SESSION-001** Verify systemd-logind D-Bus enumeration and event/property observation using deterministic adapters and explicitly authorized RHEL 8/9 integration tests for console, SSH, GDM and XRDP. Test closing, missed signals, incomplete enumeration, missing properties and PAM/OS lifecycle timing.

**RT-SESSION-002** Verify multiple sessions for one user on one host remain individually identifiable in login and CLI output using available session ID, establishment time, service, remote origin, terminal/display, state and idle information. Exercise forgotten/long-lived sessions, unknown fields, stale verification and reliable current-session correlation. Verify idle and closing never cause deletion.

## Out-of-order report reconciliation

**RT-ORDER-001** Deliver establishment, state and termination reports in differing orders across multiple sessions. Verify older nonconflicting observations are applied and conflicting observations resolve to newer authoritative information. Verify duplicate delivery is idempotent.

**RT-ORDER-002** Verify a newer complete inventory suppresses delayed establishment of an absent session, including previously unknown sessions; an older complete inventory cannot erase a newer establishment. Incomplete inventories cannot establish absence. Verify ordering and absence/termination metadata survive central restart.

**RT-ORDER-003** Exercise reporter restart, sequence reset, generation fencing, concurrent snapshot observation and delayed prior-boot reports. Verify ambiguous ordering cannot authorize removal and no stale report resurrects terminated sessions.

## HTTPS REST protocol coverage

**RT-API-001** Verify versioned JSON requests/responses, structured errors, schema validation, request limits, authorization, certificate and hostname validation, rejection of plaintext, bounded deadlines, and safe retry/idempotency behavior using isolated test services. Verify unavailable results are distinct from empty results and retries preserve report ordering.

## Host authentication and enrollment coverage

**RT-ENROLL-001** Verify authorized local enrollment and noninteractive automation, denial of unauthorized local/remote enrollment, trusted key registration, challenge freshness and replay resistance, application signature separation, wrong-key rejection, key rotation/revocation, scoped token behavior if used, and no private key disclosure or weakened permissions. Exercise standalone and domain hosts and supported FIPS algorithms.

**RT-ENROLL-002** Verify enrollment operations use protected central service access, audit attribution, stable host IDs across authorized key rotation, and no session removal merely from disablement/revocation or duplicated key conflicts. Use isolated keys, identities and service fixtures; do not change production SSH/sudo configuration.

## Trusted user attestation coverage

**RT-USERAUTH-001** Verify transparent read-only CLI and PAM authentication using trusted local identity, authenticated host binding and central authorization. Reject forged username/UID/group claims, unprivileged impersonation, replay, unauthenticated hosts and missing or ambiguous username/UID identity mappings. Verify read-only attestation cannot authorize administrative writes through remote host attestation. Exercise standalone and domain environments using isolated fixtures.

**RT-ADMIN-001** Verify authorized local session administration and separately authorized enrollment administration, including SSH/sudo-equivalent test identities. Reject unauthorized local callers and all remote human mutation attempts, including attested administrator/root identities. Verify scoped host reporting remains functional and privileged local operations are audited and mediated by the central service.

**RT-USERID-001** Verify same username/UID pairs across hosts (including local/domain combinations) share own-session access; same username with different UID and same UID with different username do not. Verify missing identity fails closed, account rename/UID change does not reassign existing records, and elevated central group lookup requires matching username and UID.

**RT-GROUP-001** Verify default and configured group names, primary and supplementary membership, cumulative permissions, independent enrollment/session administration, username/UID match, lookup failure, unknown repository account, forged client group claims, and remote privileged mutation denial even for members of administrative groups. Use isolated NSS fixtures.

**RT-ROOT-001** Verify repository-local root can exercise all administrative roles without group membership, remote root receives no implicit elevated read or write privileges, explicitly authorized remote root can read according to ordinary group policy, remote root cannot perform human mutations, and local root mutations remain audited and service-mediated. Use isolated credential fixtures.

**RT-REMOVE-001** Verify verified termination, newer complete inventory absence, verified reboot and authorized administrative removal; retain records on incomplete inventory, unverified logout, closing, age, unreachable/silent hosts, revoked enrollment and identity conflict. Verify no age-based deletion configuration in initial release.

**RT-REMOVE-002** Verify individual, exact user/host and whole-host administrative removal scopes, required reason and bulk confirmation, audit attribution and atomicity, remote/unauthorized denial, no OS termination, restoration on newer authoritative observation, and rejection of delayed/replayed older observations. Use isolated fixtures.

**RT-TIME-001** Verify configurable defaults and elapsed-time bounds, including slow/trickling responses, authentication, IPC, retries, unavailable local service and repository, login success and no logout network wait. Verify immediate asynchronous reporting, single-flight reporting, bounded retry/backoff and pending resources, fresh inventory on recovery, and no deletion due to stale/prolonged closing thresholds. Use controlled clocks and isolated fault fixtures.

**RT-UI-001** Verify console/SSH and GDM/XRDP notifications, reliable current-session exclusion, closing and unverified visibility, separate state/idle/freshness, unavailable information handling, default nonmodal and configured modal graphical behavior, and no PAM or desktop initialization blocking. Verify CLI filters individually and combined, authorization, JSON, verbose, help/version, narrow terminal and color-free/noninteractive behavior, and separate privileged local administration.

**RT-PKG-001** Verify a single SPEC builds the three RPMs, exact matching common dependencies, independent server/client and combined installation, RHEL 8/9 compatibility, systemd service behavior, SELinux enforcing, permissions, upgrade preservation and migrations, and no automatic PAM, enrollment or firewall modifications. Verify documented installation and recovery in isolated environments.
