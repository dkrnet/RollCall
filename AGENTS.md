# AGENTS.md — RollCall Development Guardrails

This file applies to automated and AI-assisted changes in **RollCall**. It is self-contained; do not assume access to another repository, a previous conversation, or an unpublished design.

## 1. Read before nontrivial changes

Review current versions of **all four** authoritative repository documents before changing application code, tests, security configuration, deployment, or architecture:

1. `requirements.md` — what RollCall must do.
2. `requirements-dev.md` — Python-specific engineering and implementation constraints.
3. `regression_testing_requirements.md` — required automated testing.
4. `AGENTS.md` — agent editing and verification obligations.

Also inspect `README.md`, `development_roadmap.md`, relevant existing source, tests and configuration. If a required document is absent, report the omission and stop substantive work unless the owner explicitly authorizes proceeding. **Bootstrap exception:** an explicit request to initialize these documents in a new repository authorizes creating them before implementation begins.

## 2. Sources of truth and conflicts

- Functional behavior: `requirements.md`.
- Development/runtime/deployment constraints: `requirements-dev.md`.
- Testing obligations: `regression_testing_requirements.md`.
- Agent editing practices: this document.
- Current code and tests are evidence of current behavior, not authority to weaken requirements.

Do not silently resolve contradictions in favor of convenient implementation. The roadmap sequences work but does not override the requirements. Explain conflicts and request an intentional requirements decision. Keep behavioral and regression documentation in sync with approved changes.

## 3. Language and compatibility

- RollCall core implementation **must use Python**, consistent with `requirements-dev.md`; the PAM bridge may require an explicitly approved minimal native shim.
- Deploy with Red Hat-maintained Python 3.12 on RHEL 8.10 and Python 3.9 on RHEL 9; keep the full Python 3.9–3.12 source and test compatibility. Use distribution-conditional interpreter/dependencies in packaging, without changing the system Python default.
- Maintain Python 3.9–3.12 compatibility; use only syntax and standard-library APIs available in Python 3.9 (e.g., `datetime.timezone.utc`, not `datetime.UTC`). Do not expand the supported range without an approved coordinated runtime upgrade.
- Avoid unapproved runtime frameworks, data stores, network dependencies or privileged daemons. Owner-approved Phase 5: vendor Apache httpd/mod_ssl/version-matched mod_wsgi on the repository host only, with separate unprivileged proxy and central service identities; no public Python HTTP server. See docs/transport-design.md. The owner explicitly approved Red Hat-packaged PyCA cryptography for host-key proof (DEV-003); do not invent cryptographic primitives, use an unrestricted signing API, bypass platform crypto policy or install unpatched upstream versions on managed RHEL.
- When authoring project-owned Python code, use the SPDX identifier matching the existing `LICENSE`; do not alter the license file.

## 4. Critical invariants — never regress

1. The **operating system** decides whether a session exists.
2. **Closing** is an existing session state, not a termination event.
3. Full inventories are authoritative only when successful, complete, authenticated, correctly ordered, and scoped to their reporting host/OS instance.
4. An incomplete enumeration, absent report, unreachable host, or elapsed time **must not** be treated as proof a session ended.
5. New reports must not be undone by **older snapshots or events** received late.
6. The central inventory and ordering state **must persist** across restarts.
7. Ordinary user queries are restricted to their **own** records; all-session access requires centrally established elevation or repository-local root.
8. Host Reporter identities may write only their **authorized host** records.
9. RollCall failure must not block normal operating-system login or logout.
10. No job may hang indefinitely or spawn unbounded work.
11. A host is not required to retain a persistent local session inventory.
12. An administrator removal is not equivalent to an OS-verified termination.

Treat these as security-critical and regression-critical invariants.

## 5. Authentication and privilege boundaries

- Never trust claimed requester usernames, groups, hostnames or OS states as independent proof of identity.
- Enforce authentication and authorization at the central trust boundary **for each read and write**, including bulk snapshot processing.
- Scope reporter authorization to configured hosts, never global administration.
- Treat session details (usernames, terminal/origin addresses, time patterns) as sensitive security information. The standalone local-discovery diagnostic must use automatically anonymized output by default in all modes. The owner-approved explicit --no-anonymize switch requires local root and is for sensitive local comparison only; label unredacted output, warn against sharing it, and use an explicit field projection rather than serialize the authoritative model directly. Never fall back to raw output on an anonymization failure.
- Validate untrusted payloads, lengths, types, identity references and ordering; use parameterized database statements and avoid shell interpolation.
- Never commit credentials, real session inventories, production configuration or private keys.
- Use a versioned HTTPS REST API with JSON for network host reports, authentication exchanges and read-only queries; allow only explicitly enabled, password-authenticated routine remote enrollment; never expose other remote privileged human mutations. Require TLS certificate and hostname validation, bounded deadlines and safe idempotent report retries. Never bypass central authorization.
- Enrollment password files must be opened without following the final symlink and checked on the opened descriptor for root ownership, regular type, one link and mode 0400/0600; read bounded input only after TLS validation and never alter the file or persist/log its contents. Explicit command-line password input is an owner-approved opt-in exception with a warning; never propagate passwords in child argv/environment.
- Host authentication uses approved SSH host keys and application-scoped challenge-response over HTTPS. Routine enrollment uses validated HTTPS, the approved dedicated root-owned PAM socket and repository NSS enrollment group; local recovery and credential management remain protected repository-local operations. Never weaken SSH key permissions, trust unverified key discovery, expose unrestricted signing or automatically remove sessions on revocation.
- For read-only user queries and PAM display, trust enrolled hosts' privileged OS identity attestation, not caller-supplied identity claims. Resolve canonical identity and authorization centrally. Privileged human writes except routine authenticated HTTPS enrollment require authorized local execution on the repository host via its protected central-service interface; remote host attestation cannot authorize such writes.
- Keep session administration and enrollment administration separately authorizable; never bypass central service checks or mutate SQLite directly. The private proxy socket only dispatches network routes; the protected admin socket alone grants local provenance. Verify root-owned listener paths and SO_PEERCRED, bound work, preserve explicit unavailable results.
- Canonical user identity is the exact OS-established username and numeric UID pair, independent of host/domain. Do not merge accounts if either differs or reassign existing sessions automatically on account changes. Require both components for elevated central group resolution.
- Resolve elevated authorization through repository-host NSS groups except repository-local root for session administration/read only: configurable defaults rollcall_auditors, rollcall_admins and rollcall_enrollment. Require username/UID match, fail closed on elevated lookup failure, preserve authenticated own-read access, and enforce local-only privileged human writes except authenticated routine enrollment. Initial RPM repository setup must apply selected NSS role groups and protected local socket ACL before service startup; never grant the proxy socket/identity administrative access.
- Implicit root session administrative privileges apply only to kernel-verified repository-local UID 0 callers. Remote root attestations never confer implicit elevation or human write authority.
- Document that compromised privileged enrolled hosts can falsely attest user identities for read-only queries, including identities with centrally granted all-session read. This trust does not authorize human writes.

## 6. Session correctness and persistence

- Keep session-state observation distinct from verification freshness.
- Do not invent OS transition timestamps where only observation time is known.
- Preserve previously known sessions when a host stops reporting.
- Ensure event/snapshot reconciliation is atomic, replay-safe, idempotent, and ordered.
- Distinguish a valid empty snapshot from failure or incompleteness.
- Do not implement age-based or other fallback deletion in the initial release.
- Do not add automated session-killing or remediation to this observational project.
- Use SQLite for central persistence, with `/var/lib/rollcall/` as the configurable default data directory. All application database operations go through the central service; use isolated temporary databases in tests.
- Use centrally assigned host IDs, Linux boot IDs and OS session IDs as composite session keys. Do not require domain membership or treat hostname, IP, MAC or machine ID as authentication. Never remove sessions on ambiguous host identity or an unverified reboot; use application-specific machine-ID derivation. Owner-approved: changed boot identity without independent continuity proof requires repository-local administrator/trusted provisioning verification and an exact fresh signed generation grant. Do not infer reboot from possession of a host key alone; hold/fence questionable identities without deleting records.
- Use systemd-logind D-Bus for OS-authoritative session enumeration and state observation, supplemented by PAM lifecycle notifications. Phase 6 binds the existing vendor systemd-libs sd-bus API through standard-library ctypes in a bounded subprocess; only documented read-only calls, no arbitrary method forwarding. Require stable source/membership, reject raced captures, and treat signals as hints only; see docs/session-discovery-design.md. Preserve individual session distinguishability, unknown fields and independent state/idle/freshness semantics. Resolve RHEL 8/9 coverage gaps before release.
- Reconcile sequential reports per session: accept older nonconflicting observations, prefer newer authoritative information in conflicts, and treat complete-inventory absence as ordered information. Do not use a host-wide high-water mark to discard unrelated late events.
- Administrative removal is repository-local, reasoned, audited and scoped to individual session, exact user/host or entire host; bulk operations require confirmation. Never terminate OS sessions. Newer authoritative observations may restore administratively removed records; older/replayed reports may not.

## 7. Testing

- Use Python and `pytest`; design code for deterministic, mocked OS/identity/time/transport dependencies.
- No production hosts, PAM configuration, user accounts, remote commands, live services or real session databases in ordinary tests.
- Every change to reconciliation, ordering, authentication, authorization, or removal must have targeted regression coverage.
- Run relevant tests/syntax checks and clearly state results; do not claim tests passed without executing them.
- Keep test behavior tied to requirements, not accidental implementation behavior.
- Preserve and add nearby `BUGFIX:` / `REGRESSION GUARD:` comments for nonobvious correctness or security fixes.

## 8. Workflow and patch quality

- Work on a **development branch** and submit a pull request; do not commit ordinary work directly to `main`.
- Make focused changes, avoid unrequested rewrites, keep public API/schema compatibility unless approved.
- Update `README.md`, all affected requirements, and tests when behavior or configuration changes.
- Prefer Python core logic separated from OS adapters, authentication backends and persistent storage.
- Before completion, inspect the diff for accidental deletions, credentials, privilege expansion, unbounded operations and unsupported assumptions.
- For patch-only requests, return a complete unified diff with `---`, `+++`, `@@` and sufficient unchanged context, without prose, fences or ellipses.
- When authorized to edit a workspace/repository directly, perform the edits and summarize changes, tests, and outstanding design decisions rather than duplicating the entire patch.
- Do not state that a commit, PR, merge, ruleset change, or test run occurred unless the tool explicitly confirms it.

## 9. Login integration and deployment

- PAM integration is mandatory for host session establishment/termination reporting and login display for console, SSH, GDM and XRDP. PAM callbacks are lifecycle signals, not independent proof of OS session termination. Keep Python application logic within the approved runtime baseline; resolve the PAM bridge explicitly before implementation. Test live PAM changes only in explicitly authorized isolated environments.
- Honor end-to-end PAM display deadline (default 2 seconds), asynchronous reporting and no logout network wait. Use monotonic elapsed deadlines, bounded single-flight reporting, retry backoff and pending resources. Never delete sessions based on timing thresholds.
- Provide terminal and graphical login notifications and authorized CLI queries. GUI dialog modality is configurable and off by default; never block PAM completion or desktop initialization even when modal. Distinguish OS state, idle and verification freshness. Exclude current login only if reliably identified. Keep administrative CLI separate.
- Maintain a single packaging/rollcall.spec for common/server/client/client-gui RPMs with matching dependencies and independent server/client installation; the optional graphical add-on must not force GUI dependencies on headless clients. Do not automatically change PAM, enrollment or firewall configuration. Preserve data and configuration on upgrade; support SELinux enforcing, permissive and disabled without changing site mode; retain confinement when enabled and least privilege in all modes.

## 10. Initial implementation sequencing

Before writing runtime code, confirm and document the compatibility of dependencies required in the relevant phase with the approved RHEL 8.10/Python 3.12 and RHEL 9/Python 3.9 deployments and the Python 3.9–3.12 baseline. The architectural policies for OS discovery, identity, ordering, transport, authentication, authorization, storage, failure timeouts, removal, UX and packaging are established in the requirements. Follow the phase-specific design gates in `development_roadmap.md` and the approval rules in `requirements-dev.md` §10 before implementing dependent features. Preserve open requirements as open; do not fill them with guesses.

**When in doubt, favor correctness and preservation of last-known session information over premature deletion, while always keeping the operating-system login path available.**
