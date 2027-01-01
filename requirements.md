# RollCall Functional Requirements

**Status:** consolidated initial-release baseline; the development foundation, central storage and reconciliation engine are merged; the authentication/authorization core and central transport are merged; local discovery implementation and required live coverage on both targets are validated. Phase 7 foreground host reporting implementation merged; Phase 8 ordinary and administrative CLI implemented; Phase 9 PAM and Phase 10 RPM candidates have demonstrated basic live operation on both targets, including the eight enforcing PAM notice combinations. Full deployment/system acceptance is still open (see development_roadmap.md).

This is the authoritative description of **required behavior**. Python-specific design constraints are in `requirements-dev.md`; testing requirements are in `regression_testing_requirements.md`. The roadmap assigns outstanding implementation decisions to gates. Requirement IDs are stable across this reorganization.

## 1. Definitions and scope

**FR-001** RollCall shall track network-wide sessions on participating Red Hat Enterprise Linux 8 and 9 hosts. The initial supported RHEL 8 deployment baseline is 8.10 (DEV-002).

**FR-002** A **session exists** if the host operating system recognizes it as existing, regardless of whether the user believes that session is functioning. A session in the OS's `closing` state exists. An administrative removal is an inventory override, not a statement that the OS session ceased to exist.

**FR-003** A session **does not exist** once the operating system establishes that it is absent. The central repository shall not conclude this merely from a lack of contact or an incomplete enumeration.

**FR-004** Session information shall represent the current/last-known operating-system view, not an immutable history. The current inventory need not retain records for verified terminated sessions.

**FR-005** RollCall shall observe console, SSH, GDM, and XRDP sessions through the configured OS session source. Coverage must be validated on both supported RHEL releases; missing coverage is not acceptable as a silent omission. Inclusion shall not depend on a user-created claim of login or logout.

**FR-006** Session **state** (OS-reported state) and **freshness** (time since accepted verification) shall be separate concepts; the system shall not label stale data as definitely current.

**FR-075** Session recording, remote command execution, forcibly closing stuck sessions, general session remediation, HA clustering, web UI, built-in provisioning, non-RHEL platforms and historical analytics are outside the initial scope.

## 2. Host-driven collection and reporting

**FR-010** Every participating host shall initiate its own reporting. Routine central SSH polling or remote enumeration shall not be required.

**FR-011** The host shall attempt to send an individual asynchronous event when a session is established, terminated, or changes OS-reported state.

**FR-012** The host shall periodically enumerate and report a **complete inventory** of all qualifying OS-recognized sessions, including sessions in `closing`.

**FR-013** A host shall report a complete snapshot on startup or recovery as necessary to reconcile missed events. See DEV-TIME-001 for the approved configurable reporting defaults.

**FR-014** The reporting path shall distinguish a **successfully complete empty** inventory from a failed, incomplete, interrupted, or unknown inventory. Partial data shall never cause removal as though it were complete.

**FR-015** A local generated inventory need not be retained after enumeration and reporting. No permanent per-host session database is required.

**FR-016** Reports shall identify the authenticated host, operating-system instance, affected session(s), type of report, relevant state(s), and enough ordering information to prevent stale reports overriding newer reports.

**FR-017** Report failures may be recovered through a later complete inventory. Work and retries shall be bounded; indefinite queue growth shall not be required.

**FR-018** Host-generated reports shall not attribute OS state to a different host or operating instance.

## 3. Central persistence, reconciliation and removal

**FR-020** The centralized session repository shall persist known sessions across its own service restart or host restart.

**FR-021** A valid session-establishment event shall add a previously unknown session or update the existing record without creating duplicates.

**FR-022** A valid state-change event shall update the session's last-known OS state without removing it. Any OS-recognized state, including `closing`, remains reportable.

**FR-023** A valid termination event may remove the matching session once it establishes that the operating system no longer recognizes that session, subject to observation ordering.

**FR-024** A valid complete inventory shall add sessions present but not previously known, update/verify sessions that remain present, and remove previously known sessions absent from that inventory **for the same host and operating instance**, subject to freshness/ordering.

**FR-025** The repository shall reject malformed or unauthorized reports and handle duplicates and replays idempotently. Reports shall carry identifiably sequential IDs within their authenticated host/OS instance reporting stream. Accept valid older reports wherever their information does not conflict with newer authoritative observations; resolve conflicts in favor of newer observations, not arrival order. Incomplete inventories shall not establish absence. No old report may roll back newer accepted state.

**FR-026** When events overlap snapshots, reconciliation shall honor the authoritative **generation/observation order**, not network arrival order. Apply ordering per session, including authoritative absence from newer complete inventories and verified termination. An older empty inventory must not erase a newly established session; an older establishment event must not resurrect a subsequently terminated session or one absent from a newer complete inventory. Older nonconflicting observations of unrelated sessions remain usable.

**FR-027** Host operating instances shall be distinguished across reboots so reused session IDs cannot be conflated. A verified reboot shall remove the known sessions from the prior operating instance, subject to ordering and identity safeguards; it must not be inferred from arbitrary hostname or boot ID claims.

**FR-028** A missing report, unreachable host, failed enumeration, disconnected network, or expired verification interval shall not alone justify deletion. Existing sessions shall remain reportable and be marked stale/unverified as appropriate.

**FR-029** The repository shall retain each known session until one of the removal conditions in FR-REMOVE-001 applies. There is no additional fallback removal criterion in the initial release.

**FR-030** Administrative removal must be attributed to an authenticated actor and must distinguish an administrative override from OS-verified termination. A reason and the audit details in FR-REMOVE-002 are mandatory.

**FR-031** The repository shall track host reporting information separately from sessions, including last accepted report, last accepted complete inventory, and host operating-instance identity.

**FR-032** Persistent current-state storage is required. Full historical storage of terminated sessions is not required for the active inventory, but security-relevant administrative/reconciliation actions shall be logged under an explicit retention policy.

**FR-REMOVE-001** Remove records on verified OS termination, absence from a newer complete authoritative inventory, verified reboot for prior-boot sessions, or authorized repository-local administrative removal. Retain sessions on unverified PAM logout, closing state, unreachable or silent hosts, enrollment revocation, identity conflict, or age alone. No automatic age-based fallback removal, including configurable age-based removal, is supported in the initial release.

**FR-REMOVE-002** Support administrative removal of an individual session, all sessions for an exact username/UID pair on a specified host, or all sessions on a specified host. Require a reason, attribution, timestamp, affected session identifiers and confirmation for bulk operations. Removal affects repository records only, never OS sessions. Restore a removed record if a subsequent newer authoritative observation establishes its continued existence; older or replayed observations must not resurrect it.

## 4. Host, user and session identity and state

**FR-040** Session records shall use a composite key consisting of a centrally assigned internal host ID, Linux boot ID, and OS session ID. Mutable display hostnames alone are insufficient session identities.

**FR-HOST-001** Domain membership shall not be required. The central repository shall associate its internal host ID with an application-specific machine-ID-derived identifier, authenticated reporting identity, hostname/FQDN and available IP and MAC addresses. Network addresses are supporting identification attributes, not mandatory primary-key components.

**FR-HOST-002** Host renames during a running OS instance, IP changes and network adapter changes shall not by themselves create a new host or invalidate existing sessions. Independently booted clones with duplicate machine IDs shall not be automatically conflated with a reboot of the original host.

**FR-HOST-003** Detect ambiguous or conflicting host identification, including duplicate machine IDs, potentially duplicated boot IDs, and duplicated host credentials. Retain existing session records until identity and termination are verified; ambiguous identification shall never justify automatic deletion. Authentication and authorization shall remain distinct from observed host attributes. A new boot ID alone is not proof of reboot of a particular registered host. Owner-approved Phase 4 policy: when continuity cannot be established independently (including a changed boot with a copied machine ID/key), require repository-local administrator or trusted provisioning verification before reconciling prior-boot records. Do not infer a reboot from host-key proof alone.

**FR-USERID-001** The canonical user identity shall be the pair of OS-established username and numeric UID. Matching pairs on different hosts identify the same RollCall user, regardless of local or domain account origin; a difference in either component identifies a different user. Preserve the recorded identity of existing sessions across account renames or UID changes; do not automatically reassign them. This policy intentionally treats independently managed accounts with identical pairs as equivalent.

**FR-041** Each known session shall record, where available from the OS: host identity and display hostname, host instance, session identity, user identity, session start time, session type, login service, remote hostname/address, terminal, graphical display, OS-reported state, idle indication and idle-since time, state observation time and last verification. Session duration and idle duration may be derived from valid timestamps. Unknown or unsupported information shall not be fabricated.

**FR-042** Each known session shall record its last successful verification and its current-state observation time; when actual transition time is unavailable, first-observed time may be used but must not be misrepresented as the actual OS transition time.

**FR-043** OS states shall be retained without collapsing `closing` into `terminated` or `active`. Additional OS-defined states shall be handled without loss of the existence rule.

**FR-044** A long-running `closing` session shall remain visible. Optional potentially-stuck classification shall never by itself remove or forcibly end the session.

**FR-SESSION-001** Login and on-demand reports shall provide sufficient per-session distinguishing information for a user to recognize multiple sessions on the same host, including forgotten or unexpected sessions. Show individual sessions rather than collapsing them into host summaries; distinguish OS state, idle indication and verification freshness. Do not imply idle means disconnected or terminated. Identify the current login when reliable correlation is available.

## 5. Host authentication and enrollment

**FR-ENROLL-001** Only explicitly enrolled hosts may report. Routine enrollment may use the separately enabled HTTPS enrollment API with repository OS password authentication and enrollment group membership; local enrollment and all credential replacement, revocation and identity conflict resolution use the protected repository-local interface. Domain membership is not required; client administrative privileges do not confer enrollment authority.

**FR-ENROLL-002** Authenticate enrolled hosts by proof of possession of an approved SSH host private key, using application-scoped challenge-response over HTTPS. Public keys must be explicitly trusted by the enrolling administrator; unauthenticated key discovery alone is insufficient. Support a dedicated application key when suitable SSH host keys are unavailable.

**FR-ENROLL-003** Provide scriptable enrollment and local host management with predictable exit codes and machine-readable API results. Every administrative host selector shall accept an exact hostname, FQDN or UUID; reject missing or ambiguous names for single-host operations without mutation. UUIDs remain authoritative and supported. Audit enrollment, rotation, revocation and conflict resolution. Routine local enrollment may omit the reason (default "Initial host enrollment"); require an explicit reason for duplicate-machine enrollment and other privileged mutations. Disablement/unenrollment shall not remove sessions. Exact authorized repeat enrollment of an enabled host with its active trusted key, purpose and machine derivative returns its existing UUID without mutation; reject other bindings and require local resolution. Reuse never clears identity holds or verifies continuity. No automatic enrollment on RPM installation.

**FR-ENROLL-004** Production client setup uses HTTPS REST (no SSH login, sudo or remote commands), authenticating a repository enrollment account using a password entered without echo (with username prompted unless explicitly supplied), explicitly supplied via stdin for provisioning, read from a protected root-owned password file, or explicitly provided as a command-line argument with a security warning. Noninteractive password sources require a username and are mutually exclusive. Validate the repository TLS hostname/certificate against platform trust or an independently verified public CA file/digest before transmitting credentials; never persist or log passwords. Select a compatible protected host or dedicated key, submit only its public key and necessary enrollment attributes, validate the assigned host UUID and credential fingerprint, persist configuration, and start reporter explicitly. Safe exact-binding retries shall recover lost acknowledgements. Enrollment denial reasons shall be available to repository administrators as bounded, non-sensitive diagnostic categories without revealing credentials or detailed reasons to remote callers. Standard PEM CA bundles with comment lines shall be accepted without weakening trust validation. Enrollment is disabled by default on the repository and requires explicit enablement; all other human mutations remain local.

## 6. User authentication, authorization and administration

**FR-050** The central service shall authenticate the requester and authorize every protected session addition, update, removal, inventory reconciliation, and query; anonymous access to session data or mutations shall be denied. Authentication exchanges themselves may initiate authentication without disclosing protected data or performing privileged changes.

**FR-051** User authorization shall use the centrally established canonical user identity and configurable repository-host group membership (FR-GROUP-001), with the repository-local root exception (FR-ROOT-001).

**FR-052** **Standard:** read-only access to the requester's own sessions.

**FR-053** **Auditor:** read-only access to all users' sessions. Additional privileges require independent authorization.

**FR-054** **Administrator:** read all sessions and perform privileged session-record changes only from an authorized local process on the repository host, with administrative changes attributed and constrained by approved policies.

**FR-055** **Reporter:** a distinct service/host authorization role capable of reporting changes and inventories only for its authorized host identity/instance; reporter identity shall not grant arbitrary administrative writes.

**FR-056** Usernames, group memberships, host identities, or OS states supplied by untrusted clients shall not be treated as proof of identity. Enforcement shall be server-side, including bulk reconciliation and direct interface requests.

**FR-057** Authorization failures shall not change stored session information or reveal another user's records.

**FR-USERAUTH-001** Permit transparent user authentication for read-only session queries, including PAM login display, through an explicitly enrolled and authenticated host's trusted attestation of the locally established OS user identity. Do not require separate user credentials or domain membership. The central service shall enforce own-read/all-read authorization and independently resolve elevated group membership; host attestation alone shall not grant elevated permissions or require an ordinary user to have a repository-host OS account.

**FR-USERAUTH-002** Do not trust user-supplied usernames, UID claims, environment variables or group claims as proof of identity. Bind attestations to authenticated host requests and use the canonical identity in FR-USERID-001; missing or ambiguous identity shall fail closed for protected queries. Human administrative writes other than routine HTTPS enrollment require authenticated and authorized local execution on the repository host. Document the trust-boundary risk that a compromised privileged enrolled host may falsely attest another identity for read-only queries, including an identity that is centrally authorized for all-session reads; attestation never authorizes human writes.

**FR-GROUP-001** Resolve elevated roles through repository NSS, independent of the identity provider; support local and centrally managed POSIX groups exposed through NSS: configurable defaults rollcall_auditors (all-session read), rollcall_admins (read and local session mutation), rollcall_enrollment (host enrollment and local credential management, not all-session read). Require exact username/UID and primary or supplementary membership; fail closed for elevation. Roles are independent and cumulative. Initial RPM repository setup shall accept existing local or non-local NSS group names, configure role and local socket access before the first service start, and permit role members to connect without requiring an additional local group or a subsequent service restart/reboot. Local root retains session administration only; enrollment group membership applies equally to root. Host attestation never grants human write access.

**FR-ROOT-001** Repository-local root implicitly holds session administration and all-session read only. Root enrollment and credential management require the same enrollment group membership as any other user; REST enrollment additionally requires normal repository PAM password/account checks. Attested remote root has no implicit elevation. Host reporting remains independently scoped.

**FR-ADMIN-001** All privileged human session-record mutations shall originate from an authorized local administrative process on the central repository host, using its existing OS authentication and authorization. Administrators may authenticate to that host via SSH. Remote HTTPS user attestation shall not authorize privileged human writes, even for an administrator identity. Host-scoped automated reporting remains distinct.

**FR-ADMIN-002** Session administration and enrollment administration shall be separately authorizable privileges; an administrator may hold both. Attribute and audit privileged operations. Preserve existing verified-removal and authorized-override requirements.

## 7. Login reporting and interactive access

**FR-PAM-001** Host-side session establishment and termination reporting and login-time session display shall be integrated through a PAM session module configurable in PAM service stacks for local console (login), SSH (sshd), GDM and XRDP (including xrdp-sesman where applicable).

**FR-PAM-002** The module shall support PAM open_session and close_session processing. Login display shall occur only for an authenticated, authorized login, and shall disclose only information authorized for that user. Terminal and graphical login paths shall both provide user-visible session information when available; a successful write to stdout alone is not sufficient evidence of graphical delivery. For console and SSH terminal notices, honor the user's .hushlogin marker, suppressing all notice and failure output without affecting reporting, graphical notices or explicit queries. For graphical notices, initial issuance requires a directly verified OS session. Redemption normally requires the same session, with the owner-approved exception for a kernel/NSS-verified user-managed process having no direct logind association: verify the systemd manager owner and a stable unique graphical session for that UID, including closing and potentially graphical sessions when checking ambiguity, and require the original session and unexpired one-use token to match. Different UIDs do not create ambiguity. No fallback for an explicitly mismatched session, unknown owner, or ambiguous same-UID sessions; terminal claims are unchanged.

**FR-PAM-003** PAM lifecycle notifications shall initiate host-side change reporting, but shall not override OS-authoritative session existence. A close_session callback alone shall not justify deletion while the OS still recognizes the session, including closing. Handle missing, duplicate, premature and out-of-order callbacks; periodic complete inventories and OS state observation shall reconcile discrepancies.

**FR-PAM-004** PAM reporting and display shall be bounded, best-effort and nonblocking beyond configured deadlines. RollCall failures shall not prevent otherwise authorized login/logout. No unauthenticated disclosure or arbitrary user-supplied identity claims are permitted.

**FR-060** Upon successful OS authentication and session authorization, RollCall shall attempt to display the user's known network-wide sessions.

**FR-061** All reporting and login notification shall be **best-effort**. A RollCall or network failure shall not deny an otherwise successful login or materially delay login/logout.

**FR-062** The system shall permit authorized on-demand session queries as well as login-time notification.

**FR-063** Session queries shall include known sessions retained under the removal policy in FR-REMOVE-001, even when information is stale; listings shall indicate session location and verification freshness when available; OS state including `closing` remains available in verbose and JSON listings.

**FR-064** Inability to query the repository shall be handled promptly; the system shall not claim a complete current inventory if reporting hosts have stale/unknown status.

**FR-UI-001** Provide concise tabular terminal login notifications and equivalent graphical notifications for GDM/XRDP, with explicit unavailable results on failure. Successful login notices begin directly with the compact coverage and data-as-of line, without a redundant greeting. Exclude the current login from the notification only when reliably identified. Retain closing and unverified sessions, and distinguish idle duration from verification freshness in the compact login table. Display known idle durations in human-readable CLI and login tables as HH:MM:SS, prefixed with elapsed days when nonzero; retain unknown and non-idle indications. Omit UID and OS state columns in compact login and CLI tables; expose these fields in verbose and JSON CLI output. On terminal displays, omit the origin column only when the complete aligned compact table (including headers and spacing) exceeds the available terminal columns. Retain origin in verbose/JSON CLI and graphical notices. Size the graphical dialog initially to fit the complete table where the desktop work area permits; preserve scrolling rather than wrap or omit columns. Graphical dialog modality shall be configurable and off by default. Neither modality nor acknowledgment may block PAM completion or desktop initialization.

**FR-UI-002** Provide interactive CLI session listing (own by default), authorized all-session listing, combinable username, UID, host and inclusive minimum session-age filters available to all read roles, verbose details, machine-readable JSON, authorized host/status information, help and version. Default to human-readable tables unless verbose or machine-readable output is explicitly requested; support noninteractive use and readable output without color. Separate repository-local administrative commands from ordinary queries. Sort own-session listings and PAM notices by hostname, username and oldest start first; sort authorized all-session listings by username, hostname and oldest start first. Place unknown or invalid start times last within a group, with deterministic ties. Apply the same order to human-readable and JSON listings. Minimum age shall be elapsed time since the known OS session start as of the repository query timestamp; only sessions with a valid known start meeting or exceeding the threshold match. Preserve authorization, freshness, closing-state handling, and all stored records; do not treat age as idle time, verification age or a removal criterion.

## 8. Robustness, operations and deployment

**FR-070** Host reporting, central reconciliation, login notification, and administrative operations shall have bounded run time, concurrency, retries, and resource consumption.

**FR-071** Crashed, stalled, or unreachable components shall not create indefinitely accumulating processes, nor interfere with the operating system's own session creation/termination.

**FR-072** After failures or restart, the system shall recover through fresh host-initiated inventories while preserving last-known central information until appropriately reconciled.

**FR-073** Newer accepted state shall not be overwritten by older reports after delays, restarts, retries, or reconnects.

**FR-074** Operational health shall distinguish hosts with zero sessions from hosts that are not reporting. Diagnostic information should include latest report/inventory, validation failures, and reconciliation outcomes without exposing unnecessary personal data. Standalone local session-discovery test output shall automatically anonymize identifiable information by default for troubleshooting without changing authoritative reports or authorized session listings. An explicit root-only local diagnostic option may disable anonymization for on-host comparison, with a clear sensitive-output warning; never use it for exported diagnostics.

**FR-TIME-001** Login display is best effort with a configurable end-to-end deadline defaulting to 2 seconds. Login/logout must succeed independently of RollCall availability. Logout shall not wait for network communication. If session information is unavailable, provide a brief login notification where feasible within the deadline. Reporting shall be asynchronous. Staleness and prolonged closing thresholds are informational only and shall never cause removal.

**FR-PKG-001** Provide independently installable server and client RPM packages with a shared common package, built from a single SPEC file, supporting RHEL 8 and 9 with SELinux enforcing, permissive or disabled. SELinux mode is a site decision, not a RollCall prerequisite; retain confinement and label checks when enabled without changing the host's mode. Provide an optional matching rollcall-client-gui RPM containing GUI rendering components and GTK dependencies; the base client must support headless operation without those components. Build client plus GUI and common, server plus common, or all four RPMs (default); use a conditional weak dependency to select the GUI add-on on supported GDM/XRDP installations when available, without requiring it on headless hosts. Preserve configuration and repository data on upgrades. RPM installation and upgrade shall automatically install or replace the matching role-specific SELinux policy modules and restore standard RollCall path labels when SELinux is enabled; final package removal shall remove only the corresponding package-managed module and restore retained path labels without changing SELinux enforcement. RPM installation shall not automatically modify PAM configuration, enroll hosts or modify firewall rules. The historical source-test installer shall support uninstall/cleanup only; new installations use RPMs. Preserve reversible cleanup and unrelated site settings. Explicit client PAM activation remains governed by FR-PKG-002. Provide a separately invoked server-only RPM setup command to configure the standard HTTPS endpoint, validate and provision TLS credentials (including explicitly requested isolated-test TLS), initialize/start the repository through its existing service, and verify successful operation. Preserve existing data and credentials and reject conflicting endpoint configuration. Firewall changes and boot enablement require explicit options; setup must not enroll or modify PAM. Provide deployment and recovery documentation and sample PAM configurations.

**FR-PKG-004** Provide standalone root-only server setup --restart to fully cycle the dedicated repository services, sockets and enrollment authentication helpers without modifying configuration, data, TLS, boot enablement or client state. Provide standalone --uninstall --yes to explicitly stop/disable the server stack, reset server RPM configuration to defaults, remove its setup-managed socket override, and permanently remove the configured offline database and exact SQLite sidecars. Preserve all TLS (including managed test TLS), RPMs, clients, unrelated site files, backups and firewall policy; warn that prior enrollments, sessions and audit records are lost. Normal RPM erase/upgrade remains non-destructive.

**FR-PKG-005** Provide root-only client setup --enable to explicitly enable the configured active reporter at boot, standalone or following successful enrollment and optional PAM activation. Default setup and PAM activation shall not change boot enablement. Standalone enablement shall not restart the service or change enrollment/PAM. Provide standalone root-only client setup --restart to cycle the reporter and its listeners without modifying enrollment, configuration, TLS, signing keys, PAM or boot enablement. Provide standalone --uninstall --yes to deactivate only recognized RollCall PAM entries/hooks, stop/disable the reporter, restore client RPM configuration defaults and delete the local enrollment record, RollCall-pinned CA copy and RollCall-generated dedicated enrollment key pair. Preserve system trust, SSH host keys, externally managed CA/key files, other site files, PAM backups, RPMs and any co-installed server. Do not contact the repository or change its host, enrollment, session or audit records. Explicitly document changed-key recovery and that normal RPM erase/upgrade remains non-destructive.

**FR-PKG-003** Explicit server setup shall reference supplied site-managed certificate, private key and CA paths in place, without copying them persistently or modifying or removing them. Preserve site renewal arrangements, validate the certificate, chain, hostname and key, and retain opt-in managed test TLS via --generate-test-tls and conventional-path setup.

**FR-PKG-002** The separately invoked client setup command shall support explicit PAM activation and deactivation after RPM installation and enrollment, without repeating enrollment. Activation may also be explicitly requested with normal client setup, after successful reporter readiness. Restrict automatic PAM edits to the existing supported service-specific optional session entries and RollCall login hooks, preserve unrelated site configuration, make repeated invocation safe, and allow deactivation without an active reporter. Do not change shared authselect stacks or activate PAM during RPM installation/upgrade.

## 9. Design decision register (remaining implementation gates and resolved items)

**OPEN-001** **Selected; standalone discovery implemented and live validated (Phase 6); reporting and PAM integration outstanding (Phases 7/9).** Phase 6 implements [local discovery](docs/session-discovery-design.md) using the existing vendor sd-bus library, typed read-only logind collection, explicit completeness and signal hints. Required SSH/console/GDM/XRDP enumeration and event coverage was demonstrated on RHEL 8.10 and RHEL 9.8, with owner-confirmed loginctl comparison. Resolve any newly identified coverage gaps before release. Intermittent RHEL 8 discovery deadlines under activity remain a reporting-integration follow-up; opportunistic live complete-empty observation remains open. PAM validation remains Phase 9.

**OPEN-002** **Architecture selected; integration outstanding (Phases 7–11).** HTTPS REST/JSON with TLS validation, SSH-host-key challenge-response, password-authenticated HTTPS enrollment and trusted read-only user attestation are approved. Phase 4 [defines](docs/authentication-design.md) domain-separated single-use host signatures, vendor-packaged cryptography, bounded expiring challenges without bearer tokens, local trusted key management and read-only attestation/query binding. Phase 5 defines the versioned [HTTPS and local API](docs/transport-design.md), approved vendor Apache/mod_wsgi, bounded transports and separate proxy/local IPC. Privileged signer delegation, actual TLS deployment, socket permissions and real platform verification remain Phase 7/9/10/11 gates.

**OPEN-003** **Architecture selected; implementation details outstanding (Phases 2–5).** Phase 2 defines the initial SQLite schema, migration and operating settings (DEV-013; [storage design](docs/storage-design.md)). Phase 3 defines the internal [reconciliation/report contract](docs/reconciliation-design.md), verified-instance decision interface and ordering/fencing rules. Phase 4 adds authenticated local enrollment, conflict holds, independently approved exact boot transitions and schema 3. Phase 5 implements the API and protected local IPC core; trusted OS evidence acquisition, actual deployment and capacity verification follow.

**OPEN-004** **Policy selected; implementation details outstanding (Phases 3–4/10).** Group defaults, cumulative privileges, local root exception and required administrative removal reason/audit are approved. Phase 3 defines an atomic administrative generation fence and audit model; it preserves audit records pending an authorized operational retention policy. Phase 4 uses uncached NSS primary/supplementary group resolution and kernel Unix-socket peer credentials, with local-only session administration and PAM-authenticated routine HTTPS enrollment as the sole remote human write; root enrollment requires membership. Phase 5 adds bounded NSS work and distinct local/proxy sockets; protected socket deployment, operational audit retention, limits and maintenance remain Phase 10/11 gates.

**OPEN-005** **Defaults selected; implementation details outstanding (Phases 5/7/9).** Use DEV-TIME-001. Phase 5 establishes provisional central capacity/transport limits, frame deadlines and authenticated client total deadline. Define reporter queue limits, jitter algorithm, deployment capacity and precise freshness presentation without treating thresholds as removal criteria.

**OPEN-006** **Resolved for initial release.** Only FR-REMOVE-001 conditions permit removal. No automatic age-based fallback or other unapproved fallback criterion.

**OPEN-007** **Architecture selected; implementation details outstanding (Phases 6–10).** Minimal native PAM bridge approved on 2026-12-20; the first stage implements nonblocking lifecycle hints; the second implements the authenticated own-session login query and deferred terminal notice handoff; the third adds a graphical handoff candidate with additional logind session correlation and configurable GTK3 modality. See [Phase 9 design](docs/pam-integration-design.md). Service-stack placement verification, identity correlation, graphical/terminal delivery and timing, diagnostics and supported deployment lifecycle remain outstanding. Modality defaults off and the client INI setting login.dialog_modal is defined in Phase 1; the RPM split and single SPEC are approved.
