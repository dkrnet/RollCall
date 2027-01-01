# Phase 8 — command-line utilities and authorized reporting status

Reuse Python 3.9–3.12 standard-library argparse, Linux Unix stream
SO_PEERCRED, protected sockets, SQLite, and the existing approved vendor
PyCA/HTTPS adapters. No new required RPM, framework, or privileged daemon.
The CLI and helper are compatible with the approved RHEL 8.10/Python 3.12
and RHEL 9/Python 3.9 targets; installed systemd/SELinux integration is a
separate gate.

## Interfaces and trust

The existing root reporter owns /run/rollcall/query.sock (or configured
runtime directory), separate from the repository admin and proxy sockets.
It accepts exactly one version-1 query frame per connection, at most 4096
bytes; no claimed identity, caller-selected operation/proof/host, or mutation.
The socket is root-created in a root-protected directory and mode 0666:
permission to connect is not authorization. The helper obtains the connecting
kernel UID, resolves the exact local NSS username/UID in a bounded one-second
child, and signs only an AttestedQuery bound to the enrolled host and that
identity, using the existing validated HTTPS client. Two independent bounded
read workers, finite backlog four, no executor queue. Reads never delay the
single-flight report loop, and do not share its sequence numbers. The entire
accepted read uses the configured report deadline (default five seconds),
including framing, NSS, proof, network, and response; client has its own
five-second deadline. Failure is explicit; no cached session data. A compromised
privileged enrolled host can falsely attest identities for centrally authorized
reads, never human writes. PAM identity intake remains Phase 9; do not trust
PAM environment variables or substitute arbitrary user identity via this socket.

The server RPM installs the rollcall-admin launcher only on repository
(server or combined) hosts. rollcall-admin uses only the root-created repository-local admin.sock via the
existing bounded local protocol. The central service alone checks kernel peer
roles and mediates every mutation; no direct DB access, no remote route for session or credential administration. Routine HTTPS enrollment is separate.
A local admin CLI read uses the same central role check; repository-local
root may use --all even when its NSS account cannot be resolved, but enrollment and credential operations require enrollment group membership even for root. Initial server setup applies the role-group ACL to the local socket. No local write
is automatically retried after an uncertain response.

## Syntax and output

* rollcall list [--all] [--user NAME] [--uid UID] [--host UUID-or-exact-name] [--min-age AGE]
  [--verbose] [--json] (default command: list)
* Both list commands accept --min-age AGE (nonnegative whole seconds by default, or integer followed by s/m/h/d/w, e.g. 30m, 8h, 7d). This is inclusive elapsed age from the known OS start time as of the repository query timestamp, not idle or freshness age. Unknown, future, negative or post-verification start times never match; zero matches all valid known starts. Closing/stale sessions remain eligible with the existing state/freshness. Combine with other filters, --json and --verbose for all authorized read roles; never grants all-read, modifies records or affects login notices.
* rollcall hosts|status [--all] [--host UUID-or-exact-name] [--verbose] [--json]
* rollcall enrollment-info (root-only; outputs local derivative/boot and
  available attributes, never raw machine ID or private key). This is intended
  for trusted administrators preparing independently verified public keys.
* Both CLIs support --socket PATH (absolute, root-owned socket and root-protected
  ancestors without symlinks), --timeout SECONDS (bounded
  to 60), --help, --version. Global options precede the command.
* rollcall-admin list|hosts|status have the same read flags, plus enroll,
  rotate, revoke, enable, disable, approve-instance, enrollment-status and
  remove. See their --help. Enroll/rotate read one bounded public-key file,
  never a private key. All host-specific admin commands accept an exact stored hostname, FQDN or UUID with --host. Names are case-sensitive and must uniquely match one enrolled host (including disabled hosts); no match returns not_found, multiple matches return ambiguous_host (exit 5). Use an exact UUID to disambiguate. Resolution occurs within the authorized operation's transaction and writes/audits use the resolved UUID. Bulk removal
  requires an explicit scope (--all-host or --user + --uid) and explicit --confirm
  in interactive and scripted use; there is no blocking confirmation prompt.
  Individual removal requires --boot and --session. Routine enrollment
  defaults the audit reason to "Initial host enrollment" when --reason is
  omitted. Duplicate-machine enrollment and every other write require an
  explicit --reason. Boot approval requires --prior-boot or --no-prior-boot and explicit
  --confirm-independent-verification (operator/provisioning must actually
  verify continuity). No OS termination. Routine client setup uses the separate opt-in HTTPS enrollment API with repository PAM password/account checks and group membership; see [RPM deployment](rpm-deployment.md#client-and-pam). The local CLI remains available for manual enrollment and conflict recovery.
* Success exit 0; invalid CLI arguments exit 2; authentication/authorization
  denied exit 3; unavailable, timeout or uncertain remote result exit 4;
  rejected request exit 5. JSON success and error carry version 1 and
  explicit ok/result or ok/error; errors are not empty inventories. Mutation
  response loss is explicitly uncertain; verify state before retrying.
* Human-readable session output defaults to a compact table without UID or OS state columns at every terminal width; both fields remain available with --verbose and --json. Compact headings use SID (session ID), FRESH (verification freshness), and TTY/DISP (terminal or display). Include ORIGIN when the longest aligned table line (including headings and inter-column spacing) fits the terminal; omit it otherwise, with a fallback of 80 columns when width is unavailable. Remaining wide rows may wrap rather than silently switching formats. Verbose and JSON retain origin. Explicit --verbose enables detailed output and wrapped labeled rows on narrow terminals. No ANSI/color; escape control/non-ASCII
  characters in human-readable fields. --verbose shows full composite key,
  host name, timestamps, remote/terminal/display, state, idle and freshness. Human-readable idle durations use HH:MM:SS, with an elapsed-day prefix for durations of 24 hours or more (e.g. yes (2d 03:04:05)); retain yes/no/unknown and calculate only through the last OS verification. The shared PAM table uses the same format;
  JSON always contains authorized details, not anonymized diagnostics.
  The coverage line uses the concise wording `Coverage: …; data as of …`, preserving scope and the repository timestamp. Session list order: own listings (including PAM notices) by displayed hostname, username, then oldest valid start first; --all listings by username, hostname, then oldest valid start first. Host and user names sort case-insensitively, with FQDN or UUID fallback for unnamed hosts. Unknown/invalid start times sort last within the group; exact names, UID and composite session key deterministically break ties. JSON and human output use the same order. Host/status lists and legacy session-only responses retain their existing order.
  Actual hostnames are display/selection attributes, not identity credentials.
  Exact hostname/FQDN read filters may match multiple hosts; administrative selectors must match one UUID.

## Central projection and coverage

Extend existing signed QuerySpec with an optional view (list/hosts/status)
and exact host_name, plus optional list-only min_age_seconds. Legacy four-field session-only and six-field view queries and their digests remain accepted; omit min_age_seconds when unset. All active filters are bound to the signed read digest.
Existing legacy response stays sessions-only. Extended response contains
as_of_us (repository clock), scope, coverage, hosts and sessions (list only).
Central role checks and exact username/UID scope precede filters. Only
all-read-authorized --all queries may disclose every enrolled host, including
zero-session, disabled, unreported or stale hosts; own queries expose host
details only for hosts with matching own sessions, never unrelated hosts or
other users' counts. Own coverage is explicitly limited, even when empty.
Host counts are matched authorized sessions, not necessarily total sessions. Minimum age applies an inclusive parameterized SQL start cutoff using the same as_of_us as the projection, after authorization and before result/body bounds. Counts and limited coverage reflect the filter. New age-filter requests require updated CLI, helper and repository; unfiltered requests keep the existing wire shape.

For current-boot reporting, show latest accepted report and complete inventory
receipt. A host is disabled, held, unknown (no current report), incomplete
(no complete snapshot in its live generation), stale (receipt or complete
inventory older than configured threshold, or clock anomaly), or recent.
A recent zero count means zero known matching sessions after recent complete
inventory; never infer zero from failure or silence. Coverage is recent only
for an all-host, unfiltered, all-read query with at least one enrolled host
and all hosts recent; otherwise limited or incomplete. All results are
last-known, not guaranteed current. Session freshness uses central receipt
time, recent OS verification (clock anomalies are unverified) and host coverage; separately expose OS observed/verified timestamps
and idle hint/idle-since. Do not deduce disconnect/termination from idle or
freshness, or manufacture closing-transition time. Max 10,000 sessions/hosts
and existing 8 MiB response budget; no silent truncation.

Phase 8 acceptance: deterministic parser, presentation and authorization tests,
including real signed isolated API and local peer tests, no PAM changes.

### Owner-confirmed source deployment baseline (2026-12-20)

| Repository (also reporting locally) | Remote clients | Owner result |
| --- | --- | --- |
| RHEL 9 | One RHEL 8 and one RHEL 9 | Working as intended |
| RHEL 8 | Two RHEL 9 | Working as intended |

The owner confirmed successful client enrollment, host/session reporting and
authorized CLI access in the two basic topologies. On the RHEL 8 repository
the first HTTPS probe failed, but manual curl returned HTTP 400 with the
expected invalid-request response; rerunning the installer succeeded. PR #48
adds a bounded readiness retry; its effect on a fresh live installation
remains unverified. The current change restricts the administrative launcher
to repository hosts; live verification of that change also remains pending.
These reports establish basic cross-version source-test operation, not all
failure/recovery, privilege-denial, reboot, or RPM acceptance cases.
Phase 7 RHEL activity/deadline follow-up and remaining end-to-end vendor
TLS, service, SELinux and CLI checks remain live integration gates.

