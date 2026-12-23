# Phase 9 — PAM integration (staged implementation)

The owner approved a minimal native PAM bridge on 2026-12-20. The
substantive RollCall application remains Python. A single native shared
object, `pam_rollcall.so`, is built against the target system's PAM headers
and libc; it does not embed Python, read credentials, access the database,
or make network requests. Red Hat's existing `pam_exec.so` was evaluated,
but the native bridge permits tighter control over the PAM transaction
and bounded IPC without launching an external process per callback.

## 1. Compatibility and build gate

The approved runtimes remain RHEL 8.10/Python 3.12 and RHEL 9/Python 3.9;
source remains compatible with Python 3.9–3.12. Red Hat lists `pam` and
`pam-devel` for [RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/package_manifest/baseos-repository)
and [RHEL 9](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/package_manifest/index).
Use the distribution compiler and development headers (`gcc`, `make`,
`pam-devel`); the production runtime needs vendor PAM and libc, not those
build packages. Linux-PAM session entry points are documented in the
[pam_sm_open_session manual](https://man7.org/linux/man-pages/man3/pam_sm_open_session.3.html).
Linux Unix datagram credentials and nonblocking flag semantics are
documented in [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)
and [recv(2)](https://man7.org/linux/man-pages/man2/recv.2.html).
The Python listener uses only the standard library. No new Python
framework, daemon or third-party runtime dependency is introduced.

On an isolated build system with the approved vendor RPMs available:

```bash
make -C pam
file pam/build/pam_rollcall.so
nm -D --defined-only pam/build/pam_rollcall.so
```

Build for each target architecture and RHEL major release; verify loading
and SELinux policy on the target. The above only builds an artifact in the
checkout; it neither installs nor modifies PAM. CI compiles the bridge
against distribution Linux-PAM development headers; native fixtures also
exercise callbacks without an actual PAM transaction. The source-test
installer installs this artifact and enables PAM entries only with explicit --pam-test opt-in and confirmation.

## 2. Implemented first stage: lifecycle notifications

- `pam_sm_open_session` and `pam_sm_close_session` emit one byte (`O` or
  `C`) over a nonblocking, close-on-exec Unix datagram socket and return
  `PAM_SUCCESS` regardless of delivery. No fork, NSS lookup, sleep,
  acknowledgment, authentication conversation, response or retry.
- The module checks real and effective UID 0. PAM configuration, owned by
  the system administrator, selects the socket (default
  `/run/rollcall/pam-hint.sock`, test path
  `socket=/run/rollcall-test/pam-hint.sock`). Never derive it from the
  user's environment. Use a local protected runtime path.
- The existing reporter owns the mode-0600 socket inside its already
  validated root-protected runtime directory, under its exclusive
  reporter lock. Authenticate **each datagram** using Linux kernel
  `SO_PASSCRED`/`SCM_CREDENTIALS`; reject nonroot senders, malformed/
  truncated messages, unexpected controls and close any ancillary FDs.
- One intake thread, a finite kernel datagram queue and the existing
  one-bit `Reporter.wake()` flag; no per-event workers or persistent
  queues. A stale path must be a root-owned private socket before removal.
  A missing/failed listener does not disable periodic reporting or CLI
  access. There is no response, identity claim or signing operation.
- Both callback types are **only hints** to re-observe logind. A close hint
  cannot establish absence, force a termination report or bypass backoff.
  Dropped, repeated, premature or reordered hints are repaired by
  repeated authoritative captures and periodic full inventory.

Lifecycle messages contain no identity or session information; reporting
remains independent of the notification request described below.

## 3. Implemented second stage: authenticated login query and terminal handoff

The optional terminal notice path acts only on open_session for login and sshd;
PAM_SILENT suppresses notices, and close_session still sends only a
nonblocking lifecycle datagram. The native bridge retrieves PAM_USER
and PAM_SERVICE through the PAM API, never from the environment.
A root-only, mode-0600 Unix stream socket (pam-login.sock) accepts
a bounded binary frame: big-endian u16 username byte length (1–256),
u32 remaining milliseconds, then UTF-8 username. The native client uses
nonblocking connect/read/write with one monotonic deadline and verifies
the root peer with SO_PEERCRED before sending the username. The reporter
checks root peer credentials before parsing, independently resolves the
exact username and UID via a bounded NSS worker, and submits a fixed
own-sessions-only signed read. No caller-selected query scope or operation.
It rejects mismatching usernames, identities and repository projections,
including any other user's record. Current-login exclusion is deliberately
omitted until reliable OS correlation is available.

The root listener and separate user notice-claim listener each have two
worker slots and no pending executor queue; both are independent of
ordinary CLI queries and reporting. The reporter renders bounded escaped
plain text showing known session host, ID, service, state, idle hint,
freshness and origin, with explicit coverage limitation and a last-known
timestamp. It retains closing/unverified sessions and reports additional
rows rather than silently omitting them. Query failure yields an unavailable
notice, never an empty inventory. A response contains only a 64-character
random opaque token. The reporter retains at most 128 notices in memory
for at most 60 seconds of accessibility, keyed by token and the exact
verified username/UID. Expired entries are discarded on access/issue;
no disk spool, session data, credential or signing API is exposed through
PAM. The native bridge sets ROLLCALL_LOGIN_TOKEN in PAM's environment,
or the non-sensitive unavailable marker on failure.

A separate mode-0666 pam-notice.sock accepts only the fixed notice operation
with that token. It authenticates the connected Unix peer UID and verifies
the exact NSS identity again; wrong UID/name, unknown, expired, or already
consumed tokens disclose nothing. The token selects a notice, not an
identity or scope. Successful redemption consumes it once. A same-UID
user could intentionally transfer their own token between sessions; that
is not proof of OS session identity and cannot expose another account.
Current session exclusion is not attempted. The token may be lost if a
login application does not propagate PAM environment to its user process.

### SSH live-test follow-up

The initial combined-host SSH test returned an unavailable login notice
although the ordinary list succeeded. The exact failure stage has not yet
been established. PAM and CLI now share a small NSS subprocess without
loading HTTPS/cryptography in the identity worker; the terminal helper
does not import the privileged reporter path. The PAM name may be an alias
only if the OS NSS forward lookup returns the canonical account and the
canonical name, UID and primary GID round-trip exactly. No string folding,
domain stripping, UID-only match or guessed identity. The same canonical
pair must redeem the token. Default budgets remain 1.5 seconds native and
0.5 seconds deferred; a small reserve within the first budget allows
returning the token. A successful login notice starts directly with the compact coverage/data-as-of line instead of a greeting. It renders the standard list table,
omitting UID and OS state columns (available with rollcall list --verbose or --json), limited to 20 rows and bounded field lengths with explicit truncation;
GTK uses monospace text without wrapping to preserve alignment and retains
ORIGIN. For interactive terminal notices, the reporter prepares two bounded
text variants from the same authorized rows, using shorter SID, FRESH and
TTY/DISP headings and computing the full aligned table width including column
headings and spacing. The terminal helper reads the actual PTY width (80
columns if unavailable) and includes it as an optional integer columns field
in the token claim. The reporter chooses the originless variant only when the
complete table exceeds that width; an exact fit retains ORIGIN. Older claims
without columns use the fallback. Width is a presentation hint, not an
identity assertion; invalid values do not consume tokens, and the graphical
claim does not accept a width. Authorization, one-use redemption and deadlines
remain unchanged. CLI output follows the same width rule, while explicit
--verbose and --json retain the full origin.

The owner reported a successful SSH login notice after loading a narrow
local CIL module and changing both private PAM socket labels from
`var_run_t` to `rollcall_test_pam_socket_t`. The source-test installer
automates socket-file write for selected SSH and GDM stacks (`sshd_t` and `xdm_t`), plus the live-observed datagram `sendto` permission toward `unconfined_service_t` for the selected domains. An SSH client-only host subsequently reported an additional denial: source sshd_t, target unconfined_service_t, class unix_stream_socket, permission connectto, despite correct private socket file labels. The owner verified that granting it resolved SSH login delivery, and added the equivalent xdm_t rule for GDM testing, which uses the same private PAM login socket. The installer grants the stream permission only to selected SSH/GDM service domains. The owner also confirmed all four login types on a RHEL 8 combined host after applying the console local_login_t socket-file write, datagram sendto and stream connectto permissions. These are included only when the login stack is selected; a separate signull denial concerned SSH processes and is not granted. These peer-domain permissions are broader than one RollCall socket, explicitly restricted to the isolated test installer and its confirmation; production needs a dedicated reporter domain or equivalent socket confinement. The installer installs
persistent contexts for those paths and starts the reporter with
`--restore-pam-contexts`. Once the reporter holds its root-owned lock and
binds its current listeners, it runs vendor `restorecon` on only the two
private sockets with a two-second startup bound. Relabel failure is logged
without stopping normal reporting; installer activation requires both
labels. No speculative permissions are added for XRDP domains or process signaling.
Uninstall removes the corresponding context rules and reserved priority-400
module, including a previous manual copy. Automatic install/restart/uninstall
on each real RHEL target remains to be tested.

Fixed terminal failure categories distinguish PAM identity, socket
connection, peer verification, handoff/deadline, repository query/validation
and local claim. On a test host, inspect only fixed reporter messages:

```bash
sudo journalctl -u rollcall-test-client.service -b -o cat | grep -F 'PAM notice:'
```

If the socket connection category occurs, look locally for AVC denials
related to the test sockets; report only the source/target domain types
and denied permission. Never disable SELinux or share raw audit data.
No credentials, usernames, UID, tokens or exception text are included in
the category. A successful ordinary query does not establish the PAM path
can complete within its shorter budget. Retest on both RHEL versions.

### Terminal delivery, deadlines and current limits

Do not call arbitrary PAM conversation callbacks from a privileged
module: the login application's callback cannot safely be forced to
return by a RollCall timeout. The user-side login_notice Python module
instead claims the token after login, only on an interactive terminal
(stdin and stdout are TTYs), and writes best-effort to a nonblocking
controlling terminal. No terminal text is sent through PAM, printed to
a redirected stream, or transmitted by SCP/SFTP. The example profile
fragment in config/pam/rollcall-terminal.sh.example invokes this helper
only for interactive shells and clears the token afterward. The unprivileged
helper checks the login shell's absolute HOME (NSS home fallback) for
`.hushlogin` before claiming the token or displaying even a failure message.
It consumes the local environment token regardless; if the quiet-login
preference cannot be determined, it stays silent. This applies to console and
SSH regardless of PAM_SILENT; graphical delivery, reporting and explicit
queries are unchanged. A production
launcher and profile packaging remain to be finalized; shell-specific
and SSH environment propagation must be verified in live tests.

The default native notice budget is 1,500 ms (within the configured
2-second login display budget); the example profile confines helper
execution, including Python startup and local claim, to at most 500 ms
using coreutils timeout with a 400-ms TERM/100-ms KILL interval.
Neither step waits for acknowledgment. The reporter honors the lesser
of its configured display deadline and the native request budget;
individual network/NSS calls use the remaining time. PAM module option
timeout_ms can override the native budget (1–60,000 ms). For a nondefault
deployment budget, keep the module timeout and profile helper timeout
within the configured aggregate; production packaging must align these
settings. This bounds RollCall-controlled active waits, not OS scheduling,
shell startup, or arbitrary application behavior. If either budget expires
there may be only an unavailable marker or no notice. The optional
query can run even for authenticated noninteractive SSH, because the
PAM hook may precede PTY allocation; no output is emitted into those
sessions. Live measurements and visibility are not established by
mock tests.

### Implemented third stage: graphical handoff candidate

The optional native notice request also recognizes gdm-password, xrdp-sesman
and xrdp (not the GDM greeter or unrelated services). The high bit of the
username length denotes graphical delivery; the terminal wire format remains
unchanged. The separate ROLLCALL_GRAPHICAL_TOKEN environment variable avoids
terminal profile consumption. The same authenticated own-session query,
two-slot listener and bounded 60-second one-use store are reused. Only a
verified nonroot graphical session receives a token: the root peer PID must
belong to a logind session of the verified UID, service, user class, X11 or
Wayland type and active/online state. The bounded subprocess uses
[sd_pid_get_session](https://www.freedesktop.org/software/systemd/man/247/sd_pid_get_session.html)
and the existing logind D-Bus adapter (ID, start timestamp and bus/logind
epoch). Newer sd-login start-time APIs are not required. On graphical claim
the same independent lookup normally matches the original session, in addition
to matching the exact NSS username and UID. A terminal token cannot be redeemed
as graphical or vice versa. No use of DISPLAY, XDG_SESSION_ID or a claimed
username as identity.

On a RHEL 9 client the owner confirmed that even a desktop terminal has no
direct logind session association. The vendor [sd-login API](https://www.freedesktop.org/software/systemd/man/252/sd_pid_get_owner_uid.html)
documents user-manager-launched graphical applications outside session scopes.
The owner explicitly approved a constrained fallback: only for an
asynchronous graphical claim whose direct lookup returns ENODATA (no session),
verify the kernel-derived peer's manager owner with sd_pid_get_owner_uid,
then capture the same UID's logind session membership and properties twice
within the existing bounded worker. Different UIDs and definite terminal
sessions do not create ambiguity. All potentially graphical sessions, including
closing and not-yet-classified graphical services, count toward uniqueness.
Require exactly one stable active/online, supported graphical user session;
recheck missing direct association, manager owner, and logind epoch. The
result must match the original directly verified token session ID, timestamp
and epoch, and exact NSS identity, before one-use redemption. A direct
mismatch, any other PID lookup error, unstable or ambiguous capture, unknown
owner, missing or expired token, or other verification failure denies release.
No fallback at PAM issuance or for console/SSH claims. No selecting a different
session or guessing based on user-provided environment. A verified claim of a
query-failure token displays unavailable, not an empty inventory.

The illustrative config/pam/rollcall-graphical.desktop.example invokes a
user-side launcher, never executed by PAM. The launcher only claims a token
when a graphical display variable is present and it is running without
elevation; those variables are capability hints, never identity. The claim
uses a separate fifteen-second absolute deadline beginning at local claim
acceptance; initial request intake retains the configured terminal claim
limit (at most 500 ms). The graphical budget is outside PAM and does not
extend synchronous login or terminal claim timing. Only asynchronous graphical
claims permit up to ten seconds for the NSS worker (a live lookup took about
5.5 seconds); other paths retain the one-second cap. The worker still uses
the earlier of its cap or the overall deadline. The launcher passes the escaped plain text and centrally
configured modality over a private stdin pipe to an isolated Python GTK3
worker; no sensitive text in argv, environment, files or logs. The worker
uses the existing vendor GTK3 library through standard-library ctypes, not
a Python binding that may be unavailable for Python 3.12 on RHEL 8. No new
Python dependency; GTK3 is needed only for graphical clients and is required by the optional `rollcall-client-gui` RPM, not the base client. The worker
lifetime is capped at 120 seconds including toolkit startup; the desktop
startup hook must run asynchronously, not wait for dismissal. The scrollable
dialog measures the complete plain-text notice with the widget’s [Pango layout](https://docs.gtk.org/gtk3/method.Widget.create_pango_layout.html) and caps its initial width to the primary (or first) monitor’s [work area](https://docs.gtk.org/gdk3/method.Monitor.get_workarea.html), allowing room for scrollbars and window decoration. The previous 720-pixel default remains the minimum where space allows and a fallback if monitor information is unavailable. The window manager controls placement. Long rows remain scrollable and unwrapped. The dialog uses the administrator's [login] dialog_modal setting (false by
default) with the documented [GTK3 modal hint](https://docs.gtk.org/gtk3/method.Window.set_modal.html).
This is application/window-manager modality, not a desktop lock or enforced
acknowledgment. GTK's ordinary main loop avoids gtk_dialog_run's implicit
modality. No privilege elevation or root display access.

The owner confirmed token issuance at GDM PAM intake, token presence in
the desktop terminal, the configured autostart launcher, and direct GTK
dialog rendering; automatic and immediate manual launcher delivery did
not show the notice initially. After diagnosis of the approximately 5.5-second NSS lookup and the increased asynchronous claim/worker budgets, the owner confirmed that the GDM popup appeared and automatically dismissed in nonmodal mode; its initial width was slightly insufficient. Monitor-aware sizing addresses that presentation issue. The owner subsequently confirmed SSH, console, GDM and XRDP on a RHEL 8 combined host after manually correcting SELinux rules; RHEL 9 SSH on a client-only host succeeded but GDM failed at missing direct logind association. The constrained user-manager fallback addresses the latter without relaxing issuance or ambiguous-session refusal. Graphical delivery has not yet passed the full RHEL matrix. Fixed diagnostic stages remain on both sides. The
launcher logs to the system journal with tag rollcall-graphical and can
also print the same fixed categories on stderr via --diagnostics.
The reporter logs graphical claim receipt, peer identity, no logind
association versus other correlation failures, token/session rejection,
and delivery; the GTK worker returns failure if initialization or dialog
creation fails. No identity, token, session data, raw exceptions or
paths appear in diagnostic message text.

After a fresh GDM login, inspect (from an existing admin session):

```bash
sudo journalctl -t rollcall-graphical --since "3 minutes ago" -o cat
sudo journalctl -u rollcall-test-client.service --since "3 minutes ago" -o cat | grep -E 'PAM notice:|PAM graphical'
```

If no dialog appeared, run as the graphical desktop user within 60
seconds of a fresh login:

```bash
/opt/rollcall-test/bin/graphical-notice --diagnostics
```

Report only the fixed diagnostic messages, not session contents or token
values.

Desktop startup mechanisms are an explicit integration gate: a GNOME
autostart launched by a shared systemd user manager may not belong to the
PAM logind session, or may not inherit the token; XRDP may establish the
graphical type only after PAM. In those cases this candidate deliberately
does not deliver, and the eventual deployment must use a verified
session-local startup hook rather than weakening the correlation check.
A copied token, ambiguous association, missing toolkit, exhausted budget,
unavailable display or slow dialog must not block login or cause repeated
delivery. The example is installed only by explicit source-test opt-in, and actual GDM/XRDP
visibility has not yet been established. A new desktop is not the same as
a reconnect to an existing XRDP session; verify reconnect does not repeat
a consumed notice.

## 4. Isolated live validation plan

No login PAM changes by default. Use the RPM-installed setup --enable-pam or --disable-pam options (explicit client --uninstall --yes also uses the protected deactivation procedure before resetting enrollment) and [current acceptance checklist](rpm-deployment.md#phase-10c-acceptance-checklist). The following source-test stack examples are historical design references only; the source installer is retired for new installs. The separate repository PAM enrollment service authenticates enrollment accounts and does not open login sessions or activate the client PAM module. Before any isolated test, keep an
independent access/recovery path and back up the specific service
configuration; review the local stack and the systemd-logind integration.
Use the module as an optional **session** entry only, after required
authentication/account checks and the service's systemd session setup
where present; do not add it to global authselect-managed stacks or
greeter/failed-authentication paths. Example for an explicitly approved
test stack, using an administrator-installed root-protected module:

```text
session optional /absolute/path/to/pam_rollcall.so socket=/run/rollcall-test/pam-hint.sock
```

This example is lifecycle-only. The optional terminal notice test adds
`notice_socket=/run/rollcall-test/pam-login.sock timeout_ms=1500` to the
login and sshd test stack lines and an explicitly installed interactive
profile helper invoking rollcall.client.login_notice with
`--socket /run/rollcall-test/pam-notice.sock`. Select the existing approved
Python interpreter and protected source path. For graphical tests only, use the same optional session entry after
pam_systemd in the isolated gdm-password/xrdp-sesman stack and a protected
user-side launcher invoking rollcall.client.graphical_notice with
--socket /run/rollcall-test/pam-notice.sock from a session-local asynchronous
startup hook. The sample .desktop entry is a candidate, not proof of
session-local execution. Do not deploy these examples to production.
No live PAM changes are required for ordinary CI. Test console, sshd,
GDM password login and xrdp-sesman independently on RHEL 8 and 9. Check
that opening, closing, overlapping, repeated and premature callbacks
lead only to authoritative observation and that closing sessions remain
until confirmed absent. Stop the reporter or simulate unavailable IPC;
verify successful normal login/logout and no extra output or delay.
Test noninteractive SSH, SCP/SFTP, repeated XRDP reconnect, and restore
each original service configuration after testing. With SELinux enforcing,
record any denial rather than bypassing policy. Production PAM packaging
and rollback remain Phase 10/11 gates. Validate login/SSH token propagation and terminal visibility,
normal login with unavailable repository, noninteractive/SCP/SFTP
silence, identity-bound redemption, and measured deadline. For the graphical path verify on each RHEL release: GDM Wayland (and X11
if supported), XRDP fresh login, disconnect/reconnect, separate simultaneous
users, login while the same user is also logged in by SSH, default nonmodal
and explicitly modal hint, missing toolkit/display, delayed desktop startup
past the token lifetime, expired/consumed token, wrong OS session and
unavailable repository. Confirm that startup/acknowledgment never delays PAM
or the desktop. Record absence of a dialog as a failed delivery integration
test, even if login succeeds; do not infer visibility from helper exit status.
Record only anonymized correlation/visibility outcomes.
