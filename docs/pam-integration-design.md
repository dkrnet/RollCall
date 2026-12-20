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
installer does not install this artifact or alter PAM.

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

This stage intentionally does not provide login display or attest a PAM
user. There is no user or session information in the native message.
Neither terminal output nor graphical delivery is enabled yet.

## 3. Next stages: login notification identity and presentation

Use a separate bounded protected local request/reply interface, not the
public query socket accepting arbitrary identities. Establish the
authenticated PAM transaction username via PAM API (not environment);
the privileged reporter independently checks the exact NSS username/UID
pair before a fixed own-sessions-only signed query. Current-session
exclusion requires reliable OS correlation; retain ambiguous matches.
The existing reporter's CLI formatting and authorization remain in use.

The configured display deadline (default 2 seconds) must bound
synchronous identity resolution, IPC and query. A PAM application's
conversation callback is outside RollCall control: do not claim an
arbitrary callback can be forcibly timed out safely inside the login
process. Confirm console/SSH conversation behavior and noninteractive
SSH/SCP/SFTP silence before enabling presentation; use only information
messages and never require acknowledgment. Logout remains one-way.

GDM and XRDP presentation must run outside PAM as the logged-in user,
with bounded deferred delivery, exact session association, and
nonmodal default. A modal dialog must not delay desktop initialization.
The GUI toolkit, per-session handoff and timing remain next-stage design
and live acceptance work; no GUI dependencies selected by this stage.

## 4. Isolated live validation plan

No automatic PAM changes. Before any manual isolated test, keep an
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

The example is for lifecycle-only validation, not production deployment.
No live PAM changes are required for ordinary CI. Test console, sshd,
GDM password login and xrdp-sesman independently on RHEL 8 and 9. Check
that opening, closing, overlapping, repeated and premature callbacks
lead only to authoritative observation and that closing sessions remain
until confirmed absent. Stop the reporter or simulate unavailable IPC;
verify successful normal login/logout and no extra output or delay.
Test noninteractive SSH, SCP/SFTP, repeated XRDP reconnect, and restore
each original service configuration after testing. With SELinux enforcing,
record any denial rather than bypassing policy. Production PAM packaging
and rollback remain Phase 10/11 gates. The subsequent notification stage
adds the two-second presentation, authorization, desktop readiness and
modal/nonmodal live tests required by FR-PAM-002/004 and RT-UI-001.
