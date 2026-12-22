# Phase 7 — host reporting service

The existing Python 3.9–3.12 baseline, supervised logind worker (validated on
RHEL 8.10/Python 3.12 and RHEL 9.8/Python 3.9), vendor PyCA cryptography
and HTTPS client are reused. No additional required RPM, Python library,
database or daemon is introduced. Linux flock, Unix signals, procfs and
standard Python APIs are available on both targets. Optional installed vendor
iproute and NSS provide corroborating host attributes; their absence is not an
authentication failure. Installed systemd, SELinux and RPM integration remain
Phase 10; the PAM bridge and stack placement remain Phase 9.

## Reporting and recovery

One foreground root service (access to the SSH private key and logind) holds
an exclusive nonblocking lock in a root-owned private runtime subdirectory.
Only the root-owned local configuration identifies the enrolled host UUID,
HTTPS origin, private-key path and optional CA bundle (custom files and all
ancestors must be root-protected; no symlinks). The reporter exposes no enrollment or privileged network human operation. The separate RPM setup command uses the opt-in repository HTTPS enrollment API; host reporting retains its signed proof. Read local machine and boot
identifiers directly, derive the machine identifier with the approved HMAC,
and use the exact signed boot UUID. Do not log those identifiers or keys.

Acquire an authenticated server generation before capturing any report.
Startup, restart, ambiguous delivery, fencing, source discontinuity or capture
failure discards the transient baseline and obtains a fresh generation and
complete inventory; never relabel old observations into a new generation.
A complete empty inventory is valid; incomplete captures are discarded even
if positive rows are available. A periodic full inventory also repairs missed
events. No local persistent session inventory or report spool exists.

Use one serialized collection/sequence/send loop, no concurrent outbound
calls. Compare complete consecutive captures within one source epoch. Use
the existing bounded signal-wait capture (up to one second waiting, included
in the configured discovery deadline), followed by a fresh comparison;
signals are hints only. Root-only SIGUSR1 to the service main process is the
local lifecycle hint interface: no PID, user, state, or session supplied by
callers is trusted as evidence. Coalesce repeated hints in one flag; do not
wait for network in the sender. Phase 8 adds a distinct root-created local query socket and two bounded read workers (see [CLI design](cli-design.md)); they never claim or alter report sequence or generation. Phase 9 adds an owner-approved native PAM lifecycle bridge via a separate
root-authenticated nonblocking datagram socket; see the [PAM design](pam-integration-design.md). Missed signals are repaired by repeated captures and
periodic inventory; no guarantee of observing sub-capture-lifetime sessions.

Assign positive sequences at capture order, not retry or arrival order.
Report each reliable establishment, change or verified termination separately.
Limit to 16 events from one capture; if the bound is exceeded, replace all
individual events with the same complete inventory. A periodic snapshot may
follow events from that same capture. Network work for an event batch shares
one total report budget; if a send fails or the batch cannot finish, discard
remaining work and recover with a fresh generation and snapshot. Never
replay an uncertain termination with a new sequence. Proactively renew at
9,900 sequences (central receipt cap 10,000). A complete capture that is
incompatible with the previous source/identity does not produce events;
renew and resample instead. Central validation remains decisive.

Schedule full inventories relative to completion using a monotonic clock and
uniform +/- configured jitter. On any failure use bounded exponential retry
delay, first at the configured initial delay, then equal jitter between
max(initial, half exponential cap) and the exponential cap, capped at the
configured maximum. Ignore/coalesce hints during backoff. Each supervised
capture and individual authenticated call has its own total deadline;
connection timeout is subordinate to network remaining time. Startup/recovery
includes separate bounded generation and inventory requests. Attribute
refresh is best-effort after full inventory, with its own bounded helper
and signed call; no raw machine ID is transmitted. Log only fixed status
categories/counts, never raw session or host details. Service termination
stops further scheduling and lets the bounded in-flight operation finish.

## Acceptance

Isolated mocked clock/transport/source tests exercise event order, complete
empty, closing, incomplete capture, missed/duplicate hints, batch overflow,
fencing and uncertain delivery, restart, backoff and multi-host outage.
Actual vendor keys, TLS, systemd service supervision and real RHEL session
activity remain separate integration tests. Repeat the previously observed
intermittent RHEL 8 collection deadline scenario under normal session activity
and verify no false absence, bounded retries and fresh recovery. Observe
complete-empty collection opportunistically. No live PAM or production
changes are part of Phase 7.

