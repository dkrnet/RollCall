# Phase 6 — local OS session discovery and live-test procedure

**Status:** Phase 6 standalone discovery implementation and required live
session coverage validated on RHEL 8.10 and RHEL 9.8. The results and
remaining opportunistic/host-reporting integration checks are recorded below.
No central server, host enrollment, installed RPM, PAM change, login manager
change, firewall change or persistent local inventory is needed to test this code.

## Dependency decision (DEV-002/003/004/SESSION-001)

Use Python's standard-library `ctypes` as a narrow binding to the existing
Red Hat-maintained `libsystemd.so.0` (RPM `systemd-libs`, LGPLv2+ and MIT).
It is part of the approved systemd OS source, not a new Python package or
daemon. Both [RHEL 8 BaseOS package manifest](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/package_manifest/baseos-repository)
and [RHEL 9 package manifest](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/package_manifest/_application_streams)
list the systemd and systemd-libs packages. Red Hat's
[RHEL 8 Python documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html-single/configuring_basic_system_settings/index#notable-differences-between-python-versions_installing-and-using-dynamic-programming-languages)
warns that newer Python suites do not include the same system bindings as
platform Python. Do not assume a vendor-packaged dbus-python or PyGObject
binding for Python 3.12, install PyPI software into platform Python, or
introduce an unsupported interpreter. No new Python runtime dependencies.

The binding uses documented fixed-argument sd-bus functions, with explicit
ctypes prototypes, opaque pointers, deterministic unref/close, and copied
strings; it does not implement D-Bus framing or compile new native code.
The required functions on the development system all have the
`LIBSYSTEMD_221` symbol version (supports the RHEL 8 systemd 239 ABI baseline).
In particular use `sd_bus_message_peek_type`, not the newer
`sd_bus_message_at_end` (introduced in v246). See the upstream
[sd-bus API](https://www.freedesktop.org/software/systemd/man/253/sd_bus_call.html),
[message reading](https://www.freedesktop.org/software/systemd/man/latest/sd_bus_message_read_basic.html),
[signal matches](https://www.freedesktop.org/software/systemd/man/devel/sd_bus_add_match.html)
and [logind interface](https://www.freedesktop.org/software/systemd/man/249/org.freedesktop.login1.html).
The actual installed vendor RPM ABI and D-Bus policy still need live RHEL
tests, not just a symbol check on a newer development Linux. Phase 10 must
declare systemd-libs in the client subpackage and verify the required symbols
on both approved runtimes. No server-only package depends on discovery.

## Collection contract

- One bounded read-only child process per call; use system bus (remove
  DBUS_SYSTEM_BUS_ADDRESS override), resolve D-Bus broker ID and unique
  owner of org.freedesktop.login1. Send only fixed read-only requests:
  broker GetId/GetNameOwner, manager ListSessions, and Session
  org.freedesktop.DBus.Properties.GetAll. No arbitrary D-Bus methods,
  logind mutation, OS command execution, user identity inferred from
  environment, DNS or user-controlled PAM fields.
- ListSessions returns a(susso): session ID, UID, username, seat and object
  path. Query each session object via the same unique logind owner. Check
  Id, Name and User tuple against the listing. No filtering by service,
  type, class, root, idle or state: preserve all OS-recognized sessions
  and diagnostic classes (including greeter/background classes if listed).
  Do not assume one session per UID, username, terminal or host.
- Recheck ListSessions and source epoch after capture. Drain subscribed
  membership/property/owner-change signals before and after capture.
  If membership, owner, or observed signal state changes during capture,
  discard the raced capture as incomplete; do not assign absence or
  positive authority to ambiguous observations. A failed individual
  property lookup with otherwise stable membership leaves a partial
  inventory with only the successfully validated rows and complete=false.
  A missing required identity, malformed/unexpected typed value, duplicate
  ID/path, deadline, bus unavailable, connection loss or capacity error
  must never be reported as a successful empty inventory. A list with
  zero rows is complete only after the same source and membership checks.
  A completed capture is not a guarantee the OS will never change after
  observation. Logind coverage and stable-source assumptions must be
  verified in the live tests below.
- The normalized SessionObservation is already compatible with Phase
  3/5 reports: Timestamp (UTC microseconds) maps to started_us,
  State maps verbatim to os_state, IdleHint and IdleSinceHint remain
  distinct; zero/missing times and empty/unavailable optional strings
  become null. A numeric RemoteHost is also preserved as remote_address
  (literal only, no DNS); otherwise only remote_host is available.
  Type, Service, TTY, Display are preserved; class, seat, Remote and
  leader are local test metadata and not added to the wire schema.
  Each row's last_verified_us and state_observed_us use the reporter's
  wall-clock sample time after successful reading; transition_us is
  always null, since no actual transition timestamp was obtained.
  Missing optional fields are unknown; unexpected states are preserved.
  Closing is present and is never a removal trigger.

## Changes and bounded execution

Subscribe using sd_bus_add_match to SessionNew, SessionRemoved,
session PropertiesChanged and logind NameOwnerChanged. Signals are
untrusted as *absence/identity evidence*: they trigger fresh authoritative
reads rather than directly constructing a termination. The worker subscribes
before an optional finite wait; signal kinds are recorded for diagnostics
without their payloads, and a timeout still triggers a periodic capture
to repair missed signals. There can be subscription gaps between workers;
do not claim exact event delivery. Phase 7 must integrate bounded observation,
PAM hints and periodic complete inventories with serialized ordering and
recovery; any needed more persistent signal consumer is a dependent design
decision. Capture/compare is single-flight in the diagnostic.

The pure changes_between(previous, current) helper returns candidates for
established/changed/terminated only between consecutive complete captures
with the same D-Bus broker/owner epoch. On owner/start-time conflict, epoch
change or incomplete capture no events are authoritative. Durations and
verification timestamp updates alone do not constitute a state change.
A termination candidate includes verified_absence=true because the session
is missing from a successful newer capture; never directly act on a
SessionRemoved signal, age, idle, closing, or an incomplete capture.
Phase 7 still must enforce authenticated host ID, boot ID, generation,
capture order, recovery and independently verified instance continuity;
the bus epoch is **not** a host or boot identity. Do not infer reliable
event continuity across a logind/bus restart or an incomplete snapshot.
A fresh complete stable collection after failure may be used for recovery
only under approved reporting/ordering policy.

The library provides per-call remaining monotonic time and limits draining
to 512 messages; parent subprocess supervision bounds setup, native calls,
wait, collection and decode, including inability to create/connect the bus.
Default overall 5 seconds; timeout configurable between 0.1 and 60s,
optional wait strictly subordinate. Single child, no unbounded queue, no
automatic retry, at most 10,000 rows, 256 properties per session and 8 MiB
encoded result (oversized results are incomplete). Parent terminates and
reaps on timeout; OS scheduling/uninterruptible I/O may exceed nominal
budgets as with other phases. No permanent state or logging of user data.
The eventual service must set a trusted executable/module/loader environment
and use least privilege; diagnostic does not elevate privileges.

## Run on a real test host

Review the exact proposed PR/commit in a **trusted** local checkout. Use a
separate test copy of the repo (e.g. fetch the Phase 6 branch in a scratch
checkout) — no RPM or pip install is required. Check the vendor packages:

```bash
rpm -q systemd systemd-libs
# RHEL 8.10
/usr/bin/python3.12 --version
# RHEL 9
/usr/bin/python3.9 --version
```

From the checkout's root (containing src/rollcall), on RHEL 8.10:

```bash
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --watch 120 --changes-only
```

On RHEL 9, use `/usr/bin/python3.9` in both commands instead.
Use the default summary first. Each line is JSON with anonymized=true,
complete boolean,
failure code or null, observed_count, signal_triggered, signal_hints,
changes_reliable, event_counts, and aggregate service/type/state/class
counts. A zero count with complete=false is **not** an empty inventory.
Exit 0 means all captures were complete, 2 means any incomplete capture
(or invalid options), and 130 means interrupted. Watch runs for a finite
window (default poll fallback 2s, maximum 3600s; `--interval` and
`--timeout` configurable, interval must leave time for collection).
It may exit nonzero on an ordinary session race; repeat a quiet snapshot
to distinguish an expected race from an adapter/coverage defect.
A shorter final capture reduces its signal wait before reducing the normal
collection allowance; an actual deadline failure is still reported.
Use `--changes-only` with `--watch` to suppress unchanged successful
captures (including changes only to verification times). The first
capture, individual events, diagnostic metadata changes, signal hints,
incomplete captures and complete resynchronizations remain visible with
the normal JSON schema, anonymization and exit status. Sampling and
event comparisons continue even when a capture is not printed. Omit the
option to see every capture.

For comparison of individual sessions and field availability use `--details`
on an explicitly authorized test host. This requires local root; use only reviewed
root-owned source, never execute a user-writable checkout with elevated
privileges. Example, after entering that trusted checkout in an existing
root shell:

```bash
# RHEL 8.10 (use /usr/bin/python3.9 on RHEL 9)
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --details
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --details --watch 120 --changes-only
```

For side-by-side manual inspection, add `--table` to either the aggregate
or detailed command. For example, in a trusted root-owned RHEL 8.10
checkout (use /usr/bin/python3.9 on RHEL 9):

```bash
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --details --table --watch 300 --changes-only
```

This prints an aligned, plain-text table with the same leading columns
as `loginctl list-sessions` on the systemd 239 and 252 baselines:
SESSION, UID, USER, SEAT, TTY. The first two columns are right-aligned.
Rows retain the native ListSessions enumeration order; a change of list
order alone is not a membership change or session event. Compare nearby
captures because a changing OS inventory need not retain identical row
positions. Additional service, type, state, class, display, origin and
idle columns follow the standard five, plus
an explicit completeness indicator, signals, and event/verified-absence
summary. A dash means a value is unavailable. Origin shows an address/host
if available (anonymized by default), otherwise a local/remote indicator
if known. The table deliberately omits timestamps and process IDs; use
the default JSON format for the complete diagnostic schema. Nonprinting
and non-ASCII characters are escaped for safe terminal display. No
terminal clearing or cursor controls are used. A failed zero-row capture
is never displayed as an empty success. Root remains required for
individual details.

For exact local comparison, an authorized root operator may explicitly
disable anonymization in either format. For example:

```bash
PYTHONPATH=src /usr/bin/python3.12 -m rollcall.client.discovery --details --table --no-anonymize --watch 300 --changes-only
```

This prints the original OS session ID, numeric UID, username, seat,
TTY, and other table values. Compare against `loginctl list-sessions`
and, where necessary, `loginctl show-session SESSION_ID` locally. The
explicit switch is root-only even in aggregate mode. It warns once to
stderr, labels every table capture UNREDACTED, and sets anonymized=false
in JSON. Do not redirect or transfer unredacted output for sharing; omit
`--no-anonymize` in a separate invocation to collect the anonymized
diagnostic. No persistent configuration changes or credentials/source
epochs are exposed.

Detailed output replaces the aggregate categories with individual sessions
and event candidates, automatically anonymized by default. Identifiers (including names,
UIDs, session IDs, remote hostnames, IPv4/IPv6 addresses, terminals, displays,
seats, process IDs and absolute timestamps) are replaced with typed string
placeholders such as user-001, uid-001, session-001, host-001, ipv4-001,
ipv6-001 and time-001. Unknown/custom service, type, state and class strings
are also replaced in both summary and detailed output; recognized standard
categories (such as sshd, tty, gdm-password and closing), counts, booleans,
event kinds and missing values remain useful for diagnosis. The same
observed value in the same category gets the same alias for one invocation,
including across watch captures and event records. Usernames and UIDs have
independent mappings to preserve the identity-pair relationship. The next
invocation starts fresh. Timestamps retain equality only, not actual times
or durations. Placeholders are not real OS IDs or report-schema values.

The mappings are held only in process memory, are never printed, and are
bounded; on exhaustion the diagnostic returns a safe
diagnostic_privacy_limit failure and exits 2; no automatic fallback to
unredacted output. Only an explicit local root invocation with
`--no-anonymize` selects the alternate projection. The internal discovery worker's private pipe and programmatic model retain
exact OS values for authoritative reporting; do not run that worker directly
for shareable diagnostics. Broker/machine/boot IDs are not printed. Even the anonymized output
still reveals counts, session categories, and relationships, and is not a
guarantee against inference; follow the site's security and air-gap export
policy. Do not upload raw live inventories, loginctl output or privileged
logs to GitHub. The module does not alter logind or OS sessions. Watching only samples OS changes, not acts on them. If the
reported source is unavailable, inspect the installed package and compare
read-only OS output with `loginctl list-sessions --no-legend --no-pager`,
`loginctl show-session SESSION_ID --all --no-pager`, and if needed
`busctl --system introspect org.freedesktop.login1 /org/freedesktop/login1`.
No need to change D-Bus policy or restart logind.

### Live validation checklist (RT-SESSION-001)

Run each applicable case on both targets with normal, existing test accounts
and login configurations. No production PAM/account/daemon changes.
Compare individual records locally to loginctl/logind and the owner's
existing Bash implementation where available, noting whether missing optional
fields are also absent in the OS. Use a watch invocation while establishing
and closing known test sessions to correlate placeholders with the observed
session changes; verify raw identifiers and timestamps only locally against
the OS and record pass/fail rather than exporting them. Do not create stuck sessions by forcibly killing
anything. Observe naturally closing sessions if available; otherwise mark
the live closing test not yet exercised (ordinary tests cover it).
For each case record OS minor/version, Python/systemd RPMs, result,
coverage gaps, and sanitized observations (no real identities or addresses).

| Case | RHEL 8.10 | RHEL 9 | Expected |
|---|---|---|---|
| Initial quiescent complete enumeration | Passed; owner compared list-sessions and show-session | Passed; owner confirmed local loginctl comparison | Distinct sessions, correct username/UID alias relationships and available fields; verify raw values locally |
| Local console login/logout | Passed; concurrent different-user console sessions | Passed | Distinct row and establishment/verified absence |
| SSH (noninteractive and terminal as configured) | Passed: interactive and noninteractive (owner confirmed) | Passed: interactive and noninteractive (owner confirmed) | Appropriate service, origin/TTY where OS exposes them |
| Concurrent SSH sessions, one user | Passed | Passed | Two distinct IDs, no aggregation |
| SSH and graphical login for same user | Passed | Passed | Distinct sessions with correct type/service/TTY/display |
| GDM (Wayland/X11 as configured), different users | Passed (Wayland; different users, lifecycle, switching) | Passed (Wayland; login/logout and different users) | Both OS-recognized sessions; no unsupported same-user concurrency required |
| XRDP (per site's configuration), concurrent as supported | Passed (X11; different users, lifecycle and same-desktop reconnect confirmed) | Passed (X11; different users, lifecycle and same-desktop reconnect confirmed) | Correct session IDs, service/display and source fields |
| State/idle change | Passed | Passed | Signal hint if emitted; updated snapshot, no termination from idle/state |
| Closing session (natural occurrence) | Passed | Passed | Remains visible until OS no longer recognizes it |
| Rapid establishment/logout race | Passed: short-lived interactive and noninteractive SSH confirmed; safe GDM race recovery | Passed: short-lived SSH and safe incomplete GDM captures/recovery | Raced collection incomplete; later complete snapshot correct |
| Successful empty inventory when available | Not observed (greeter/closing sessions remain) | Not observed (greeter/closing sessions remain) | complete=true and zero rows (some hosts always have sessions; observe if possible without disrupting test host) |
| Observe missed signal or start watcher after login | Passed (initial inventory and changes without signal hints) | Passed (initial inventory and polling without signal hints) | Periodic collection recovers OS-recognized records |

A failed/partial enumeration and source restart are exercised in isolated
regressions; do not intentionally disable a live logind or D-Bus service to
test failure. If a disposable test VM and authorization are available, plan
separate fault injection and restoration. Do not claim actual session
coverage from mere success of the Python CI matrix. PAM callbacks and
graphical notification behavior remain Phase 9 live gates.

### Preliminary live results — RHEL 9

The owner provided anonymized output from two single captures (SSH plus
GDM/Wayland, then SSH plus XRDP/X11 and the GDM greeter) and a watch run
with an additional same-account SSH login/logout and a local text-console
login/logout. Both single captures were complete. In the watch run:

- 58 of 59 captures were complete; the last capture reported deadline,
  with no removal events or verified absence inferred from the failure.
- The additional SSH session and the text-console session each produced
  an establishment and a verified termination with consistent distinct
  aliases. Both shared the existing interactive user's username/UID pair.
- The SSH terminal became available after establishment, and the console
  session reported service login, type tty, local terminal, remote=false
  and no remote origin. A console attribute change was also detected.
- The GDM greeter transitioned from active to online and back to active,
  producing state-change events without termination. The existing SSH,
  XRDP and greeter sessions remained present across complete captures.
- A complete user GDM/Wayland session and a complete XRDP/X11 session
  were each observed in the separate snapshots, with expected service
  and available origin/display fields. The greeter is distinguishable by
  session class and service; it is not an authenticated interactive user.

### Follow-up live results — RHEL 9.8

Owner-provided environment information:

- Red Hat Enterprise Linux 9.8 (Plow), x86_64.
- `systemd-252-67.el9_8.6.x86_64` and `systemd-libs-252-67.el9_8.6.x86_64`.
- `python3-3.9.25-7.el9_8.6.x86_64`, providing /usr/bin/python3.9.

The anonymized changes-only watch output contained 38 emitted records (36
complete, two incomplete); these are printed records, not the total number
of captures. It contained nine establishment candidates, 21 change
candidates, and ten termination candidates, all ten with verified absence.
All printed inventories had distinct session IDs, counts consistent with
their rows, and the anonymized marker. Relevant findings:

- Both GDM Wayland and XRDP X11 user sessions were established and terminated
  reliably. In each mechanism two different users' sessions coexisted with
  distinct IDs and username/UID pairs; both remained individually visible
  as the other session changed state or ended.
- No-TTY short-lived SSH sessions passed through opening to verified
  termination, without lingering rows. The owner subsequently confirmed
  that noninteractive SSH was exercised on RHEL 9.
- A GDM user session became online and idle, then active and no longer idle,
  retaining the same identity. The greeter also changed independently.
- A pre-existing SSH session in closing remained present in every complete
  printed inventory, correctly distinct from a same-account active SSH
  session. Other GDM and XRDP sessions entered closing and were retained
  until verified absence. The persistent closing-state case was therefore
  observed without intentionally disrupting cleanup.
- Two membership/property-race captures during GDM transitions returned
  incomplete/inconsistent with zero rows and no events; the next complete
  captures re-established the inventory with changes_reliable=false and
  no false terminations. No deadline failures appeared in the printed run.
- There was no complete empty capture. A greeter and the persistent
  closing session prevented the zero-session check in this run; when a
  normal test host permits it, observe a complete zero-row inventory.
  Never mistake incomplete zero-row output for a true empty inventory.
- XRDP coexistence and ordinary lifecycle were verified. Because unchanged
  disconnect/reconnect activity may emit no diagnostic records and logind
  does not independently prove remote transport connectivity, the owner
  subsequently confirmed the XRDP disconnect/reconnect test restored the
  same desktop.
- The owner subsequently confirmed that the local RHEL 9 loginctl
  comparison matched. This is an operator-reported comparison, not an
  exhaustive independent automated assertion of all raw fields. Do not
  transmit the raw values. No separate Bash-reference comparison result
  was supplied.

No raw logs or identities are retained here. The opportunistic
complete-empty test remains. The live
evidence supports the Phase 6 RHEL 9 core discovery and safe recovery
requirements but does not establish PAM behavior, reporter delivery, or
actual deployment readiness.

### Initial live results — RHEL 8.10

The owner provided an anonymized watch output from the newly provisioned
RHEL 8 test host. Installed release and RPM versions are recorded in the
follow-up below. The initial output contained 56 emitted records, 46 complete and ten
incomplete (five inconsistent, five deadline). These are emitted changes-only
records, not a denominator for the overall capture failure rate. Ten
establishment candidates, 20 change candidates, and seven termination
candidates were recorded; all seven terminations had verified absence.
Counts matched inventory lengths, IDs were distinct within each inventory,
and every record was marked anonymized. Observations:

- Multiple same-account SSH sessions and a distinct second-account SSH
  session were correctly represented; the latter established, acquired a
  terminal, and terminated. A short-lived opening SSH session without a
  terminal also established and terminated. The owner confirmed performing
  at least one quickly exited interactive SSH session and a noninteractive
  SSH session. Both modes and brief session lifecycles are covered.
- Two GDM/Wayland sessions for different users coexisted, with distinct
  username/UID pairs and terminal aliases. GDM user sessions transitioned between
  active, online and closing, with independent idle-hint changes; a closing user session
  remained visible in all subsequent complete snapshots. Another GDM user
  entered closing and was terminated only on verified absence. Greeter
  sessions were independently classified and replaced.
- Two XRDP/X11 sessions for different users coexisted with distinct display
  aliases. XRDP opening, active, closing and verified termination were
  observed, including short-lived additional XRDP sessions. Existing SSH
  sessions and a closing GDM session remained distinct. The retained XRDP
  session persisted in complete snapshots. The owner confirmed that XRDP
  disconnect and reconnect restored the same desktop.
- All ten incomplete captures contained no events, with
  changes_reliable=false. Each failure sequence was followed by a complete
  resynchronization. The five deadline failures occurred within the
  emitted run, not solely at its end. The five inconsistent captures
  occurred around GDM transitions and recovered without false terminations.
  The follow-up quiet timeout test below did not reproduce the deadlines.
- No successful zero-row inventory was observed (zero rows occurred
  only on incomplete captures); this remains opportunistic.

### Follow-up live results — RHEL 8.10

Owner-provided environment information:

- Red Hat Enterprise Linux 8.10 (Ootpa), x86_64.
- `systemd-239-82.el8_10.19.x86_64` and `systemd-libs-239-82.el8_10.19.x86_64`.
- `gdm-40.0-28.el8_10.x86_64`, `xrdp-0.10.6.1-3.el8.x86_64`.
- `python3.12-3.12.15-2.el8_10.x86_64`.

Console follow-up: all nine emitted anonymized records were complete.
Two distinct local tty sessions (service login) were established, including
two different users concurrently. Four state/attribute changes were
observed, and both sessions terminated with verified absence. The ongoing
SSH login, GDM greeter and persistent closing GDM user session remained
distinct; a shared terminal did not conflate the closing and console
sessions. The owner reported that, to the best of their manual comparison,
RollCall matches loginctl list-sessions and show-session; no discrepancies
were reported. This closes the RHEL 8 local comparison check, without
asserting exhaustive automated equality of every raw field.

Quiet timeout follow-up (each output includes every printed capture;
tests were requested under comparable, idle conditions):

| Diagnostic timeout | Complete captures | Incomplete captures | Deadline failures |
|---|---:|---:|---:|
| 5 seconds (default) | 149 | 0 | 0 |
| 15 seconds | 185 | 0 | 0 |

All 334 captures had five distinct sessions, including a closing session
retained throughout, with no session events or signal hints. The previous
five deadlines during the mixed-session watch were not reproduced in
quiet operation, and both bounds worked. This does not identify the
original cause or demonstrate that a longer timeout would help. Keep the
five-second default unchanged. If further investigation is needed,
compare a short watch with ordinary GDM/XRDP lifecycle transitions under
the default timeout; extend the diagnostic timeout only as a controlled
comparison if failures recur. Do not interpret this as authorization to
relax product reporting deadlines.

### Phase 6 exit assessment

Required live discovery coverage is established on both approved targets:
console, interactive/noninteractive SSH, GDM, XRDP, supported concurrency,
state/idle changes, closing retention, and safe recovery after incomplete
captures. The owner confirmed local loginctl agreement and same-desktop
XRDP reconnect on both hosts. No OS coverage gap was identified. A
separate Bash-reference comparison was not reported; keep it available
as a supplementary local check where practical.

Close the standalone discovery gate and retain the default five-second
capture/wait bound. Two follow-ups remain explicitly tracked:
- A complete zero-session inventory was not available on either live host;
  the deterministic regression verifies it. Exercise it on a suitable
  host when practical without changing normal login service behavior.
- The initial five RHEL 8 deadlines during activity were recovered safely,
  none appeared in the nine console records or 334 quiet follow-up
  records, and their underlying cause is unknown. Observe and investigate
  recurrence during Phase 7 host-reporting integration under session
  activity; ensure bounded recovery and no false absence. This is not
  evidence of zero failures under load, and does not change reporting or
  timeout requirements.

Phase 7 reporter delivery/reconciliation, Phase 9 PAM, and Phase 10/11
deployment/production validation remain separate gates. No raw logs or
real session identifiers are retained in this repository.

## Automated evidence and remaining work

Ordinary tests create deterministic session lists/properties, injected
failure/race/epoch/timeout and watch-state fixtures, plus actual typed
libsystemd message objects using a private, unconnected socketpair. They do
not contact the system bus or a live login manager. Tests demonstrate
closing and future states, individual users/sessions, timestamp/unknown
mapping, typed variants and unknown-property skipping, duplicate rejection,
failed vs successful empty inventory, event candidates, source restart/ID
conflict, worker deadline, automatic anonymization of both diagnostic modes, stable
watch/event aliases, preserved raw internal observations, and bounded alias
exhaustion without raw fallback. CI must run all supported
Python versions. Required standalone live discovery coverage on both
targets is now recorded above; continue the explicitly tracked optional
and integration checks during subsequent phases.
