# Phase 5 — central service and transport v1

Status: development implementation, subject to PR/CI review. Not a deployment recipe
or production security certification. RHEL 8.10/9 RPM, service, SELinux enforcing,
FIPS, Apache configuration and operational capacity tests remain release gates.

## Boundaries and supported dependencies

Owner-approved 2026-12-18: use Red Hat's Apache httpd, mod_ssl and Python-version-
matched mod_wsgi for the HTTPS endpoint, not a bespoke public HTTP implementation.
RHEL 8.10 uses `python3.12-mod_wsgi`, RHEL 9 uses `python3-mod_wsgi` (Python 3.9);
both install httpd and mod_ssl on the repository host only. The shared Python
transport uses the standard library plus the previously approved PyCA cryptography
RPM for host proof. The RHEL 8 documentation explicitly notes that different
mod_wsgi Python versions cannot be installed simultaneously; resolve any existing
Apache/module conflicts in provisioning, never replace system Python. References:
[Red Hat RHEL 8 Python documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_basic_system_settings/installing-and-using-dynamic-programming-languages_configuring-basic-system-settings),
[RHEL 9 package manifest](https://docs.redhat.com/en-us/documentation/red_hat_enterprise_linux/9/html/package_manifest/index),
[RHEL 9 Apache TLS configuration](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/deploying_web_servers_and_reverse_proxies/setting-apache-http-server_deploying-web-servers-and-reverse-proxies).
Python explicitly [does not recommend http.server for production](https://docs.python.org/3.12/library/http.server.html).
The only use of http.server in this change is an ephemeral TLS regression fixture.

```text
trusted host helper -- validated HTTPS, signed request --> Apache mod_ssl/mod_wsgi
                         dedicated unprivileged proxy daemon UID
                                       |
                        framed JSON / private https-proxy.sock
                                       |
                                   CENTRAL
                     single CentralAuthority / challenge ledger
                     separate remote and local bounded worker pools
                     all NSS, authorization, reconciliation, SQLite
                                       |
repository-local admin/query ---> protected admin.sock (SO_PEERCRED)
```

Only the central service initializes and opens the repository. The WSGI adapter
has an explicit network route allowlist, does not import the repository, and
cannot convey local peer provenance. No general-purpose proxy to admin.sock,
no TCP listener in Python. Only routine enrollment is exposed remotely (explicitly enabled, password-authenticated); other privileged mutation methods stay local.
The central service independently checks the configured distinct proxy UID on
every connection, and independently checks local peer credentials on every local
operation. TLS identity and host-key proof are separate checks. Apache is trusted
to terminate HTTPS and preserve the body, not to authorize host or user claims.

### Required deployment contract (Phase 10)

- Provision a dedicated unprivileged repository service identity (`rollcall`) and
  separate unprivileged WSGI daemon identity (proposed `rollcall-proxy`, not
  shared by unrelated web apps). Apache must run the WSGI adapter **only** in
  that daemon process group, with matching vendor Python. No proxy access to the
  DB, signing material, or administrative socket. No application file writable
  by the web worker. Disable embedded WSGI for this deployment. A dedicated
  HTTPS virtual host or dedicated Apache instance avoids conflicting policies.
- systemd supplies exactly two AF_UNIX stream listeners, descriptor names
  `proxy` and `local`, to one `rollcall-server.service` (Accept=no).
  Paths default to `/run/rollcall/https-proxy.sock` and
  `/run/rollcall/admin.sock`. A **root-owned** directory with no non-root
  write permission prevents path substitution; socket owner root and mode 0660.
  Proxy socket group permits only the dedicated proxy identity. Local socket
  group (`rollcall_local` by default, configurable at setup) and setup-managed ACLs for each configured role group permit authorized local users/automation
  to connect; membership grants **no application permissions**. Enrollment and
  session roles remain independently checked by NSS; root and restricted sudo
  remain valid paths for authorized local operations (root needs enrollment membership too). Proxy identity must not have access via the configured socket group or role ACLs.
  Use protected filesystem/SELinux labels and finite listener backlog (initial
  proposal 16 proxy, 4 local); confirm unit naming, cleanup, activation order,
  socket access and daemon identity on RHEL before shipping.
- Linux client-side SO_PEERCRED reports the listener creator at listen time,
  **root for systemd socket activation**, not the UID of the worker accepting
  a connection. Clients therefore expect listener UID 0 for these paths; the
  central process checks the *connecting* client UID on its accepted socket.
  Root-owned directory and socket unit definitions are part of the trust boundary.
  Isolated tests use their temporary listener creator UID instead.
- Start central core via the selected Python interpreter:
  `-m rollcall.server.service --config /etc/rollcall/server.conf --audience https://repository.example.test --proxy-uid NUMERIC_UID`.
  It rejects root execution and a root/shared proxy UID, rejects wrong/missing
  activated socket names/paths, sets inherited descriptors close-on-exec, and
  does not create directories or change permissions. A production unit must
  restrict access to the data path, set finite shutdown time and apply least
  privilege, process/file-descriptor/memory limits, and SELinux confinement.
  The RPM provides the service/socket and Apache configuration; setup activates it explicitly.
- Root-owned WSGI entry script uses
  `from rollcall.server.wsgi import create_application` and
  `application = create_application("/run/rollcall/https-proxy.sock", listener_uid=0)`.
  Mount at URL root on the dedicated TLS vhost. No plaintext WSGI mount,
  no trust in forwarded scheme/identity headers, no directory browsing,
  no public diagnostic/admin paths. RHEL crypto policy remains authoritative;
  use a properly provisioned certificate and chain, TLS 1.2 or later where
  supported by site policy, and the system CA trust or independently configured
  CA bundle on clients. No trust-on-first-use or insecure verification switch.
- Apache must bound external connections/workers/header sizes/body size and
  request/handshake/header/body time. Set `LimitRequestBody 8388608`,
  bounded `LimitRequestFields` / `LimitRequestFieldSize`,
  finite `TimeOut` and fixed-stage
  [RequestReadTimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html)
  (proposed handshake=2, header=5, body=5; verify installed versions).
  Disable keepalive or bound its timeout; bound mod_wsgi daemon processes,
  threads, backlog, queue and request/socket timeouts. Suggested initial daemon
  capacity matches remote worker pool (8 threads total); verify directives and
  absolute time behavior with installed modules. Avoid access/error logging
  request bodies, authentication material, usernames or arbitrary URI/query
  values. HTTP infrastructure may respond before WSGI with non-JSON errors;
  clients treat them as unavailable, never empty success.
- Phase 10 must deliver and validate concrete systemd socket/unit files, httpd
  and WSGI config, certificate provisioning instructions, limits, user/group
  setup, SELinux policy, matching SPEC dependencies and port/firewall guidance.
  Installation must not silently activate public HTTPS, modify existing Apache
  configuration, modify PAM/firewall, or enroll hosts.

## HTTPS endpoints

Canonical origin is explicit HTTPS scheme + normalized host and optional port,
with no path, query, userinfo or fragment. This exact string is the signed
audience. All endpoints are POST, exact paths, Content-Type application/json,
fixed content length, UTF-8 JSON, no query parameters or redirects.
Only these paths are defined:

| Path | Body | Success result |
| --- | --- | --- |
| /v1/challenges | RequestClaim (host_id, credential_ref, derived_machine_id, boot_id, purpose, body_digest) | Challenge (audience, epoch, nonce, claim) |
| /v1/generations | Proof with body {action: open_generation} | generation |
| /v1/reports | Proof with normalized Report body | updated, removed, ignored, duplicate, complete_boundary_advanced |
| /v1/queries | Proof with normalized AttestedQuery body (extended signed view/host_name and optional min_age_seconds) | legacy sessions array, or authorized host/session/status projection |
| /v1/attributes | Proof with normalized HostAttributes body | empty object |
| /v1/enrollments | username, password, derived_machine_id, public_key, kind, attributes (separate PAM/NSS authentication; opt-in) | host_id, credential_ref |

All proof bodies are objects with exactly nonce (64 hex chars), signature
(canonical standard base64 of the raw cryptographic signature), and body.
The purpose is determined by the route; it is never a caller-supplied privilege.
The signed nonce, audience, epoch, binding and normalized payload digest follow
[authentication design](authentication-design.md). Every signed operation uses a
fresh challenge. A malformed request that fails decoding before authentication is
not an attempted cryptographic proof; replay of an actually attempted proof fails.
Generation/report/read/attributes bodies use the immutable dataclasses in
`rollcall.common.models`; `wire.normalized(model)` serializes all fields,
including null optional values, empty lists and default flags, except QuerySpec min_age_seconds is omitted when unset to preserve the previous six-field wire shape and signed digest. When present, it is a bounded nonnegative integer seconds value valid only for list view and bound to the signed request. Position contains
generation and sequence; report sessions are a list, address pairs are lists.
Report digest sorts sessions by ID; attribute digest canonicalizes the address set.
Timestamps in all payloads/results are integer microseconds. Receipt, generation
and audit time are central service clock values, never incoming override values.
Clients cannot submit opaque privileged scopes or repository commands.

Success: HTTP 200, `{"ok":true,"result":{...}}`. A successful no-match query
has `result.sessions=[]`. Errors have `{"ok":false,"error":{"code":"..."}}`.

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | invalid_request | malformed, contradictory, invalid or fenced observation |
| 403 | not_authorized | failed proof/authority/identity/role |
| 404 | not_found | unknown network route or query string |
| 405 | method_not_allowed | non-POST |
| 408 | deadline_exceeded | timeout |
| 413 | limit_exceeded | input/result exceeds protocol bounds |
| 415 | unsupported_media_type | not application/json |
| 429 | rate_limited | enrollment authentication busy or global attempts exhausted |
| 500 | internal_error | unexpected internal failure |
| 503 | unavailable | storage/transport/service failure |

Errors intentionally omit exception messages, data, credentials, and details of
protected hosts/users. Transport loss, malformed response, unexpected HTTP status,
plain HTTP, TLS failure and saturation must never be presented as empty success.
No response caching. A query that exceeds a limit is an explicit error, not a
truncated inventory; narrow the query filters. Phase 8 adds authorized host/status presentation and freshness classification; see [CLI design](cli-design.md). Legacy four-field QuerySpec and digest remain valid.

## Repository-local protocol

One frame per Unix stream connection, unsigned 4-byte big-endian length followed
by UTF-8 JSON (max 8 MiB + 4096 bytes including small framing envelope); no
pickle or arbitrary method dispatch. Local request object: version (integer 1),
operation (string), body (object); reply object: status (same code as above)
and body (same success/error envelope). Central kernel peer identity, not a body
field, determines role and audit actor. The proxy protocol is a distinct object
with only route and body. They are never multiplexed or interchangeable.

| Local operation | Exact body fields |
| --- | --- |
| query | all_sessions, host_id, username, uid (legacy), or these plus view, host_name, and optional list-only min_age_seconds |
| remove | scope {host_id,key,owner}, reason, confirm_bulk; key is SessionKey or null, owner is [username,uid] or null |
| enroll | derived_machine_id, public_key, reason, kind, attributes, confirm_duplicate_machine |
| rotate | host_id, public_key, reason, kind |
| revoke | host_id, credential_ref, reason |
| set_enabled | host_id, enabled, reason |
| approve_instance | host_id, credential_ref, boot_id, expected_prior_boot, reason |
| enrollment_status | host_id |

For protected local host-specific operations, the existing host_id string accepts a canonical UUID or exact stored hostname/FQDN. An individual removal key must use the same selector as its scope; the authority resolves a unique name after role authorization inside the operation's transaction and constructs canonical UUID keys for the resulting mutation/audit. Missing names return 404/not_found; ambiguous names return 409/ambiguous_host. Network host identity fields remain UUID-only; no changes to signed read digests or remote routes.

Success returns sessions for query; removed count for remove; host_id and
credential_ref for enroll; credential_ref for rotate; host/credentials/hold/approval
for enrollment_status; empty object for the remaining mutations. All existing
Phase 4 role checks, generation fences, confirmation and audits remain mandatory.
No OS session termination. No caller-supplied actor, receipt timestamp, groups or
proof of independent reboot verification beyond the authenticated operator's
explicit audited approval. Phase 8 implements [CLI commands and query helper](cli-design.md).

## Limits, deadlines and retries

- v1 canonical JSON body limit 8 MiB; 10,000 observations or query rows;
  128 host addresses; 16,384 base64 signature characters. Strict field sets,
  no duplicate JSON keys, non-integral numbers, unexpected fields, invalid
  UTF-8 or out-of-range normalized fields. If an inventory is too large, do not
  send it marked complete; preserve existing records and flag failure.
- Default central service configuration: 5-second accepted-request budget
  (monotonic), 8 remote worker slots, 2 reserved local slots, no executor queue,
  1-second NSS lookup subprocess. Configurable workers 1–64 each, positive
  service timeout at most 60s, NSS timeout no greater than service timeout.
  Socket frame reads use remaining total time, not resettable per-read budgets.
  SQLite busy waits and statement progress use remaining budget; transaction
  commit checks the budget. If all slots are occupied, the new connection closes
  without entering a work queue. WSGI maps backend failure to unavailable.
  No persistent NSS cache; failed elevated NSS lookup preserves attested own-read,
  non-root local identity failure denies local authority, kernel local root
  retains session administration/read only and is audited; enrollment authority fails closed if NSS cannot establish membership. A child process is killed on NSS timeout.
- Client uses mandatory verified HTTPS and a short-lived internal Python worker
  with one absolute parent timeout (default 5s), including validation, local
  key reading, DNS, TLS, two exchanges and signing. Separate 2-second connection
  budget is subordinate to the total; the parent kills/reaps the worker on
  expiry, including trickling responses. No TLS downgrade or redirect. No
  arbitrary signing IPC and no local inventory requirement. The Phase 8 trusted helper establishes kernel peer UID, matching NSS identity and input scope *before* calling the client; no arbitrary signing input is exposed.
  PAM may pass its shorter overall deadline to the caller; actual integration
  is not implemented yet.
- A caller deadline does not prove the server did not commit. A lost report
  response can be retried using the exact report position and body with fresh
  proof; Phase 3 receipts make it idempotent. Generation grants are not blindly
  retried as ordinary reports; recover with a fresh generation and complete
  authoritative inventory. Never automatically retry local administrative
  writes when outcome is unknown; inspect status/audit first. Retry/backoff,
  bounded pending reporter data and recovery workflow are Phase 7.
- Process creation, kernel scheduling and uninterruptible I/O can exceed
  nominal time bounds; no Python thread can safely force-cancel a blocked OS
  operation. Client process deadline, bounded central concurrency and SQLite/
  NSS limits prevent unbounded application work; validate under load and
  configure systemd supervision/restart and resource limits in Phase 10/11.
  Server-side stages have separate bounded budgets; only the trusted client
  enforces the end-to-end application deadline. No claim that an arbitrary
  malicious network peer can dictate the central clock/deadline. No automatic
  deletion based on timeouts.

Tests use generated temporary identities/keys/certs, temporary databases, socketpairs,
isolated loopback TLS and isolated Unix listeners; no live Apache, PAM, remote hosts,
production NSS/credentials, real session data or system configuration modifications.
Actual Apache + systemd + SELinux + FIPS deployment tests remain separate gates.

## Routine HTTPS enrollment

POST /v1/enrollments uses strict JSON fields username, password, derived_machine_id,
public_key, kind, attributes; maximum 32 KiB. Returns host_id and credential_ref.
The dedicated root-owned enrollment-auth.sock accepts only the repository service
UID and invokes PAM authentication/account management; no session or arbitrary
command/interface. PAM returns canonical username/UID, which the central authority
independently checks via NSS for enrollment membership. No caller-supplied groups,
UID or duplicate confirmation. 403 denies authentication/authorization/conflicts,
429 indicates bounded authentication capacity, and other errors use existing
envelopes. The repository journal records fixed, per-category rate-limited denial reasons; the root PAM helper journal records canonical NSS, PAM authentication/account and identity-change stages. No diagnostic includes request values, credentials or raw exception text. Exact authorized repeats return the same UUID without mutation.
Password is only sent after verified TLS and never stored or logged by RollCall. Client input options (interactive prompt, stdin, protected password file or explicit command-line password) do not alter the wire schema or repository authentication; see [RPM deployment](rpm-deployment.md#client-and-pam). The endpoint is disabled by default ([authorization] api_enrollment); server setup can enable it via --enable-api-enrollment. One active authentication and five attempts per minute globally, with bounded deadlines; no other privileged route or duplicate override.
