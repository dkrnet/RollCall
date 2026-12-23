# Security Policy

## Supported versions

RollCall is in its initial design stage and has **no supported production release**. Security fixes will target the current maintained development branch and, once released, supported published versions.

## Reporting a vulnerability

**Do not disclose exploitable vulnerabilities or sensitive session data in public issues or pull requests.** Use GitHub's private vulnerability reporting feature for this repository, if enabled, or contact the repository maintainer through an agreed private channel. Include the affected commit/version, a concise reproduction, likely impact, and logs with personal data and secrets removed.

## Security model

RollCall handles security-sensitive information: which users are logged into which hosts, session origins, operating-system states, and activity times. Its central repository is a security boundary.

- No anonymous access to session queries or mutations.
- Central authentication is mandatory for users and reporting hosts.
- Read-only queries use trusted enrolled-host attestation of the exact OS username and numeric UID. Ordinary users read their own sessions; centrally authorized auditors and session administrators may read all. Group elevation uses repository-host NSS and matching username/UID.
- Session mutations and credential management remain local. Explicitly enabled routine HTTPS enrollment requires repository PAM password/account checks and NSS enrollment group membership (including root). The separate root-owned helper socket accepts only the repository service UID; the proxy has no access to it. Never log or persist passwords. Local root retains implicit session administration and all-session read only. Initial server setup applies role-group ACLs to the root-owned admin socket; socket access never confers a role by itself. The proxy and private helper sockets are not exposed to those role groups. The enrollment API is disabled by default and password-authenticated enrollment must pass TLS validation.
- Client enrollment supports a no-echo prompt, explicit stdin, or a root-owned regular password file with mode 0400/0600 and no symbolic or hard links. The file remains the operator’s responsibility; use protected temporary storage and remove it after use. Explicit command-line password input is opt-in and may be exposed by process listings, shell history and external audit/sudo logs; prefer the other methods. RollCall never logs or persists the password or passes it in child arguments/environment. See [RPM deployment](docs/rpm-deployment.md#client-and-pam).
- Host reports and queries use validated HTTPS; enrolled hosts prove possession of explicitly trusted SSH host keys (or dedicated application keys). A compromised privileged enrolled host may falsely attest a user identity for reads, including an identity with all-session read privileges. Enroll hosts within this trust model.
- Reporter identities must be restricted to their authorized hosts, not granted global administrative access.
- Reports must be authenticated, validated, ordered and replay-resistant; never accept untrusted client-asserted identity.
- Session records must persist when hosts go offline; failure or staleness must not be mistaken for verified termination.
- Protect data in transit, at rest and in backups, with least-privilege permissions and appropriate logging/redaction.
- A session in `closing` remains an existing OS session. RollCall must not automatically terminate OS sessions or remove records solely because they are old.
- Reporting/notification failures must not block normal operating-system login or logout.
- Bound runtimes, memory, concurrency, report sizes and retries to prevent hangs and resource exhaustion.

## Deployment

The deployment architecture is approved (single SPEC for common/server/client/client-gui RPMs, systemd, SELinux enforcing/permissive/disabled (site-selected mode) and protected SQLite storage), but implementation, detailed security configuration and deployment validation are outstanding. Do not expose a prototype central service to untrusted networks or integrate it with production authentication until its authentication, authorization, transport security, storage protections, and tests have been reviewed.

## Disclosure and handling

Security corrections should include regression tests and be reviewed before disclosure. Avoid logging full session inventories unless operationally justified and access-controlled.
