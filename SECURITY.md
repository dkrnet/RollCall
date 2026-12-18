# Security Policy

## Supported versions

RollCall is in its initial design stage and has **no supported production release**. Security fixes will target the current maintained development branch and, once released, supported published versions.

## Reporting a vulnerability

**Do not disclose exploitable vulnerabilities or sensitive session data in public issues or pull requests.** Use GitHub's private vulnerability reporting feature for this repository, if enabled, or contact the repository maintainer through an agreed private channel. Include the affected commit/version, a concise reproduction, likely impact, and logs with personal data and secrets removed.

## Security model

RollCall handles security-sensitive information: which users are logged into which hosts, session origins, operating-system states, and activity times. Its central repository is a security boundary.

- No anonymous access to session queries or mutations.
- Central authentication is mandatory for users and reporting hosts.
- Ordinary users may read only their own sessions; configured auditors may read all; administrators may write subject to administrative safeguards.
- Reporter identities must be restricted to their authorized hosts, not granted global administrative access.
- Reports must be authenticated, validated, ordered and replay-resistant; never accept untrusted client-asserted identity.
- Session records must persist when hosts go offline; failure or staleness must not be mistaken for verified termination.
- Protect data in transit, at rest and in backups, with least-privilege permissions and appropriate logging/redaction.
- A session in `closing` remains an existing OS session. RollCall must not automatically terminate OS sessions or remove records solely because they are old.
- Reporting/notification failures must not block normal operating-system login or logout.
- Bound runtimes, memory, concurrency, report sizes and retries to prevent hangs and resource exhaustion.

## Deployment

No deployment mechanism or security configuration is approved yet. Do not expose a prototype central service to untrusted networks or integrate it with production authentication until its authentication, authorization, transport security, storage protections, and tests have been reviewed.

## Disclosure and handling

Security corrections should include regression tests and be reviewed before disclosure. Avoid logging full session inventories unless operationally justified and access-controlled.
