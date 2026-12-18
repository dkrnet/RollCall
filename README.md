# RollCall

**RollCall** is a Python 3.9–3.12-based, distributed user-session tracking and reporting system for Red Hat Enterprise Linux 8 and 9. It maintains a centralized, persistent view of sessions across participating hosts and provides login-time notifications, authorized on-demand queries, and reliable inventory reconciliation.

> **Project status:** Initial design. No working session-management implementation has been committed. Do not rely on RollCall as an operational cybersecurity control until the implementation and its regression/integration tests are complete.

## Goals

- Track **operating-system-recognized sessions** across participating RHEL hosts, including console, SSH, GDM and XRDP sessions.
- Report session establishment, termination, and state changes as individual events, and periodically report **complete host inventories**.
- Treat an OS-reported **closing** session as existing until authoritative information establishes that it no longer exists.
- Maintain **persistent central records**; a host becoming unreachable must not silently remove its sessions.
- Prevent late or replayed events and snapshots from reversing newer session information.
- Integrate host session lifecycle reporting and login display through a configurable PAM session module for console, SSH, GDM and XRDP.
- Show users their network-wide sessions at login on a **best-effort, bounded-time** basis, without blocking successful authentication.
- Enforce central authentication and role-based authorization for all reads and writes.
- Avoid central SSH polling, unbounded cleanup jobs, and permanent per-host inventory databases.

## Conceptual architecture

```text
RHEL host (Python reporting component)
  ├─ OS session establishment / termination / state change ─┐
  └─ periodic complete OS inventory ─────────────────────────┤
                                                             ▼
                                             Host-initiated authenticated report
                                                             │
                                                             ▼
                                  Central RollCall (Python service + persistent repository)
                                     ├─ Authenticate and authorize requester
                                     ├─ Validate completeness and report ordering
                                     ├─ Reconcile events and full inventories
                                     └─ Retain last known session state
                                                 │
                                   ┌─────────────┴─────────────┐
                                   ▼                           ▼
                         Login-time notification       Authorized on-demand query
```

The host operating system—not RollCall and not the end user—determines whether a session exists. A complete, successfully enumerated inventory is authoritative for the reporting host at its observation point. Incomplete or failed enumeration never represents an empty inventory.

A host does not have to retain its generated inventory after reporting. Centralized session records must survive restarts and remain until authoritative termination evidence, a suitably authorized administrative action, or a separately approved fallback policy permits removal.

## Planned access roles

| Role | Permission |
| --- | --- |
| Anonymous | None |
| Standard | Read own sessions only |
| Auditor | Read all users' sessions |
| Administrator | Read and modify any session record |
| Reporter | Publish session changes and complete inventories for authorized host(s) only |

The central component authenticates each request and determines authorization using administrator-configurable groups for human users. Host reporter authorization is scoped to trusted host identity. The precise authentication mechanism, transport and configured group names remain open design decisions.

## Session information

The central repository will capture sufficient data to identify a session uniquely across host restarts, including host identity, OS instance identity, session identity, user, login time, session type/origin (when available), last observed OS state, state-observation time, and last verification time.

A session can be `closing` for an extended period and must still be shown. Staleness (how recently the host verified it) is distinct from OS state (what the OS last reported). No response should imply that missing reports prove termination.

## Requirements and project files

- [development_roadmap.md](development_roadmap.md): initial release design decisions, implementation phases and acceptance gates.
- [requirements.md](requirements.md): authoritative functional, security, and operational behavior.
- [requirements-dev.md](requirements-dev.md): Python implementation and development constraints.
- [regression_testing_requirements.md](regression_testing_requirements.md): mandatory regression-test coverage and isolation.
- [AGENTS.md](AGENTS.md): rules for automated/AI-assisted changes.
- [CONTRIBUTING.md](CONTRIBUTING.md): contribution workflow.
- [SECURITY.md](SECURITY.md): vulnerability reporting and security deployment guidance.

## Open decisions

The initial specification does not select the transport, service/API protocol, storage engine, OS enumeration adapter, authentication method, group names, inventory cadence, exact reporting UX, administrative removal workflow, or fallback deletion criteria. Implementers must record and obtain agreement on these choices rather than quietly assuming them.

## License

See the existing [LICENSE](LICENSE) file. The license is unchanged.

Central persistence uses SQLite under `/var/lib/rollcall/` by default. Application clients and host reporters access session information exclusively through the central service.

Host identity is centrally assigned and associated with an application-specific machine identifier, authenticated reporting identity and observed hostname/network attributes. Session keys combine internal host ID, Linux boot ID and OS session ID. Domain membership is optional; ambiguous host identification never authorizes automatic session removal.

Session discovery uses systemd-logind through D-Bus, supplemented by PAM lifecycle notifications. Reports distinguish individual sessions on the same host using available login time, service, remote origin, terminal/display, state and idle information.

Host reporting, queries and administrative operations use a versioned HTTPS REST API with JSON and mandatory TLS validation.

Hosts are explicitly enrolled by authorized administrators on the repository host and authenticate using SSH host keys over HTTPS challenge-response. Scriptable enrollment supports external provisioning automation without requiring domain membership.

Read-only user queries and PAM login displays support transparent authentication through enrolled hosts' trusted OS user identity attestation, with central authorization.

Privileged human session changes and host enrollment require authorized local execution on the repository host (including via SSH login). Remote host attestation permits read-only user queries, not privileged human writes.

Users are identified across hosts by matching OS-established usernames and numeric UIDs, independent of domain membership.

Configurable repository-host OS groups control elevated access: rollcall_auditors, rollcall_admins and rollcall_enrollment. Ordinary authenticated users need no special group.

Repository-local root implicitly holds all administrative privileges; root on participating hosts receives no implicit network-wide elevation.

Session records are removed only on verified authoritative absence/termination, verified reboot, or authorized audited administrative removal. No age-based automatic removal is supported in the initial release; administrative removal does not terminate OS sessions.

Login display is best effort with a configurable two-second default end-to-end deadline. Reporting is asynchronous, and logout never waits for network communication.

RollCall provides terminal and graphical login notifications, interactive session queries and JSON output. Graphical dialog modality is configurable and disabled by default; privileged administrative commands are separate.

Deployment uses three RPM packages (rollcall-common, rollcall-server, rollcall-client) built from a single SPEC file. Server and client are independently installable with matching common dependencies. Packaging implementation is planned for Phase 10.
