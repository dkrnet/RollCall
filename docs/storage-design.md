# Central repository — Phase 2 design

## Scope and authority

This is the internal persistence adapter for the central service only. It is not an enrollment API, authentication mechanism, authorization mechanism, report receiver, or reconciliation engine. Its callers must establish host identity, report validity, observation order and removal authority before persisting a reconciled decision. No client/PAM/CLI component opens the database; no database maintenance command is exposed remotely. The host proof, report-generation fencing, replay/conflict resolution, verified reboot and administrative audit/order policies remain gates for Phases 3–4.

## Storage model (schema 1)

| Table | Key and purpose |
| --- | --- |
| hosts | Centrally generated random UUID; derived machine identifier and mutable hostname/FQDN; enabled flag and optional verified-current boot pointer |
| host_addresses | Host + address type + value; supporting observed IP/MAC values (never credentials) |
| credential_bindings | Unique opaque approved credential reference bound to one internal host; enabled flag independent of inventory |
| host_instances | Internal host ID + Linux boot ID; immutable first observation time |
| report_generations | Host ID + boot ID + server-established generation ordinal; durable register for later fencing; does not establish fencing itself |
| session_order | Host, boot, session ID; latest effective generation/sequence and disposition (present, terminated, inventory-absent); retained independently of the active inventory |
| sessions | Same composite key, exact username and numeric UID, optional OS fields and distinct observation, transition, verification and central receipt times |
| inventory_boundaries | Per host/boot, latest authoritative complete-inventory position selected by reconciliation |
| host_reporting | Per host, last accepted report receipt time and last accepted complete-inventory receipt time |

A derived machine identifier, hostname, network value or boot ID is not a global host key. Duplicate derived machine IDs and boot IDs across registered hosts are representable and discoverable without automatic merging or removal. Credential references cannot be bound simultaneously to two hosts. That constraint catches registration conflicts, not physical clones presenting the same credentials. Exact credential fingerprint/key encoding, signing, rotation, challenge and conflict proof are Phase 4 decisions. No private keys or user credentials are stored here.

A fresh registration always receives an independent central UUID; there is no automatic lookup-or-create based on machine ID. A reinstall or changed identifiers require a separately authorized enrollment/conflict decision to retain the internal ID or create another; the storage layer cannot choose. Machine-ID derivation and network-attribute validation happen in later trusted components. Only a caller that has verified the operating instance may set the current-boot pointer; setting it never removes any inventory. Phase 3 must reconcile prior-boot records transactionally after the verified transition.

Session identity is host + boot + OS session ID; owner is exact (username, numeric UID), binary/case-sensitive, not a username-based foreign key. Stored owners cannot be silently reassigned on updates. Unknown optional OS fields remain NULL. Timestamps are integer microseconds since the UTC Unix epoch; the timestamp representing actual OS transition, observation of state, verification and central receipt are distinct. Idle hint is NULL/false/true. Raw OS state remains text, not an enum and not a removal flag.

Observation positions are pairs of nonnegative integers (generation, sequence). The persistence adapter stores a reconciled position and refuses a regression to a lower position for the same session or inventory boundary. This is a last-resort structural guard, not a protocol decision: the reconciler in Phase 3 will decide whether a generation is authorized, how observations are ordered, how older nonconflicting fields are combined, and whether replays represent duplicates. Do not use a host-wide high-water mark to discard reports. A complete-inventory boundary can represent even an empty inventory, but only the later reconciler determines completeness and authorizes absence. Tombstones survive deletion of active rows and restarts. Administrative override ordering, audit schema and retention/replay-metadata compaction are intentionally left to Phase 3; no administrative removal operation is implemented.

## SQLite and operational model

- Use Python's standard-library sqlite3, SQL compatible with SQLite 3.24+ (single-conflict-target UPSERT); no third-party runtime dependency. The Python library's actual SQLite version is checked when opening. Confirm the deployed RHEL 8.10/Python 3.12 and RHEL 9/Python 3.9 libraries during platform tests. See [SQLite UPSERT history](https://www.sqlite.org/lang_upsert.html).
- Database file: rollcall.sqlite3 inside the configurable server data directory (/var/lib/rollcall by default). The deployment must create a private directory owned by the service identity; the adapter does not create or chmod directories. Reject symbolic links, nonregular/multiply-linked or group/world-accessible files, and directories accessible by group/other. Create new files with mode 0600, use rollback journal (DELETE) with synchronous FULL, no WAL requirement; SQLite sidecars are confined to the private directory. Packaging and actual SELinux controls are Phase 10.
- Explicit initialize, PRAGMA application_id and user_version, forward-only versioned migrations executed statement-by-statement inside BEGIN IMMEDIATE. Reject foreign/unrecognized databases, wrong application IDs, and newer schemas; never silently recreate or downgrade an existing store. Back up before future schema upgrades.
- A new connection per explicit read or write transaction, foreign keys enabled, bounded SQLite busy timeout (one second by default), read transactions query-only; write transactions use BEGIN IMMEDIATE, commit on success, rollback on failure. Multi-statement storage operations use savepoints so failures cannot leave partial mutations even when the outer caller catches the exception. No work is started at import. Actual central service total request deadlines and concurrency gates remain Phase 5.
- Use SQLite online backup API into a private staged file, check application/schema identity, quick integrity and foreign keys, then publish without overwriting an existing destination. Restore is an explicit offline recovery to a fresh private repository directory, never replacement of an existing live database. A monotonic deadline bounds backup retry/progress work; filesystem operations rely on OS I/O behavior. A future maintenance interface must enforce authentication, authorization, audit, operator verification, backup retention and documented procedures. No direct database copying by unprivileged clients.

The adapter is deliberately not a supported operational database administration interface. A successful unit test on a development SQLite build does not establish real RHEL packaging, permissions or service behavior.
