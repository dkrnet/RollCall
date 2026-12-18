# SPDX-License-Identifier: AGPL-3.0-only
"""Forward-only SQLite migrations, executed by the repository in a transaction."""

APPLICATION_ID = int.from_bytes(b"RCLL", "big")
SCHEMA_VERSION = 1

# SQL syntax is restricted to SQLite 3.24-compatible constructs.
MIGRATIONS = {
    1: (
        """CREATE TABLE hosts (
            host_id TEXT NOT NULL PRIMARY KEY,
            derived_machine_id TEXT NOT NULL CHECK(length(derived_machine_id) > 0),
            hostname TEXT, fqdn TEXT,
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
            current_boot_id TEXT,
            FOREIGN KEY(host_id, current_boot_id) REFERENCES host_instances(host_id, boot_id)
        )""",
        "CREATE INDEX hosts_machine ON hosts(derived_machine_id)",
        """CREATE TABLE host_instances (
            host_id TEXT NOT NULL REFERENCES hosts(host_id),
            boot_id TEXT NOT NULL CHECK(length(boot_id) > 0),
            first_observed_us INTEGER NOT NULL CHECK(typeof(first_observed_us) = 'integer'),
            PRIMARY KEY(host_id, boot_id)
        )""",
        """CREATE TABLE host_addresses (
            host_id TEXT NOT NULL REFERENCES hosts(host_id),
            kind TEXT NOT NULL CHECK(kind IN ('ip', 'mac')),
            value TEXT NOT NULL CHECK(length(value) > 0),
            PRIMARY KEY(host_id, kind, value)
        )""",
        """CREATE TABLE credential_bindings (
            credential_ref TEXT NOT NULL PRIMARY KEY CHECK(length(credential_ref) > 0),
            host_id TEXT NOT NULL REFERENCES hosts(host_id),
            enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1))
        )""",
        "CREATE INDEX credentials_host ON credential_bindings(host_id)",
        """CREATE TABLE report_generations (
            host_id TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            generation INTEGER NOT NULL CHECK(typeof(generation) = 'integer' AND generation >= 0),
            PRIMARY KEY(host_id, boot_id, generation),
            FOREIGN KEY(host_id, boot_id) REFERENCES host_instances(host_id, boot_id)
        )""",
        """CREATE TABLE session_order (
            host_id TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            session_id TEXT NOT NULL CHECK(length(session_id) > 0),
            generation INTEGER NOT NULL,
            sequence INTEGER NOT NULL CHECK(typeof(sequence) = 'integer' AND sequence >= 0),
            disposition TEXT NOT NULL CHECK(disposition IN ('present','terminated','inventory_absent')),
            PRIMARY KEY(host_id, boot_id, session_id),
            FOREIGN KEY(host_id, boot_id, generation)
                REFERENCES report_generations(host_id, boot_id, generation)
        )""",
        """CREATE TABLE sessions (
            host_id TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            session_id TEXT NOT NULL,
            username TEXT COLLATE BINARY NOT NULL CHECK(length(username) > 0),
            uid INTEGER NOT NULL CHECK(typeof(uid) = 'integer' AND uid BETWEEN 0 AND 4294967294),
            last_verified_us INTEGER NOT NULL CHECK(typeof(last_verified_us) = 'integer'),
            received_us INTEGER NOT NULL CHECK(typeof(received_us) = 'integer'),
            state_observed_us INTEGER, transition_us INTEGER, started_us INTEGER,
            session_type TEXT, login_service TEXT, remote_host TEXT, remote_address TEXT,
            terminal TEXT, display TEXT, os_state TEXT,
            idle_hint INTEGER CHECK(idle_hint IN (0, 1)),
            idle_since_us INTEGER,
            PRIMARY KEY(host_id, boot_id, session_id),
            FOREIGN KEY(host_id, boot_id, session_id)
                REFERENCES session_order(host_id, boot_id, session_id)
        )""",
        "CREATE INDEX sessions_owner ON sessions(username, uid)",
        """CREATE TABLE inventory_boundaries (
            host_id TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            generation INTEGER NOT NULL,
            sequence INTEGER NOT NULL CHECK(typeof(sequence) = 'integer' AND sequence >= 0),
            PRIMARY KEY(host_id, boot_id),
            FOREIGN KEY(host_id, boot_id, generation)
                REFERENCES report_generations(host_id, boot_id, generation)
        )""",
        """CREATE TABLE host_reporting (
            host_id TEXT NOT NULL PRIMARY KEY REFERENCES hosts(host_id),
            last_report_us INTEGER NOT NULL CHECK(typeof(last_report_us) = 'integer'),
            last_complete_inventory_us INTEGER,
            CHECK(last_complete_inventory_us IS NULL OR last_complete_inventory_us <= last_report_us)
        )""",
    ),
}
