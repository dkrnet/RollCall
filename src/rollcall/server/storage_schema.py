# SPDX-License-Identifier: AGPL-3.0-only
"""Forward-only SQLite migrations, executed by the repository in a transaction."""

APPLICATION_ID = int.from_bytes(b"RCLL", "big")
SCHEMA_VERSION = 3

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
    2: (
        """CREATE TABLE live_generations (
            host_id TEXT NOT NULL, boot_id TEXT NOT NULL, generation INTEGER NOT NULL,
            PRIMARY KEY(host_id, boot_id),
            FOREIGN KEY(host_id, boot_id, generation)
                REFERENCES report_generations(host_id, boot_id, generation)
        )""",
        """CREATE TABLE report_receipts (
            host_id TEXT NOT NULL, boot_id TEXT NOT NULL, generation INTEGER NOT NULL,
            sequence INTEGER NOT NULL CHECK(sequence > 0),
            digest TEXT NOT NULL CHECK(length(digest) = 64),
            PRIMARY KEY(host_id, boot_id, generation, sequence),
            FOREIGN KEY(host_id, boot_id, generation)
                REFERENCES report_generations(host_id, boot_id, generation)
        )""",
        """CREATE TABLE instance_reporting (
            host_id TEXT NOT NULL, boot_id TEXT NOT NULL,
            last_report_us INTEGER NOT NULL CHECK(typeof(last_report_us) = 'integer'),
            last_complete_inventory_us INTEGER,
            CHECK(last_complete_inventory_us IS NULL OR last_complete_inventory_us <= last_report_us),
            PRIMARY KEY(host_id, boot_id),
            FOREIGN KEY(host_id, boot_id) REFERENCES host_instances(host_id, boot_id)
        )""",
        """CREATE TABLE audit_operations (
            operation_id INTEGER PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES hosts(host_id),
            action TEXT NOT NULL CHECK(action IN ('termination','inventory_absence','verified_boot','admin_override')),
            at_us INTEGER NOT NULL CHECK(typeof(at_us) = 'integer'),
            actor_username TEXT, actor_uid INTEGER, reason TEXT,
            boot_id TEXT, prior_boot_id TEXT,
            FOREIGN KEY(host_id, boot_id) REFERENCES host_instances(host_id, boot_id),
            FOREIGN KEY(host_id, prior_boot_id) REFERENCES host_instances(host_id, boot_id),
            CHECK((action = 'verified_boot' AND prior_boot_id IS NOT NULL AND boot_id IS NOT NULL)
                  OR (action != 'verified_boot' AND prior_boot_id IS NULL)),
            CHECK((action = 'admin_override' AND actor_username IS NOT NULL AND actor_uid IS NOT NULL
                   AND reason IS NOT NULL) OR (action != 'admin_override' AND actor_username IS NULL
                   AND actor_uid IS NULL AND reason IS NULL))
        )""",
        """CREATE TABLE audit_sessions (
            operation_id INTEGER NOT NULL REFERENCES audit_operations(operation_id),
            boot_id TEXT NOT NULL, session_id TEXT NOT NULL,
            PRIMARY KEY(operation_id, boot_id, session_id)
        )""",
    ),
    3: (
        """CREATE TABLE host_authority_versions (
            host_id TEXT NOT NULL PRIMARY KEY REFERENCES hosts(host_id),
            revision INTEGER NOT NULL CHECK(typeof(revision) = 'integer' AND revision >= 1)
        )""",
        """CREATE TABLE trusted_public_keys (
            credential_ref TEXT PRIMARY KEY NOT NULL REFERENCES credential_bindings(credential_ref),
            public_key TEXT NOT NULL, algorithm TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('ssh_host', 'dedicated'))
        )""",
        """CREATE TABLE identity_holds (
            host_id TEXT NOT NULL PRIMARY KEY REFERENCES hosts(host_id),
            credential_ref TEXT NOT NULL REFERENCES credential_bindings(credential_ref),
            candidate_boot_id TEXT NOT NULL, candidate_machine_id TEXT NOT NULL,
            observed_us INTEGER NOT NULL, reason TEXT NOT NULL
        )""",
        """CREATE TABLE boot_approvals (
            host_id TEXT NOT NULL PRIMARY KEY REFERENCES hosts(host_id),
            credential_ref TEXT NOT NULL REFERENCES trusted_public_keys(credential_ref),
            boot_id TEXT NOT NULL, prior_boot_id TEXT,
            approved_us INTEGER NOT NULL, expires_us INTEGER NOT NULL,
            CHECK(expires_us > approved_us)
        )""",
        """CREATE TABLE enrollment_audit (
            operation_id INTEGER PRIMARY KEY,
            host_id TEXT NOT NULL REFERENCES hosts(host_id),
            action TEXT NOT NULL CHECK(action IN ('enroll','rotate','revoke','disable','enable',
                                                   'approve_instance','identity_hold','consume_approval')),
            at_us INTEGER NOT NULL, actor_username TEXT, actor_uid INTEGER,
            credential_ref TEXT, boot_id TEXT, reason TEXT NOT NULL,
            CHECK((actor_username IS NULL AND actor_uid IS NULL
                   AND action IN ('identity_hold','consume_approval'))
               OR (actor_username IS NOT NULL AND actor_uid IS NOT NULL
                   AND action NOT IN ('identity_hold','consume_approval')))
        )""",
    ),
}
