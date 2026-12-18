-- Households, enrolled devices, single-use enrollment tokens, and the audit
-- trail. Timestamps are whole seconds since the Unix epoch.

CREATE TABLE households (
    id BLOB PRIMARY KEY,
    created_at INTEGER NOT NULL
);

CREATE TABLE devices (
    id BLOB PRIMARY KEY,
    household_id BLOB NOT NULL REFERENCES households(id),
    name TEXT NOT NULL,
    public_key BLOB NOT NULL,
    enrolled_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    last_heartbeat_at INTEGER,
    revoked_at INTEGER
);

CREATE TABLE enrollment_tokens (
    code_hash BLOB PRIMARY KEY,
    household_id BLOB NOT NULL REFERENCES households(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    -- Enrollment consumes the token before the device row is inserted, so the
    -- reference is checked at COMMIT, after the device exists.
    consumed_by_device_id BLOB REFERENCES devices(id) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE audit_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id BLOB NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    at INTEGER NOT NULL
);

-- The dashboard lists devices by household; the audit trail is read in order.
CREATE INDEX devices_household_id_idx ON devices (household_id);
CREATE INDEX enrollment_tokens_household_id_idx ON enrollment_tokens (household_id);
CREATE INDEX audit_entries_household_id_idx ON audit_entries (household_id, id);
