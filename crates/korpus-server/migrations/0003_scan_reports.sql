-- Append-only scan reports uploaded by enrolled devices. Each row carries the
-- household and device it belongs to, the scanned artifact's path, size, and
-- optional SHA-256 fingerprint, the verdict classification and evidence fields
-- that reconstruct the domain verdict, and both the device-reported scan
-- instant and the server receipt instant. Timestamps are whole seconds since
-- the Unix epoch.

CREATE TABLE scan_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id BLOB NOT NULL,
    device_id BLOB NOT NULL,
    path TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    file_hash BLOB,
    verdict TEXT NOT NULL,
    evidence_kind TEXT NOT NULL,
    evidence_hash BLOB,
    rule_id TEXT,
    rule_offset INTEGER,
    not_evaluated TEXT,
    scanned_at INTEGER NOT NULL,
    received_at INTEGER NOT NULL
);

-- The dashboard lists a household's newest reports in append order.
CREATE INDEX scan_reports_household_id_idx ON scan_reports (household_id, id);
