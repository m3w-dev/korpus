-- Administrative users. Only the Argon2 PHC string is stored; the plaintext
-- password never reaches the database. Lockout state is kept here so it
-- survives restarts.

CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id BLOB NOT NULL REFERENCES households(id),
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at INTEGER NOT NULL,
    disabled_at INTEGER,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER
);
