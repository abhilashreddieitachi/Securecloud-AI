CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    role          TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    name          TEXT NOT NULL,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'locked')),
    locked_until  TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS files (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id       INTEGER NOT NULL REFERENCES users(id),
    title          TEXT NOT NULL,
    orig_filename  TEXT NOT NULL,
    mime           TEXT,
    description    TEXT,
    size           INTEGER NOT NULL,
    sha256         TEXT NOT NULL,
    sensitivity    TEXT NOT NULL,
    confidence     REAL NOT NULL,
    findings       TEXT NOT NULL,   -- JSON {detector: count}
    tags           TEXT NOT NULL,   -- JSON list
    threat_score   INTEGER NOT NULL,
    threat_reasons TEXT NOT NULL,   -- JSON list
    layers         TEXT NOT NULL,   -- JSON list of algorithms
    wrapped_key    BLOB NOT NULL,
    crypto_meta    TEXT NOT NULL,
    frag_count     INTEGER NOT NULL,
    frag_hashes    TEXT NOT NULL,
    placement      TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (owner_id, title)
);

CREATE TABLE IF NOT EXISTS shares (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id    INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    to_id      INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (file_id, to_id)
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    kind        TEXT NOT NULL,    -- login_ok login_fail upload upload_blocked download share otp_fail
    ip          TEXT,
    file_id     INTEGER,
    features    TEXT,             -- JSON feature vector used by the model
    risk        INTEGER NOT NULL DEFAULT 0,
    is_anomaly  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id),
    severity   TEXT NOT NULL,     -- low medium high
    title      TEXT NOT NULL,
    detail     TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS otps (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    purpose    TEXT NOT NULL,
    code_hash  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    used       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
