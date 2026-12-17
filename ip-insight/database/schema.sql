-- IP Insight SQLite schema

CREATE TABLE IF NOT EXISTS lookups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    ip_version INTEGER NOT NULL DEFAULT 4,
    country TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    zip_code TEXT NOT NULL DEFAULT '',
    lat REAL,
    lon REAL,
    isp TEXT NOT NULL DEFAULT '',
    org TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    cached_hit INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_lookups_ip_timestamp
    ON lookups (ip, timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_lookups_timestamp
    ON lookups (timestamp DESC);

CREATE TABLE IF NOT EXISTS bulk_batches (
    batch_id TEXT PRIMARY KEY,
    results_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
