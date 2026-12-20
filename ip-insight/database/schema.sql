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
    classification TEXT NOT NULL DEFAULT 'unknown',
    provider TEXT NOT NULL DEFAULT '',
    service_detail TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL DEFAULT 'low',
    confidence TEXT NOT NULL DEFAULT 'low',
    bot_likelihood TEXT NOT NULL DEFAULT 'low',
    abuse_score REAL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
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

CREATE TABLE IF NOT EXISTS bulk_jobs (
    job_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'queued',
    progress_done INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0,
    total_found INTEGER NOT NULL DEFAULT 0,
    unique_ips INTEGER NOT NULL DEFAULT 0,
    total_hits INTEGER NOT NULL DEFAULT 0,
    skipped_private INTEGER NOT NULL DEFAULT 0,
    skipped_invalid INTEGER NOT NULL DEFAULT 0,
    cached_hits INTEGER NOT NULL DEFAULT 0,
    succeeded INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS bulk_results (
    job_id TEXT NOT NULL,
    ip TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 1,
    success INTEGER NOT NULL DEFAULT 0,
    country TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    lat REAL,
    lon REAL,
    isp TEXT NOT NULL DEFAULT '',
    org TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    cached INTEGER NOT NULL DEFAULT 0,
    classification TEXT NOT NULL DEFAULT 'unknown',
    provider TEXT NOT NULL DEFAULT '',
    service_detail TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL DEFAULT 'low',
    confidence TEXT NOT NULL DEFAULT 'low',
    bot_likelihood TEXT NOT NULL DEFAULT 'low',
    abuse_score REAL,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, ip)
);
