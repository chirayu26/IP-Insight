"""SQLite-backed lookup cache and persistence helpers with configurable TTL."""

from __future__ import annotations

import sqlite3
import json
from datetime import datetime, timezone
from typing import Any


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as ISO-8601 (Z suffix)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_iso(ts_str: str) -> datetime | None:
    """Parse an ISO-8601 UTC timestamp string into an aware datetime."""
    if not ts_str:
        return None
    normalized = ts_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def row_to_lookup_dict(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a lookups SQLite row into a JSON-serializable dictionary."""
    result = {
        "id": row["id"],
        "ip": row["ip"],
        "ip_version": row["ip_version"],
        "country": row["country"],
        "country_code": row["country_code"],
        "region": row["region"],
        "city": row["city"],
        "zip_code": row["zip_code"],
        "lat": row["lat"],
        "lon": row["lon"],
        "isp": row["isp"],
        "org": row["org"],
        "asn": row["asn"],
        "timezone": row["timezone"],
        "hostname": row["hostname"],
        "cached": bool(row["cached_hit"]),
        "timestamp": row["timestamp"],
        "anonymity": {
            "classification": row["classification"] if "classification" in row.keys() else "unknown",
            "provider": row["provider"] if "provider" in row.keys() else "",
            "service_detail": row["service_detail"] if "service_detail" in row.keys() else "",
            "is_anonymized": (row["classification"] if "classification" in row.keys() else "unknown") in {"vpn", "private_relay", "tor", "proxy", "residential_proxy"},
            "bot_likelihood": row["bot_likelihood"] if "bot_likelihood" in row.keys() else "low",
            "abuse_score": row["abuse_score"] if "abuse_score" in row.keys() else None,
            "risk_level": row["risk_level"] if "risk_level" in row.keys() else "low",
            "confidence": row["confidence"] if "confidence" in row.keys() else "low",
            "evidence": json.loads(row["evidence_json"]) if "evidence_json" in row.keys() and row["evidence_json"] else [],
            "sources": [],
        },
    }
    return result


def get_cached_lookup(
    conn: sqlite3.Connection,
    ip: str,
    ttl_seconds: int = 86400,
) -> dict[str, Any] | None:
    """Return a fresh cached lookup for `ip` if within `ttl_seconds`, else None."""
    if ttl_seconds <= 0:
        return None

    row = conn.execute(
        """
        SELECT id, ip, ip_version, country, country_code, region, city,
               zip_code, lat, lon, isp, org, asn, timezone, hostname,
               classification, provider, service_detail, risk_level, confidence,
               bot_likelihood, abuse_score, evidence_json, cached_hit, timestamp
        FROM lookups
        WHERE ip = ? AND cached_hit = 0
        ORDER BY timestamp DESC, id DESC
        LIMIT 1
        """,
        (ip,),
    ).fetchone()

    if row is None:
        return None

    fetched_at = _parse_utc_iso(row["timestamp"])
    if fetched_at is None:
        return None

    age_seconds = (datetime.now(timezone.utc) - fetched_at).total_seconds()
    if age_seconds > ttl_seconds:
        return None

    result = row_to_lookup_dict(row)
    result["cached"] = True
    return result


def save_lookup(
    conn: sqlite3.Connection,
    record: dict[str, Any],
    cached_hit: bool = False,
) -> dict[str, Any]:
    """Persist a lookup record into the lookups table and return the stored dict."""
    timestamp = utc_now_iso()
    cursor = conn.execute(
        """
        INSERT INTO lookups (
            ip, ip_version, country, country_code, region, city, zip_code,
            lat, lon, isp, org, asn, timezone, hostname,
            classification, provider, service_detail, risk_level, confidence,
            bot_likelihood, abuse_score, evidence_json, cached_hit, timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["ip"],
            int(record.get("ip_version", 4)),
            record.get("country", "") or "",
            record.get("country_code", "") or "",
            record.get("region", "") or "",
            record.get("city", "") or "",
            record.get("zip_code", "") or "",
            record.get("lat"),
            record.get("lon"),
            record.get("isp", "") or "",
            record.get("org", "") or "",
            record.get("asn", "") or "",
            record.get("timezone", "") or "",
            record.get("hostname", "") or "",
            (record.get("anonymity") or {}).get("classification", "unknown"),
            (record.get("anonymity") or {}).get("provider", ""),
            (record.get("anonymity") or {}).get("service_detail", ""),
            (record.get("anonymity") or {}).get("risk_level", "low"),
            (record.get("anonymity") or {}).get("confidence", "low"),
            (record.get("anonymity") or {}).get("bot_likelihood", "low"),
            (record.get("anonymity") or {}).get("abuse_score"),
            json.dumps((record.get("anonymity") or {}).get("evidence", [])),
            1 if cached_hit else 0,
            timestamp,
        ),
    )
    conn.commit()

    saved = dict(record)
    saved["id"] = cursor.lastrowid
    saved["cached"] = bool(cached_hit)
    saved["timestamp"] = timestamp
    return saved
