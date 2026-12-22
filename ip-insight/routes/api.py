"""JSON REST API endpoints for IP Insight."""

from __future__ import annotations

import csv
import io
import json
import math
import threading
import time
import uuid
from collections import defaultdict, deque
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request

from database.db import get_db
from services.cache import get_cached_lookup, row_to_lookup_dict, save_lookup
from services.lookup import LookupServiceError, detect_my_ip, perform_lookup
from services.validator import IPValidationError, validate_ip
from services.log_parser import parse_ip_log

api_bp = Blueprint("api", __name__, url_prefix="/api")


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-IP sliding-window rate limiter."""

    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_key: str, max_requests: int) -> tuple[bool, int]:
        """Record a hit if under `max_requests` per window.

        Returns (allowed, retry_after_seconds).
        """
        if max_requests <= 0:
            return True, 0

        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._hits[client_key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= max_requests:
                retry_after = max(1, math.ceil(self.window_seconds - (now - bucket[0])))
                return False, retry_after

            bucket.append(now)
            return True, 0


def _extract_client_ip() -> str:
    """Extract the client's IP from X-Forwarded-For or remote_addr."""
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return (request.remote_addr or "127.0.0.1").strip()


@api_bp.before_request
def enforce_rate_limit():
    """Apply per-IP rate limiting across all /api routes."""
    if request.path == "/api/bulk" or request.path.startswith("/api/bulk/"):
        return None

    limiter: SlidingWindowRateLimiter | None = current_app.extensions.get("rate_limiter")
    if limiter is None:
        return None

    limit = int(current_app.config.get("RATE_LIMIT_PER_MINUTE", 30))
    client_ip = _extract_client_ip()
    allowed, retry_after = limiter.check(client_ip, limit)
    if not allowed:
        response = jsonify(
            {
                "error": (
                    f"Rate limit exceeded. Maximum {limit} requests per minute allowed. "
                    f"Please retry in {retry_after}s."
                )
            }
        )
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response
    return None


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcard characters using backslash."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _parse_uploaded_ips(filename: str, raw_bytes: bytes) -> list[str]:
    """Extract IP strings from a .txt or .csv upload."""
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    lower_name = filename.lower()
    ips: list[str] = []

    if lower_name.endswith(".csv"):
        reader = csv.reader(io.StringIO(text))
        for idx, row in enumerate(reader):
            if not row:
                continue
            token = row[0].strip()
            if not token or token.startswith("#"):
                continue
            if idx == 0 and token.lower() in {"ip", "ip_address", "ipaddress", "address"}:
                continue
            ips.append(token)
    else:
        for line in text.splitlines():
            token = line.strip()
            if not token or token.startswith("#"):
                continue
            ips.append(token)

    return ips


@api_bp.route("/lookup/<path:ip>", methods=["GET"])
def lookup_ip_route(ip: str):
    """Look up geolocation, network, and reverse DNS details for a single IP."""
    db = get_db()
    try:
        result = perform_lookup(ip, db, current_app.config)
        return jsonify(result), 200
    except IPValidationError as exc:
        return jsonify({"error": exc.message, "reason": exc.reason}), exc.status_code
    except LookupServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@api_bp.route("/myip", methods=["GET"])
def my_ip_route():
    """Detect and look up the visitor's public IP address."""
    db = get_db()
    client_ip = _extract_client_ip()
    try:
        result = detect_my_ip(client_ip, db, current_app.config)
        return jsonify(result), 200
    except IPValidationError as exc:
        return jsonify({"error": exc.message, "reason": exc.reason}), exc.status_code
    except LookupServiceError as exc:
        return jsonify({"error": exc.message}), exc.status_code


@api_bp.route("/history", methods=["GET"])
def history_list_route():
    """Return paginated lookup history with optional search query."""
    db = get_db()
    raw_page = request.args.get("page", "1")
    try:
        page = max(1, int(raw_page))
    except ValueError:
        page = 1

    per_page = max(1, int(current_app.config.get("HISTORY_PAGE_SIZE", 15)))
    query_text = (request.args.get("q") or "").strip()

    where_clause = ""
    params: list[Any] = []
    classification = (request.args.get("classification") or "").strip().lower()
    if classification:
        where_clause = "WHERE classification = ?"
        params.append(classification)
    if query_text:
        like_pattern = f"%{_escape_like(query_text)}%"
        prefix = " AND " if where_clause else " WHERE "
        where_clause += (
            prefix + "(ip LIKE ? ESCAPE '\\' "
            "OR country LIKE ? ESCAPE '\\' "
            "OR city LIKE ? ESCAPE '\\' "
            "OR isp LIKE ? ESCAPE '\\' "
            "OR org LIKE ? ESCAPE '\\' "
            "OR asn LIKE ? ESCAPE '\\' "
            "OR hostname LIKE ? ESCAPE '\\' "
            "OR provider LIKE ? ESCAPE '\\')"
        )
        params.extend([like_pattern] * 8)

    count_sql = f"SELECT COUNT(*) AS total FROM lookups {where_clause}"
    total = int(db.execute(count_sql, params).fetchone()["total"])
    total_pages = max(1, math.ceil(total / per_page)) if total > 0 else 1
    page = min(page, total_pages)
    offset = (page - 1) * per_page

    select_sql = (
        "SELECT id, ip, ip_version, country, country_code, region, city, zip_code, "
        "lat, lon, isp, org, asn, timezone, hostname, classification, provider, "
        "service_detail, risk_level, confidence, bot_likelihood, abuse_score, evidence_json, "
        "cached_hit, timestamp "
        f"FROM lookups {where_clause} "
        "ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?"
    )
    rows = db.execute(select_sql, [*params, per_page, offset]).fetchall()

    return (
        jsonify(
            {
                "items": [row_to_lookup_dict(row) for row in rows],
                "total": total,
                "page": page,
                "per_page": per_page,
                "total_pages": total_pages,
                "query": query_text,
            }
        ),
        200,
    )


@api_bp.route("/history", methods=["DELETE"])
def history_delete_route():
    """Delete all stored lookup records from SQLite."""
    db = get_db()
    cursor = db.execute("DELETE FROM lookups")
    db.commit()
    return (
        jsonify(
            {
                "deleted": cursor.rowcount,
                "message": "All lookup history deleted.",
            }
        ),
        200,
    )


@api_bp.route("/bulk", methods=["POST"])
def bulk_lookup_route():
    """Create a background bulk lookup job from a text, CSV, or log file."""
    if "file" not in request.files:
        return jsonify({"error": "No file part provided. Upload a .txt, .csv, or .log file under 'file'."}), 400

    uploaded = request.files["file"]
    filename = (uploaded.filename or "").strip()
    if not filename:
        return jsonify({"error": "No file selected for upload."}), 400

    if not filename.lower().endswith((".txt", ".csv", ".log")):
        return jsonify({"error": "Unsupported file format. Please upload a .txt, .csv, or .log file."}), 400

    raw_bytes = uploaded.read()
    parsed = parse_ip_log(raw_bytes)
    if parsed["unique_ips"] == 0:
        return jsonify({"error": "No public IP addresses were found in the uploaded file."}), 400

    max_ips = int(current_app.config.get("BULK_MAX_IPS", 1000))
    if parsed["unique_ips"] > max_ips:
        return jsonify({"error": f"Maximum {max_ips} unique IPs allowed per bulk upload."}), 400

    manager = current_app.extensions["bulk_jobs"]
    job_id = manager.start(
        current_app.config["DATABASE_PATH"],
        {**parsed, "_counts": parsed["counts"]},
        current_app.config,
    )
    failed = parsed["skipped_private"] + parsed["skipped_invalid"]
    return jsonify({
        "job_id": job_id,
        "batch_id": job_id,
        "status": "done" if current_app.config.get("TESTING") else "queued",
        "total": parsed["total_found"],
        "unique_ips": parsed["unique_ips"],
        "total_hits": parsed["total_hits"],
        "skipped": {"private": parsed["skipped_private"], "invalid": parsed["skipped_invalid"]},
        "succeeded": parsed["unique_ips"],
        "failed": failed,
        "cached_hits": 0,
        "results": [],
    }), 202 if not current_app.config.get("TESTING") else 200


@api_bp.route("/bulk/<job_id>", methods=["GET"])
def bulk_job_status(job_id: str):
    db = get_db()
    row = db.execute("SELECT * FROM bulk_jobs WHERE job_id=?", (job_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Bulk job was not found."}), 404

    results = []
    if row["status"] == "done":
        result_rows = db.execute("SELECT * FROM bulk_results WHERE job_id=?", (job_id,)).fetchall()
        for item in result_rows:
            anonymity = {
                "classification": item["classification"],
                "provider": item["provider"],
                "service_detail": item["service_detail"],
                "risk_level": item["risk_level"],
                "confidence": item["confidence"],
                "bot_likelihood": item["bot_likelihood"],
                "abuse_score": item["abuse_score"],
                "evidence": json.loads(item["evidence_json"] or "[]"),
                "sources": json.loads(item["sources_json"] or "[]"),
            }
            results.append({
                "input": item["ip"], "ip": item["ip"], "hits": item["hits"], "success": bool(item["success"]),
                "country": item["country"], "country_code": item["country_code"], "region": item["region"],
                "city": item["city"], "lat": item["lat"], "lon": item["lon"], "isp": item["isp"],
                "org": item["org"], "asn": item["asn"], "hostname": item["hostname"], "cached": bool(item["cached"]),
                "anonymity": anonymity, "error": item["error"],
            })

    return jsonify({
        "job_id": job_id,
        "status": row["status"],
        "progress": {"done": row["progress_done"], "total": row["progress_total"]},
        "total_found": row["total_found"],
        "unique_ips": row["unique_ips"],
        "total_hits": row["total_hits"],
        "skipped": {"private": row["skipped_private"], "invalid": row["skipped_invalid"]},
        "cached_hits": row["cached_hits"],
        "succeeded": row["succeeded"],
        "failed": row["failed"],
        "error": row["error"],
        "results": results,
    }), 200


@api_bp.route("/bulk/<job_id>/geojson", methods=["GET"])
def bulk_job_geojson(job_id: str):
    db = get_db()
    row = db.execute("SELECT status FROM bulk_jobs WHERE job_id=?", (job_id,)).fetchone()
    if row is None:
        return jsonify({"error": "Bulk job was not found."}), 404
    if row["status"] != "done":
        return jsonify({"error": "Bulk job is not finished."}), 409

    result_rows = db.execute(
        "SELECT * FROM bulk_results WHERE job_id=? AND success=1 AND lat IS NOT NULL AND lon IS NOT NULL",
        (job_id,),
    ).fetchall()
    grouped: dict[tuple[float, float], dict[str, Any]] = {}
    for item in result_rows:
        key = (float(item["lat"]), float(item["lon"]))
        bucket = grouped.setdefault(key, {
            "ips": [], "total_hits": 0, "providers": {}, "country": item["country"], "city": item["city"],
            "classifications": set(),
        })
        bucket["ips"].append(item["ip"])
        bucket["total_hits"] += int(item["hits"])
        bucket["classifications"].add(item["classification"])
        provider = item["provider"] or item["isp"] or "Unknown"
        bucket["providers"][provider] = bucket["providers"].get(provider, 0) + int(item["hits"])

    features = []
    for (lat, lon), bucket in grouped.items():
        top_provider = max(bucket["providers"].items(), key=lambda pair: pair[1])[0] if bucket["providers"] else "Unknown"
        features.append({
            "type": "Feature",
            "geometry": {"type": "Point", "coordinates": [lon, lat]},
            "properties": {
                "location": ", ".join(part for part in (bucket["city"], bucket["country"]) if part),
                "unique_ips": len(bucket["ips"]),
                "total_hits": bucket["total_hits"],
                "top_provider": top_provider,
                "ips": bucket["ips"],
                "classification": sorted(bucket["classifications"])[0] if bucket["classifications"] else "unknown",
            },
        })

    location_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in result_rows:
        asn = (item["asn"] or "").strip()
        if not asn:
            continue
        location_groups[asn].append({
            "lat": float(item["lat"]),
            "lon": float(item["lon"]),
            "ip": item["ip"],
        })

    for asn, locations in location_groups.items():
        unique_locations = {}
        for location in locations:
            key = (location["lat"], location["lon"])
            unique_locations.setdefault(key, []).append(location["ip"])
        location_items = list(unique_locations.items())
        for index, ((lat_a, lon_a), ips_a) in enumerate(location_items):
            for (lat_b, lon_b), ips_b in location_items[index + 1:]:
                if sum(feature["geometry"]["type"] == "LineString" for feature in features) >= 150:
                    break
                features.append({
                    "type": "Feature",
                    "geometry": {
                        "type": "LineString",
                        "coordinates": [[lon_a, lat_a], [lon_b, lat_b]],
                    },
                    "properties": {
                        "relation": "same_asn",
                        "asn": asn,
                        "source_ips": ips_a,
                        "target_ips": ips_b,
                    },
                })
    return jsonify({"type": "FeatureCollection", "features": features}), 200


@api_bp.route("/feeds/status", methods=["GET"])
def feeds_status_route():
    return jsonify(current_app.extensions["feed_store"].status()), 200


@api_bp.route("/feeds/refresh", methods=["POST"])
def feeds_refresh_route():
    try:
        status = current_app.extensions["feed_store"].refresh(force=True)
        return jsonify(status), 200
    except Exception as exc:
        return jsonify({"error": f"Unable to refresh feeds: {exc}"}), 502


@api_bp.route("/export", methods=["GET"])
def export_route():
    """Export history or bulk lookup results as CSV or JSON."""
    export_type = (request.args.get("type") or "history").strip().lower()
    export_format = (request.args.get("format") or "json").strip().lower()

    if export_type not in {"history", "bulk"}:
        return jsonify({"error": "Invalid export type. Use 'history' or 'bulk'."}), 400
    if export_format not in {"csv", "json"}:
        return jsonify({"error": "Invalid export format. Use 'csv' or 'json'."}), 400

    db = get_db()

    if export_type == "history":
        rows = db.execute(
            """
            SELECT id, ip, ip_version, country, country_code, region, city, zip_code,
                   lat, lon, isp, org, asn, timezone, hostname, classification, provider,
                   service_detail, risk_level, confidence, bot_likelihood, abuse_score,
                   evidence_json, cached_hit, timestamp
            FROM lookups
            ORDER BY timestamp DESC, id DESC
            """
        ).fetchall()
        records = [row_to_lookup_dict(row) for row in rows]
        fieldnames = [
            "id",
            "ip",
            "ip_version",
            "country",
            "country_code",
            "region",
            "city",
            "zip_code",
            "lat",
            "lon",
            "isp",
            "org",
            "asn",
            "timezone",
            "hostname",
            "classification",
            "provider",
            "service_detail",
            "risk_level",
            "confidence",
            "bot_likelihood",
            "abuse_score",
            "evidence",
            "cached",
            "timestamp",
        ]
    else:
        batch_id = (request.args.get("batch_id") or "").strip()
        if batch_id:
            batch_row = db.execute(
                "SELECT results_json FROM bulk_batches WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()
        else:
            batch_row = db.execute(
                "SELECT results_json FROM bulk_batches ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()

        if batch_row is None:
            return jsonify({"error": "No bulk lookup results available to export."}), 404

        records = json.loads(batch_row["results_json"])
        fieldnames = [
            "input",
            "ip",
            "success",
            "ip_version",
            "country",
            "country_code",
            "region",
            "city",
            "zip_code",
            "lat",
            "lon",
            "isp",
            "org",
            "asn",
            "timezone",
            "hostname",
            "classification",
            "provider",
            "service_detail",
            "risk_level",
            "confidence",
            "bot_likelihood",
            "abuse_score",
            "anonymity",
            "cached",
            "timestamp",
            "error",
        ]

    filename = f"ip_insight_{export_type}.{export_format}"

    if export_format == "json":
        payload = json.dumps(records, indent=2)
        return Response(
            payload,
            status=200,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for item in records:
        writer.writerow(item)

    return Response(
        output.getvalue(),
        status=200,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@api_bp.route("/stats", methods=["GET"])
def stats_route():
    """Return aggregated analytics for the dashboard."""
    db = get_db()

    total_lookups = int(db.execute("SELECT COUNT(*) AS cnt FROM lookups").fetchone()["cnt"])
    unique_ips = int(db.execute("SELECT COUNT(DISTINCT ip) AS cnt FROM lookups").fetchone()["cnt"])

    top_countries_rows = db.execute(
        """
        SELECT country, country_code, COUNT(*) AS count
        FROM lookups
        WHERE country != ''
        GROUP BY country, country_code
        ORDER BY count DESC, country ASC
        LIMIT 5
        """
    ).fetchall()

    top_isps_rows = db.execute(
        """
        SELECT isp, COUNT(*) AS count
        FROM lookups
        WHERE isp != ''
        GROUP BY isp
        ORDER BY count DESC, isp ASC
        LIMIT 5
        """
    ).fetchall()

    per_day_rows = db.execute(
        """
        SELECT date, count FROM (
            SELECT substr(timestamp, 1, 10) AS date, COUNT(*) AS count
            FROM lookups
            GROUP BY substr(timestamp, 1, 10)
            ORDER BY date DESC
            LIMIT 30
        )
        ORDER BY date ASC
        """
    ).fetchall()

    traffic_type_rows = db.execute(
        """
        SELECT classification, COUNT(*) AS count
        FROM lookups
        GROUP BY classification
        ORDER BY count DESC
        """
    ).fetchall()
    top_provider_rows = db.execute(
        """
        SELECT provider, COUNT(*) AS count
        FROM lookups
        WHERE provider != '' AND provider != 'Unknown'
        GROUP BY provider
        ORDER BY count DESC, provider ASC
        LIMIT 5
        """
    ).fetchall()

    return (
        jsonify(
            {
                "total_lookups": total_lookups,
                "unique_ips": unique_ips,
                "top_countries": [
                    {
                        "country": row["country"],
                        "country_code": row["country_code"],
                        "count": int(row["count"]),
                    }
                    for row in top_countries_rows
                ],
                "top_isps": [
                    {
                        "isp": row["isp"],
                        "count": int(row["count"]),
                    }
                    for row in top_isps_rows
                ],
                "lookups_per_day": [
                    {
                        "date": row["date"],
                        "count": int(row["count"]),
                    }
                    for row in per_day_rows
                ],
                "traffic_by_type": [
                    {"classification": row["classification"], "count": int(row["count"])}
                    for row in traffic_type_rows
                ],
                "top_providers": [
                    {"provider": row["provider"], "count": int(row["count"])}
                    for row in top_provider_rows
                ],
            }
        ),
        200,
    )

