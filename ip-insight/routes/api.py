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
    if query_text:
        like_pattern = f"%{_escape_like(query_text)}%"
        where_clause = (
            "WHERE ip LIKE ? ESCAPE '\\' "
            "OR country LIKE ? ESCAPE '\\' "
            "OR city LIKE ? ESCAPE '\\' "
            "OR isp LIKE ? ESCAPE '\\' "
            "OR org LIKE ? ESCAPE '\\' "
            "OR asn LIKE ? ESCAPE '\\' "
            "OR hostname LIKE ? ESCAPE '\\'"
        )
        params.extend([like_pattern] * 7)

    count_sql = f"SELECT COUNT(*) AS total FROM lookups {where_clause}"
    total = int(db.execute(count_sql, params).fetchone()["total"])
    total_pages = max(1, math.ceil(total / per_page)) if total > 0 else 1
    page = min(page, total_pages)
    offset = (page - 1) * per_page

    select_sql = (
        "SELECT id, ip, ip_version, country, country_code, region, city, zip_code, "
        "lat, lon, isp, org, asn, timezone, hostname, cached_hit, timestamp "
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
    """Process a .txt or .csv file of up to 100 IPs with cache and rate-limit pacing."""
    if "file" not in request.files:
        return jsonify({"error": "No file part provided. Upload a .txt or .csv file under 'file'."}), 400

    uploaded = request.files["file"]
    filename = (uploaded.filename or "").strip()
    if not filename:
        return jsonify({"error": "No file selected for upload."}), 400

    if not filename.lower().endswith((".txt", ".csv")):
        return jsonify({"error": "Unsupported file format. Please upload a .txt or .csv file."}), 400

    raw_bytes = uploaded.read()
    ips = _parse_uploaded_ips(filename, raw_bytes)

    if not ips:
        return jsonify({"error": "Uploaded file contains no IP addresses."}), 400

    max_ips = int(current_app.config.get("BULK_MAX_IPS", 100))
    if len(ips) > max_ips:
        return (
            jsonify(
                {
                    "error": (
                        f"Maximum {max_ips} IPs allowed per bulk upload "
                        f"(file contained {len(ips)})."
                    )
                }
            ),
            400,
        )

    db = get_db()
    ttl_seconds = int(current_app.config.get("CACHE_TTL_SECONDS", 86400))
    delay_seconds = float(current_app.config.get("BULK_REQUEST_DELAY", 1.4))

    results: list[dict[str, Any]] = []
    live_calls_made = 0
    succeeded = 0
    failed = 0
    cached_hits = 0

    for raw_ip in ips:
        try:
            validated = validate_ip(raw_ip)
        except IPValidationError as exc:
            failed += 1
            results.append(
                {
                    "input": raw_ip,
                    "ip": raw_ip,
                    "success": False,
                    "cached": False,
                    "error": exc.message,
                }
            )
            continue

        cached = get_cached_lookup(db, validated.ip, ttl_seconds=ttl_seconds)
        if cached is not None:
            saved = save_lookup(db, cached, cached_hit=True)
            saved["input"] = raw_ip
            saved["success"] = True
            saved["error"] = ""
            results.append(saved)
            succeeded += 1
            cached_hits += 1
            continue

        if live_calls_made > 0 and delay_seconds > 0:
            time.sleep(delay_seconds)
        live_calls_made += 1

        try:
            record = perform_lookup(validated.ip, db, current_app.config, skip_cache=True)
            record["input"] = raw_ip
            record["success"] = True
            record["error"] = ""
            results.append(record)
            succeeded += 1
        except LookupServiceError as exc:
            failed += 1
            results.append(
                {
                    "input": raw_ip,
                    "ip": validated.ip,
                    "success": False,
                    "cached": False,
                    "error": exc.message,
                }
            )

    batch_id = uuid.uuid4().hex
    db.execute(
        "INSERT INTO bulk_batches (batch_id, results_json) VALUES (?, ?)",
        (batch_id, json.dumps(results)),
    )
    db.commit()

    return (
        jsonify(
            {
                "batch_id": batch_id,
                "total": len(ips),
                "succeeded": succeeded,
                "failed": failed,
                "cached_hits": cached_hits,
                "results": results,
            }
        ),
        200,
    )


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
                   lat, lon, isp, org, asn, timezone, hostname, cached_hit, timestamp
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
            }
        ),
        200,
    )
