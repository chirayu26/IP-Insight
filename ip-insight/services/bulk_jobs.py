"""Background bulk-upload job processing."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from typing import Any, Mapping

import requests
from flask import current_app

from services.anonymity import AnonymityDetector
from services.cache import get_cached_lookup, save_lookup
from services.lookup import LookupServiceError, perform_lookup


class BulkJobManager:
    def __init__(self, app):
        self.app = app
        self._threads: dict[str, threading.Thread] = {}

    def start(self, db_path: str, counts: dict[str, int], config: Mapping[str, Any]) -> str:
        job_id = uuid.uuid4().hex
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(
            """INSERT INTO bulk_jobs
               (job_id, status, progress_done, progress_total, total_found, unique_ips,
                total_hits, skipped_private, skipped_invalid)
               VALUES (?, 'queued', 0, ?, ?, ?, ?, ?, ?)""",
            (job_id, counts["unique_ips"], counts["total_found"], counts["unique_ips"],
             counts["total_hits"], counts["skipped_private"], counts["skipped_invalid"]),
        )
        conn.commit()
        conn.close()

        thread = threading.Thread(
            target=self._run,
            args=(job_id, counts["_counts"], db_path, dict(config)),
            daemon=True,
            name=f"bulk-job-{job_id}",
        )
        self._threads[job_id] = thread
        if config.get("TESTING"):
            thread.run()
        else:
            thread.start()
        return job_id

    def _run(self, job_id: str, counts: dict[str, int], db_path: str, config: dict[str, Any]) -> None:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("UPDATE bulk_jobs SET status='running', updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE job_id=?", (job_id,))
            conn.commit()
            ttl = int(config.get("CACHE_TTL_SECONDS", 86400))
            detector = AnonymityDetector()
            ip_items = list(counts.items())
            succeeded = 0
            failed = 0
            cached = 0
            done = 0

            uncached: list[str] = []
            rows: dict[str, dict[str, Any]] = {}
            for ip, hits in ip_items:
                cached_row = get_cached_lookup(conn, ip, ttl_seconds=ttl)
                if cached_row is not None:
                    cached_row["hits"] = hits
                    cached_row["success"] = True
                    cached_row["cached"] = True
                    cached_row["anonymity"] = detector.analyze(ip, cached_row)
                    rows[ip] = cached_row
                    cached += 1
                    succeeded += 1
                    done += 1
                else:
                    uncached.append(ip)

            batch_url = str(config.get("IP_API_BASE_URL", "http://ip-api.com/json")).rstrip("/")
            batch_url = batch_url[:-5] + "/batch" if batch_url.endswith("/json") else batch_url + "/batch"
            batch_size = 50
            delay = float(config.get("BULK_REQUEST_DELAY", 1.4))
            request_timeout = max(15.0, float(config.get("REQUEST_TIMEOUT_SECONDS", 15)))
            for start in range(0, len(uncached), batch_size):
                if start > 0:
                    time.sleep(delay)
                batch = uncached[start:start + batch_size]
                payload = [{"query": ip, "fields": "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query,proxy,hosting,mobile"} for ip in batch]
                batch_results = []
                for attempt in range(2):
                    try:
                        response = requests.post(batch_url, json=payload, timeout=request_timeout)
                        if response.status_code in {429, 502, 503, 504}:
                            if attempt == 0:
                                time.sleep(max(4, delay * 4))
                                continue
                        response.raise_for_status()
                        batch_results = response.json()
                        break
                    except requests.RequestException:
                        if attempt == 0:
                            time.sleep(max(2, delay * 2))

                for ip in batch:
                    record = next((item for item in batch_results if str(item.get("query", "")) == ip), None)
                    if record and record.get("status") == "success":
                        normalized = {
                            "ip": ip,
                            "ip_version": 6 if ":" in ip else 4,
                            "country": record.get("country") or "",
                            "country_code": record.get("countryCode") or "",
                            "region": record.get("regionName") or "",
                            "city": record.get("city") or "",
                            "zip_code": record.get("zip") or "",
                            "lat": record.get("lat"),
                            "lon": record.get("lon"),
                            "isp": record.get("isp") or "",
                            "org": record.get("org") or "",
                            "asn": record.get("as") or "",
                            "timezone": record.get("timezone") or "",
                            "hostname": "",
                            "proxy": bool(record.get("proxy")),
                            "hosting": bool(record.get("hosting")),
                            "mobile": bool(record.get("mobile")),
                        }
                        normalized["anonymity"] = detector.analyze(ip, normalized)
                        saved = save_lookup(conn, normalized, cached_hit=False)
                        saved["hits"] = counts[ip]
                        saved["success"] = True
                        saved["cached"] = False
                        rows[ip] = saved
                        succeeded += 1
                    else:
                        # Preserve functionality in offline/test environments.
                        try:
                            saved = perform_lookup(ip, conn, config, skip_cache=True)
                            saved["hits"] = counts[ip]
                            saved["success"] = True
                            saved["cached"] = False
                            rows[ip] = saved
                            succeeded += 1
                        except LookupServiceError:
                            rows[ip] = {"ip": ip, "hits": counts[ip], "success": False, "error": "Lookup failed"}
                            failed += 1
                    done += 1
                    conn.execute(
                        "UPDATE bulk_jobs SET progress_done=?, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE job_id=?",
                        (done, job_id),
                    )
                    conn.commit()

            batch_id = job_id
            conn.execute(
                "INSERT OR REPLACE INTO bulk_batches (batch_id, results_json) VALUES (?, ?)",
                (batch_id, json.dumps(list(rows.values()))),
            )
            for ip, row in rows.items():
                anon = row.get("anonymity") or {}
                conn.execute(
                    """INSERT OR REPLACE INTO bulk_results
                       (job_id, ip, hits, success, country, country_code, region, city, lat, lon,
                        isp, org, asn, hostname, cached, classification, provider, service_detail,
                        risk_level, confidence, bot_likelihood, abuse_score, evidence_json, sources_json, error)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (job_id, ip, int(row.get("hits", counts.get(ip, 0))), 1 if row.get("success") else 0,
                     row.get("country", ""), row.get("country_code", ""), row.get("region", ""), row.get("city", ""),
                     row.get("lat"), row.get("lon"), row.get("isp", ""), row.get("org", ""), row.get("asn", ""),
                     row.get("hostname", ""), 1 if row.get("cached") else 0,
                     anon.get("classification", "unknown"), anon.get("provider", ""), anon.get("service_detail", ""),
                     anon.get("risk_level", "low"), anon.get("confidence", "low"), anon.get("bot_likelihood", "low"),
                     anon.get("abuse_score"), json.dumps(anon.get("evidence", [])), json.dumps(anon.get("sources", [])),
                     row.get("error", "")),
                )
            conn.execute(
                """UPDATE bulk_jobs SET status='done', progress_done=progress_total,
                   succeeded=?, failed=?, cached_hits=?, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now')
                   WHERE job_id=?""",
                (succeeded, failed, cached, job_id),
            )
            conn.commit()
        except Exception as exc:
            conn.execute(
                "UPDATE bulk_jobs SET status='failed', error=?, updated_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE job_id=?",
                (str(exc), job_id),
            )
            conn.commit()
        finally:
            conn.close()
