"""Integration tests for Flask HTML pages and JSON REST API endpoints."""

import io
import json
from unittest.mock import MagicMock
import pytest
import requests

from app import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "api_test.db"),
            "RATE_LIMIT_PER_MINUTE": 100,
            "BULK_REQUEST_DELAY": 0,
            "BULK_MAX_IPS": 50,
            "HISTORY_PAGE_SIZE": 2,
        }
    )
    return app.test_client()


def _mock_ip_api(monkeypatch, mapping: dict):
    def fake_get(url, params=None, timeout=5):
        resp = MagicMock()
        resp.status_code = 200
        target = url.rstrip("/").split("/")[-1]
        if url.endswith("/"):
            target = "__self__"
        payload = mapping.get(
            target,
            {
                "status": "success",
                "country": "United States",
                "countryCode": "US",
                "regionName": "California",
                "city": "Mountain View",
                "zip": "94035",
                "lat": 37.386,
                "lon": -122.0838,
                "timezone": "America/Los_Angeles",
                "isp": "Google LLC",
                "org": "Google LLC",
                "as": "AS15169 Google LLC",
                "query": target if target != "__self__" else "8.8.8.8",
            },
        )
        resp.json.return_value = payload
        return resp

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr("services.lookup.reverse_dns", lambda ip, timeout=3.0: f"ptr-{ip}")


def test_html_pages_render(client):
    for route in ("/", "/history", "/bulk", "/dashboard"):
        res = client.get(route)
        assert res.status_code == 200


def test_lookup_endpoint_valid_cached_and_invalid(client, monkeypatch):
    _mock_ip_api(monkeypatch, {})

    res1 = client.get("/api/lookup/8.8.8.8")
    assert res1.status_code == 200
    data1 = res1.get_json()
    assert data1["ip"] == "8.8.8.8"
    assert data1["cached"] is False
    assert data1["hostname"] == "ptr-8.8.8.8"

    res2 = client.get("/api/lookup/8.8.8.8")
    assert res2.status_code == 200
    assert res2.get_json()["cached"] is True

    private_res = client.get("/api/lookup/192.168.1.1")
    assert private_res.status_code == 400
    assert "error" in private_res.get_json()

    invalid_res = client.get("/api/lookup/not-an-ip")
    assert invalid_res.status_code == 400
    assert "error" in invalid_res.get_json()


def test_myip_endpoint_header_and_fallback(client, monkeypatch):
    _mock_ip_api(monkeypatch, {})

    res_header = client.get("/api/myip", headers={"X-Forwarded-For": "1.1.1.1, 10.0.0.1"})
    assert res_header.status_code == 200
    assert res_header.get_json()["ip"] == "1.1.1.1"
    assert res_header.get_json()["detected_via"] == "client_header"

    res_local = client.get("/api/myip", environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert res_local.status_code == 200
    assert res_local.get_json()["ip"] == "8.8.8.8"
    assert res_local.get_json()["detected_via"] == "upstream_public_ip"


def test_history_search_pagination_export_and_delete(client, monkeypatch):
    _mock_ip_api(
        monkeypatch,
        {
            "1.1.1.1": {
                "status": "success",
                "country": "Australia",
                "countryCode": "AU",
                "regionName": "NSW",
                "city": "Sydney",
                "zip": "2000",
                "lat": -33.86,
                "lon": 151.2,
                "timezone": "Australia/Sydney",
                "isp": "Cloudflare",
                "org": "Cloudflare",
                "as": "AS13335",
                "query": "1.1.1.1",
            }
        },
    )

    client.get("/api/lookup/8.8.8.8")
    client.get("/api/lookup/1.1.1.1")
    client.get("/api/lookup/9.9.9.9")

    page1 = client.get("/api/history?page=1").get_json()
    assert page1["total"] == 3
    assert len(page1["items"]) == 2
    assert page1["total_pages"] == 2

    filtered = client.get("/api/history?q=Cloudflare").get_json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["ip"] == "1.1.1.1"

    csv_export = client.get("/api/export?type=history&format=csv")
    assert csv_export.status_code == 200
    assert "text/csv" in csv_export.content_type
    assert "8.8.8.8" in csv_export.get_data(as_text=True)

    json_export = client.get("/api/export?type=history&format=json")
    assert json_export.status_code == 200
    parsed = json.loads(json_export.get_data(as_text=True))
    assert len(parsed) == 3

    deleted = client.delete("/api/history")
    assert deleted.status_code == 200
    assert deleted.get_json()["deleted"] == 3
    assert client.get("/api/history").get_json()["total"] == 0


def test_bulk_lookup_and_export(client, monkeypatch):
    _mock_ip_api(monkeypatch, {})

    content = b"ip\n8.8.8.8\n192.168.1.1\nbad-ip\n1.1.1.1\n"
    res = client.post(
        "/api/bulk",
        data={"file": (io.BytesIO(content), "ips.csv")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    body = res.get_json()
    assert body["total"] == 3
    assert body["succeeded"] == 2
    assert body["failed"] == 1

    export_csv = client.get(f"/api/export?type=bulk&format=csv&batch_id={body['batch_id']}")
    assert export_csv.status_code == 200
    assert "8.8.8.8" in export_csv.get_data(as_text=True)

    geojson = client.get(f"/api/bulk/{body['batch_id']}/geojson")
    assert geojson.status_code == 200
    assert geojson.get_json()["type"] == "FeatureCollection"

    too_many = "\n".join([f"8.8.8.{n}" for n in range(1, 52)]).encode("utf-8")
    over_res = client.post(
        "/api/bulk",
        data={"file": (io.BytesIO(too_many), "many.txt")},
        content_type="multipart/form-data",
    )
    assert over_res.status_code == 400
    assert "error" in over_res.get_json()


def test_stats_endpoint(client, monkeypatch):
    _mock_ip_api(monkeypatch, {})
    client.get("/api/lookup/8.8.8.8")
    client.get("/api/lookup/8.8.8.8")
    client.get("/api/lookup/1.1.1.1")

    res = client.get("/api/stats")
    assert res.status_code == 200
    stats = res.get_json()
    assert stats["total_lookups"] == 3
    assert stats["unique_ips"] == 2
    assert len(stats["top_countries"]) >= 1
    assert len(stats["top_isps"]) >= 1
    assert len(stats["lookups_per_day"]) >= 1


def test_rate_limit_enforced(tmp_path, monkeypatch):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "ratelimit.db"),
            "RATE_LIMIT_PER_MINUTE": 3,
        }
    )
    client = app.test_client()
    _mock_ip_api(monkeypatch, {})

    for _ in range(3):
        assert client.get("/api/stats").status_code == 200

    blocked = client.get("/api/stats")
    assert blocked.status_code == 429
    assert "error" in blocked.get_json()


