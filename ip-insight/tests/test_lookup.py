"""Unit tests for services.lookup and services.cache with mocked requests."""

from unittest.mock import MagicMock
import pytest
import requests

from database.db import get_db_connection, init_db
from services.lookup import LookupServiceError, detect_my_ip, perform_lookup


def _make_config(db_path: str, ttl: int = 86400) -> dict:
    return {
        "DATABASE_PATH": db_path,
        "CACHE_TTL_SECONDS": ttl,
        "IP_API_BASE_URL": "http://ip-api.com/json",
        "IP_API_KEY": "",
        "REQUEST_TIMEOUT_SECONDS": 5.0,
        "DNS_TIMEOUT_SECONDS": 2.0,
    }


def _mock_response(payload: dict, status_code: int = 200) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    return resp


def test_perform_lookup_success_and_cache_hit(tmp_path, monkeypatch):
    db_path = str(tmp_path / "lookup_test.db")
    init_db(db_path)
    conn = get_db_connection(db_path)
    cfg = _make_config(db_path)

    api_payload = {
        "status": "success",
        "country": "United States",
        "countryCode": "US",
        "regionName": "Virginia",
        "city": "Ashburn",
        "zip": "20149",
        "lat": 39.03,
        "lon": -77.5,
        "timezone": "America/New_York",
        "isp": "Google LLC",
        "org": "Google Public DNS",
        "as": "AS15169 Google LLC",
        "query": "8.8.8.8",
    }

    mock_get = MagicMock(return_value=_mock_response(api_payload))
    monkeypatch.setattr(requests, "get", mock_get)
    monkeypatch.setattr("services.lookup.reverse_dns", lambda ip, timeout=3.0: "dns.google")

    first = perform_lookup("8.8.8.8", conn, cfg)
    assert first["ip"] == "8.8.8.8"
    assert first["country"] == "United States"
    assert first["city"] == "Ashburn"
    assert first["hostname"] == "dns.google"
    assert first["cached"] is False
    assert mock_get.call_count == 1

    # Second lookup within TTL should hit SQLite cache and NOT call requests.get
    second = perform_lookup("8.8.8.8", conn, cfg)
    assert second["ip"] == "8.8.8.8"
    assert second["cached"] is True
    assert mock_get.call_count == 1
    conn.close()


def test_perform_lookup_expired_cache_refetches(tmp_path, monkeypatch):
    db_path = str(tmp_path / "expired_test.db")
    init_db(db_path)
    conn = get_db_connection(db_path)
    cfg = _make_config(db_path, ttl=60)

    conn.execute(
        """
        INSERT INTO lookups (ip, ip_version, country, city, isp, cached_hit, timestamp)
        VALUES ('1.1.1.1', 4, 'Australia', 'Sydney', 'Cloudflare', 0, '2020-01-01T00:00:00Z')
        """
    )
    conn.commit()

    api_payload = {
        "status": "success",
        "country": "Australia",
        "countryCode": "AU",
        "regionName": "New South Wales",
        "city": "Sydney",
        "zip": "2000",
        "lat": -33.86,
        "lon": 151.2,
        "timezone": "Australia/Sydney",
        "isp": "Cloudflare, Inc",
        "org": "APNIC and Cloudflare DNS Resolver project",
        "as": "AS13335 Cloudflare, Inc.",
        "query": "1.1.1.1",
    }
    mock_get = MagicMock(return_value=_mock_response(api_payload))
    monkeypatch.setattr(requests, "get", mock_get)
    monkeypatch.setattr("services.lookup.reverse_dns", lambda ip, timeout=3.0: "one.one.one.one")

    fresh = perform_lookup("1.1.1.1", conn, cfg)
    assert fresh["cached"] is False
    assert fresh["hostname"] == "one.one.one.one"
    assert mock_get.call_count == 1
    conn.close()


def test_perform_lookup_timeout_error(tmp_path, monkeypatch):
    db_path = str(tmp_path / "timeout_test.db")
    init_db(db_path)
    conn = get_db_connection(db_path)
    cfg = _make_config(db_path)

    monkeypatch.setattr(requests, "get", MagicMock(side_effect=requests.Timeout("timed out")))

    with pytest.raises(LookupServiceError) as exc_info:
        perform_lookup("8.8.4.4", conn, cfg)
    assert exc_info.value.status_code == 504
    conn.close()


def test_perform_lookup_upstream_failure_payload(tmp_path, monkeypatch):
    db_path = str(tmp_path / "fail_test.db")
    init_db(db_path)
    conn = get_db_connection(db_path)
    cfg = _make_config(db_path)

    monkeypatch.setattr(
        requests,
        "get",
        MagicMock(return_value=_mock_response({"status": "fail", "message": "quota exceeded"})),
    )

    with pytest.raises(LookupServiceError) as exc_info:
        perform_lookup("8.8.4.4", conn, cfg)
    assert "quota exceeded" in exc_info.value.message
    conn.close()


def test_detect_my_ip_falls_back_when_private(tmp_path, monkeypatch):
    db_path = str(tmp_path / "myip_test.db")
    init_db(db_path)
    conn = get_db_connection(db_path)
    cfg = _make_config(db_path)

    self_payload = {
        "status": "success",
        "country": "India",
        "countryCode": "IN",
        "regionName": "Maharashtra",
        "city": "Pune",
        "zip": "411001",
        "lat": 18.52,
        "lon": 73.85,
        "timezone": "Asia/Kolkata",
        "isp": "Example Telecom",
        "org": "Example Telecom",
        "as": "AS12345 Example",
        "query": "203.0.113.45",
    }
    mock_get = MagicMock(return_value=_mock_response(self_payload))
    monkeypatch.setattr(requests, "get", mock_get)
    monkeypatch.setattr("services.lookup.reverse_dns", lambda ip, timeout=3.0: "")

    result = detect_my_ip("127.0.0.1", conn, cfg)
    assert result["ip"] == "203.0.113.45"
    assert result["detected_via"] == "upstream_public_ip"
    conn.close()
