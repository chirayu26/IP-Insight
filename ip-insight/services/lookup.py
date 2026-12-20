"""IP geolocation provider abstraction and lookup orchestration."""

from __future__ import annotations

import ipaddress
import sqlite3
from abc import ABC, abstractmethod
from typing import Any, Mapping
import requests

from services.cache import get_cached_lookup, save_lookup
from services.dns_tools import reverse_dns
from services.anonymity import AnonymityDetector
from services.reputation import AbuseIPDBProvider
from services.validator import is_public_ip, validate_ip


class LookupServiceError(Exception):
    """Raised when an upstream geolocation provider fails or is unreachable."""

    def __init__(self, message: str, status_code: int = 502) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class IPGeoProvider(ABC):
    """Abstract provider interface so geolocation APIs can be swapped cleanly."""

    @abstractmethod
    def lookup_ip(self, ip: str) -> dict[str, Any]:
        """Fetch and normalize geolocation/network data for a specific public IP."""

    @abstractmethod
    def lookup_self(self) -> dict[str, Any]:
        """Fetch and normalize geolocation/network data for the caller's public IP."""


class IpApiProvider(IPGeoProvider):
    """Geolocation provider backed by ip-api.com JSON endpoint."""

    DEFAULT_FIELDS = (
        "status,message,country,countryCode,regionName,city,zip,"
        "lat,lon,timezone,isp,org,as,query,proxy,hosting,mobile"
    )

    def __init__(
        self,
        base_url: str = "http://ip-api.com/json",
        api_key: str = "",
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.timeout = float(timeout)

    def lookup_ip(self, ip: str) -> dict[str, Any]:
        """Query ip-api.com for a given public IP address."""
        url = f"{self.base_url}/{ip}"
        return self._fetch(url)

    def lookup_self(self) -> dict[str, Any]:
        """Query ip-api.com without an IP to detect the server's public IP."""
        url = f"{self.base_url}/"
        return self._fetch(url)

    def _fetch(self, url: str) -> dict[str, Any]:
        """Perform HTTP GET with timeout, error handling, and response normalization."""
        params: dict[str, str] = {"fields": self.DEFAULT_FIELDS}
        if self.api_key:
            params["key"] = self.api_key

        try:
            response = requests.get(url, params=params, timeout=self.timeout)
        except requests.Timeout as exc:
            raise LookupServiceError(
                "The geolocation service timed out. Please try again shortly.",
                status_code=504,
            ) from exc
        except requests.ConnectionError as exc:
            raise LookupServiceError(
                "Unable to reach the geolocation service. Please check internet connectivity.",
                status_code=503,
            ) from exc
        except requests.RequestException as exc:
            raise LookupServiceError(
                f"Unexpected network error while contacting geolocation service: {exc}",
                status_code=502,
            ) from exc

        if response.status_code == 429:
            raise LookupServiceError(
                "Upstream geolocation API rate limit reached. Please wait a minute and try again.",
                status_code=429,
            )

        if response.status_code >= 400:
            raise LookupServiceError(
                f"Geolocation service returned HTTP {response.status_code}.",
                status_code=502,
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise LookupServiceError(
                "Geolocation service returned an invalid JSON response.",
                status_code=502,
            ) from exc

        if not isinstance(payload, dict):
            raise LookupServiceError(
                "Geolocation service returned an unexpected response format.",
                status_code=502,
            )

        if payload.get("status") != "success":
            upstream_msg = payload.get("message") or "lookup failed"
            raise LookupServiceError(
                f"Geolocation lookup failed: {upstream_msg}.",
                status_code=400 if "invalid" in str(upstream_msg).lower() else 502,
            )

        return self._normalize(payload)

    @staticmethod
    def _normalize(payload: dict[str, Any]) -> dict[str, Any]:
        """Normalize ip-api.com response fields to IP Insight's internal schema."""
        resolved_ip = str(payload.get("query", "")).strip()
        ip_version = 4
        if resolved_ip:
            try:
                ip_obj = ipaddress.ip_address(resolved_ip)
                resolved_ip = ip_obj.compressed
                ip_version = ip_obj.version
            except ValueError:
                pass

        return {
            "ip": resolved_ip,
            "ip_version": ip_version,
            "country": str(payload.get("country") or ""),
            "country_code": str(payload.get("countryCode") or ""),
            "region": str(payload.get("regionName") or ""),
            "city": str(payload.get("city") or ""),
            "zip_code": str(payload.get("zip") or ""),
            "lat": payload.get("lat"),
            "lon": payload.get("lon"),
            "isp": str(payload.get("isp") or ""),
            "org": str(payload.get("org") or ""),
            "asn": str(payload.get("as") or ""),
            "timezone": str(payload.get("timezone") or ""),
            "hostname": "",
            "proxy": bool(payload.get("proxy")),
            "hosting": bool(payload.get("hosting")),
            "mobile": bool(payload.get("mobile")),
        }


def get_provider(config: Mapping[str, Any]) -> IPGeoProvider:
    """Instantiate the configured geolocation provider."""
    return IpApiProvider(
        base_url=str(config.get("IP_API_BASE_URL", "http://ip-api.com/json")),
        api_key=str(config.get("IP_API_KEY", "")),
        timeout=float(config.get("REQUEST_TIMEOUT_SECONDS", 5.0)),
    )


def perform_lookup(
    raw_ip: str,
    conn: sqlite3.Connection,
    config: Mapping[str, Any],
    provider: IPGeoProvider | None = None,
    skip_cache: bool = False,
) -> dict[str, Any]:
    """Validate IP, check cache, query provider + reverse DNS, and persist lookup."""
    validated = validate_ip(raw_ip)
    ttl_seconds = int(config.get("CACHE_TTL_SECONDS", 86400))

    if not skip_cache:
        cached = get_cached_lookup(conn, validated.ip, ttl_seconds=ttl_seconds)
        if cached is not None:
            detector = AnonymityDetector(reputation_provider=AbuseIPDBProvider(
                str(config.get("ABUSEIPDB_API_KEY", "")),
                float(config.get("REQUEST_TIMEOUT_SECONDS", 5.0)),
            ))
            cached["anonymity"] = detector.analyze(validated.ip, cached, check_reputation=False)
            return save_lookup(conn, cached, cached_hit=True)

    active_provider = provider or get_provider(config)
    result = active_provider.lookup_ip(validated.ip)
    result["ip"] = validated.ip
    result["ip_version"] = validated.version
    result["hostname"] = reverse_dns(
        validated.ip,
        timeout=float(config.get("DNS_TIMEOUT_SECONDS", 3.0)),
    )
    detector = AnonymityDetector(reputation_provider=AbuseIPDBProvider(
        str(config.get("ABUSEIPDB_API_KEY", "")),
        float(config.get("REQUEST_TIMEOUT_SECONDS", 5.0)),
    ))
    result["anonymity"] = detector.analyze(validated.ip, result, check_reputation=False)

    return save_lookup(conn, result, cached_hit=False)


def detect_my_ip(
    client_ip: str | None,
    conn: sqlite3.Connection,
    config: Mapping[str, Any],
    provider: IPGeoProvider | None = None,
) -> dict[str, Any]:
    """Lookup the caller's public IP, falling back to upstream self-detection on LAN/localhost."""
    if is_public_ip(client_ip):
        result = perform_lookup(str(client_ip), conn, config, provider=provider)
        result["detected_via"] = "client_header"
        return result

    active_provider = provider or get_provider(config)
    result = active_provider.lookup_self()
    resolved_ip = result.get("ip", "")
    if not resolved_ip:
        raise LookupServiceError("Could not determine public IP address.", status_code=502)

    result["hostname"] = reverse_dns(
        resolved_ip,
        timeout=float(config.get("DNS_TIMEOUT_SECONDS", 3.0)),
    )
    detector = AnonymityDetector(reputation_provider=AbuseIPDBProvider(
        str(config.get("ABUSEIPDB_API_KEY", "")),
        float(config.get("REQUEST_TIMEOUT_SECONDS", 5.0)),
    ))
    result["anonymity"] = detector.analyze(resolved_ip, result, check_reputation=False)
    saved = save_lookup(conn, result, cached_hit=False)
    saved["detected_via"] = "upstream_public_ip"
    return saved
