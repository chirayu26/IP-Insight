"""Optional AbuseIPDB reputation provider interface."""

from __future__ import annotations

import requests


class ReputationProvider:
    def lookup(self, ip: str) -> dict:
        raise NotImplementedError


class AbuseIPDBProvider(ReputationProvider):
    def __init__(self, api_key: str = "", timeout: float = 5.0):
        self.api_key = api_key.strip()
        self.timeout = timeout

    def lookup(self, ip: str) -> dict:
        if not self.api_key:
            return {"abuse_score": None, "residential_proxy": "unavailable (no API key)", "usage_type": "unavailable"}
        try:
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Accept": "application/json", "Key": self.api_key},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=self.timeout,
            )
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "abuse_score": data.get("abuseConfidenceScore"),
                "residential_proxy": "unavailable (provider API does not classify residential proxies)",
                "usage_type": data.get("usageType"),
                "total_reports": data.get("totalReports"),
            }
        except requests.RequestException:
            return {"abuse_score": None, "residential_proxy": "unavailable (lookup failed)", "usage_type": "unavailable"}

