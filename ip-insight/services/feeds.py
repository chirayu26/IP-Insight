"""Download, cache, and locally match published IP/provider feeds."""

from __future__ import annotations

import ipaddress
import json
import logging
import time
from pathlib import Path
from typing import Any

import requests

LOGGER = logging.getLogger(__name__)
FEED_REFRESH_SECONDS = 86400

FEEDS = {
    "apple_relay_feed": ("https://mask-api.icloud.com/egress-ip-ranges.csv", "apple_relay"),
    "tor_exit_feed": ("https://check.torproject.org/torbulkexitlist", "tor"),
    "aws_feed": ("https://ip-ranges.amazonaws.com/ip-ranges.json", "aws"),
    "google_cloud_feed": ("https://www.gstatic.com/ipranges/cloud.json", "google_cloud"),
    "cloudflare_feed": ("https://www.cloudflare.com/ips-v4", "cloudflare"),
    "cloudflare_ipv6_feed": ("https://www.cloudflare.com/ips-v6", "cloudflare"),
    "digitalocean_feed": ("https://digitalocean.com/geo/google.csv", "digitalocean"),
    "mullvad_feed": ("https://api.mullvad.net/public/relays/wireguard/v1/", "mullvad"),
    "googlebot_feed": ("https://developers.google.com/search/apis/ipranges/googlebot.json", "googlebot"),
    "bingbot_feed": ("https://www.bing.com/toolbox/bingbot.json", "bingbot"),
}


class FeedStore:
    def __init__(self, data_dir: Path | None = None, timeout: float = 8.0):
        self.data_dir = data_dir or Path(__file__).resolve().parents[1] / "data" / "feeds"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.networks: dict[str, list[tuple[Any, dict[str, str]]]] = {}
        self.metadata: dict[str, dict[str, Any]] = {}
        self.load()

    def _cache_path(self, name: str) -> Path:
        return self.data_dir / f"{name}.txt"

    def load(self) -> None:
        for name in FEEDS:
            path = self._cache_path(name)
            if not path.exists():
                continue
            rows = []
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    rows.append((ipaddress.ip_network(data["cidr"], strict=False), data))
                except (json.JSONDecodeError, KeyError, ValueError):
                    continue
            self.networks[name] = rows
            self.metadata[name] = {
                "name": name,
                "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime)),
                "count": len(rows),
            }

    def refresh(self, force: bool = False) -> dict[str, dict[str, Any]]:
        for name, (url, kind) in FEEDS.items():
            path = self._cache_path(name)
            if not force and path.exists() and time.time() - path.stat().st_mtime < FEED_REFRESH_SECONDS:
                continue
            try:
                response = requests.get(url, timeout=self.timeout)
                response.raise_for_status()
                rows = self._parse_feed(kind, response.text)
                if rows:
                    path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
            except requests.RequestException as exc:
                LOGGER.warning("Could not refresh %s: %s", name, exc)
            except Exception as exc:
                LOGGER.warning("Could not parse %s: %s", name, exc)
        self.load()
        return self.status()

    def _parse_feed(self, kind: str, text: str) -> list[dict[str, str]]:
        parsed: list[dict[str, str]] = []
        if kind in {"cloudflare", "tor"}:
            for line in text.splitlines():
                cidr = line.strip()
                if cidr:
                    try:
                        ipaddress.ip_network(cidr, strict=False)
                        parsed.append({"cidr": cidr})
                    except ValueError:
                        continue
        elif kind in {"aws", "google_cloud"}:
            payload = json.loads(text)
            prefixes = payload.get("prefixes", []) + payload.get("ipv4Prefix", [])
            if kind == "google_cloud":
                prefixes = payload.get("prefixes", [])
            for item in prefixes:
                cidr = item.get("ip_prefix") or item.get("ipv4Prefix") or item.get("ipv6Prefix")
                if cidr:
                    parsed.append({"cidr": cidr, "region": item.get("region", ""), "service": item.get("service", "")})
        elif kind == "mullvad":
            payload = json.loads(text)
            items = payload if isinstance(payload, list) else payload.get("relays", [])
            for relay in items:
                wireguard = relay.get("wireguard", {}) if isinstance(relay, dict) else {}
                addr = wireguard.get("ipv4_addr_in") or wireguard.get("ipv4")
                if addr:
                    parsed.append({"cidr": f"{addr}/32", "provider": "Mullvad VPN"})
        elif kind in {"googlebot", "bingbot"}:
            payload = json.loads(text)
            for item in payload.get("prefixes", payload if isinstance(payload, list) else []):
                cidr = item.get("ipv4Prefix") or item.get("ipv6Prefix")
                if cidr:
                    parsed.append({"cidr": cidr})
        elif kind == "apple_relay":
            lines = text.splitlines()
            for line in lines[1:] if lines and "," in lines[0] else lines:
                parts = [part.strip().strip('"') for part in line.split(",")]
                if parts:
                    try:
                        ipaddress.ip_network(parts[0], strict=False)
                        parsed.append({"cidr": parts[0], "country": parts[1] if len(parts) > 1 else "", "region": parts[2] if len(parts) > 2 else "", "city": parts[3] if len(parts) > 3 else ""})
                    except ValueError:
                        continue
        elif kind == "digitalocean":
            lines = text.splitlines()
            for line in lines:
                cidr = line.split(",")[0].strip().strip('"')
                if cidr:
                    try:
                        ipaddress.ip_network(cidr, strict=False)
                        parsed.append({"cidr": cidr})
                    except ValueError:
                        continue
        return parsed

    def match(self, ip: str) -> list[tuple[str, dict[str, str]]]:
        address = ipaddress.ip_address(ip)
        matches = []
        for name, rows in self.networks.items():
            for network, data in rows:
                if address.version == network.version and address in network:
                    matches.append((name, data))
                    break
        return matches

    def status(self) -> dict[str, dict[str, Any]]:
        return self.metadata
