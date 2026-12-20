"""Layered anonymity, hosting, crawler, and risk detection."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import Any, Mapping

from services.feeds import FeedStore
from services.reputation import AbuseIPDBProvider


def _risk(base: str, abuse_score: int | None) -> str:
    ranks = {"low": 0, "medium": 1, "high": 2}
    result = base
    if abuse_score is not None and abuse_score > 50:
        result = "high" if ranks[result] >= 1 else "medium"
    return result


def _confirmed_crawler(ip: str) -> str | None:
    try:
        hostname = socket.gethostbyaddr(ip)[0].lower()
    except (socket.herror, socket.gaierror, OSError):
        return None
    allowed = (
        (hostname.endswith(".googlebot.com") or hostname.endswith(".google.com"), "Googlebot"),
        (hostname.endswith(".search.msn.com"), "Bingbot"),
    )
    for suffix_match, name in allowed:
        if suffix_match:
            try:
                forward = {socket.gethostbyname(hostname)}
                if ip in forward:
                    return name
            except (socket.herror, socket.gaierror, OSError):
                return None
    return None


class AnonymityDetector:
    def __init__(self, data_dir: Path | None = None, reputation_provider: Any | None = None, feed_store: FeedStore | None = None):
        base = data_dir or Path(__file__).resolve().parents[1] / "data"
        self.asn_path = base / "asn_providers.json"
        self.feed_store = feed_store or FeedStore(base / "feeds")
        self.reputation_provider = reputation_provider
        try:
            self.asn_map = json.loads(self.asn_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self.asn_map = {}

    def analyze(self, ip: str, geo: Mapping[str, Any] | None = None, check_reputation: bool = False) -> dict[str, Any]:
        geo = geo or {}
        evidence: list[str] = []
        sources: list[str] = []

        matches = self.feed_store.match(ip)
        for name, data in matches:
            if name == "apple_relay_feed":
                return self._finish(ip, "private_relay", "iCloud Private Relay (Apple)", "egress", "high",
                                    [f"Matched Apple Private Relay egress range {data['cidr']}"], ["apple_relay_feed"], geo)
            if name == "tor_exit_feed":
                return self._finish(ip, "tor", "Tor exit node", "", "high",
                                    [f"Matched published Tor exit range {data['cidr']}"], ["tor_exit_feed"], geo)
            if name == "mullvad_feed":
                return self._finish(ip, "vpn", "Mullvad VPN", "", "high",
                                    [f"Matched Mullvad relay range {data['cidr']}"], ["mullvad_feed"], geo)
            if name == "aws_feed":
                region = data.get("region", "")
                return self._finish(ip, "hosting", "AWS", region, "high",
                                    [f"Matched AWS IP range {data['cidr']}"], ["aws_feed"], geo)
            if name in {"cloudflare_feed", "cloudflare_ipv6_feed"}:
                return self._finish(ip, "hosting", "Cloudflare", "", "high",
                                    [f"Matched Cloudflare IP range {data['cidr']}"], ["cloudflare_feed"], geo)
            if name == "google_cloud_feed":
                region = data.get("region", "")
                return self._finish(ip, "hosting", "Google Cloud", region, "high",
                                    [f"Matched Google Cloud IP range {data['cidr']}"], ["google_cloud_feed"], geo)
            if name == "digitalocean_feed":
                return self._finish(ip, "hosting", "DigitalOcean", "", "high",
                                    [f"Matched DigitalOcean IP range {data['cidr']}"], ["digitalocean_feed"], geo)
            if name == "googlebot_feed":
                crawler = _confirmed_crawler(ip)
                if crawler == "Googlebot":
                    return self._finish(ip, "crawler", "Verified crawler: Googlebot", "", "high",
                                        [f"Matched Googlebot published range {data['cidr']}", "Forward-confirmed reverse DNS"], ["googlebot_feed"], geo)
            if name == "bingbot_feed":
                crawler = _confirmed_crawler(ip)
                if crawler == "Bingbot":
                    return self._finish(ip, "crawler", "Verified crawler: Bingbot", "", "high",
                                        [f"Matched Bingbot published range {data['cidr']}", "Forward-confirmed reverse DNS"], ["bingbot_feed"], geo)

        asn_text = str(geo.get("asn") or "")
        asn_match = re.search(r"\b(AS\d+)\b", asn_text, re.I)
        if asn_match:
            asn = asn_match.group(1).upper()
            mapping = self.asn_map.get(asn)
            if mapping:
                category = mapping["category"]
                provider = mapping["provider"]
                evidence.append(f"ASN {asn} = {provider}")
                sources.append("asn_map")
                return self._finish(ip, category, provider, "", "high", evidence, sources, geo)

        if geo.get("hosting") is True:
            provider = str(geo.get("org") or geo.get("isp") or "Hosting provider")
            evidence.append("ip-api reports hosting=true")
            sources.append("ipapi")
            if asn_match:
                evidence.append(f"ASN {asn_match.group(1).upper()} reported by ip-api")
            return self._finish(ip, "hosting", provider, "", "medium", evidence, sources, geo)

        reputation = None
        if check_reputation and self.reputation_provider:
            reputation = self.reputation_provider.lookup(ip)

        result = self._finish(ip, "unknown", "Unknown", "", "low",
                              ["No published range or curated ASN match"], ["asn_map"], geo,
                              reputation=reputation)
        if reputation and reputation.get("residential_proxy") not in (None, ""):
            result["residential_proxy"] = reputation["residential_proxy"]
        return result

    def _finish(self, ip: str, classification: str, provider: str, detail: str, confidence: str,
                evidence: list[str], sources: list[str], geo: Mapping[str, Any],
                reputation: dict[str, Any] | None = None) -> dict[str, Any]:
        abuse_score = reputation.get("abuse_score") if reputation else geo.get("abuse_score")
        if classification == "tor":
            base_risk = "high"
        elif classification in {"vpn", "private_relay", "hosting", "proxy", "residential_proxy"}:
            base_risk = "medium"
        else:
            base_risk = "low"
        risk = _risk(base_risk, abuse_score)
        bot_likelihood = "high" if classification in {"tor", "residential_proxy"} else "medium" if classification == "hosting" else "low"
        if abuse_score is not None and abuse_score > 50:
            bot_likelihood = "high" if bot_likelihood != "high" else "high"
        return {
            "classification": classification,
            "provider": provider,
            "service_detail": detail,
            "is_anonymized": classification in {"vpn", "private_relay", "tor", "proxy", "residential_proxy"},
            "bot_likelihood": bot_likelihood,
            "abuse_score": abuse_score,
            "risk_level": risk,
            "confidence": confidence,
            "evidence": evidence,
            "sources": sources,
        }
