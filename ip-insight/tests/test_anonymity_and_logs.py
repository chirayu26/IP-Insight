import ipaddress
import socket

from services.anonymity import AnonymityDetector
from services.feeds import FeedStore
from services.log_parser import parse_ip_log
from services.reputation import AbuseIPDBProvider


class FixtureFeeds:
    def __init__(self):
        self.networks = {
            "apple_relay_feed": [(ipaddress.ip_network("17.57.0.0/16"), {"cidr": "17.57.0.0/16"})],
            "aws_feed": [(ipaddress.ip_network("3.0.0.0/8"), {"cidr": "3.0.0.0/8", "region": "ap-south-1"})],
            "tor_exit_feed": [(ipaddress.ip_network("185.220.101.45/32"), {"cidr": "185.220.101.45/32"})],
            "mullvad_feed": [(ipaddress.ip_network("193.138.218.71/32"), {"cidr": "193.138.218.71/32"})],
            "googlebot_feed": [(ipaddress.ip_network("66.249.66.0/24"), {"cidr": "66.249.66.0/24"})],
        }

    def match(self, ip):
        address = ipaddress.ip_address(ip)
        matches = []
        for name, rows in self.networks.items():
            for network, data in rows:
                if address in network:
                    matches.append((name, data))
                    break
        return matches


def detector(reputation=None):
    detector = AnonymityDetector(reputation_provider=reputation)
    detector.feed_store = FixtureFeeds()
    return detector


def test_icloud_aws_tor_mullvad_classifications():
    d = detector()
    apple = d.analyze("17.57.1.25")
    aws = d.analyze("3.0.0.18")
    tor = d.analyze("185.220.101.45")
    mullvad = d.analyze("193.138.218.71")
    assert apple["classification"] == "private_relay"
    assert apple["provider"] == "iCloud Private Relay (Apple)"
    assert aws["classification"] == "hosting"
    assert aws["provider"] == "AWS"
    assert aws["service_detail"] == "ap-south-1"
    assert tor["classification"] == "tor"
    assert tor["risk_level"] == "high"
    assert mullvad["classification"] == "vpn"
    assert mullvad["provider"] == "Mullvad VPN"


def test_ipapi_hosting_fallback_and_no_api_key():
    d = detector()
    hosting = d.analyze("203.0.113.1", {"hosting": True, "org": "Example Hosting", "asn": "AS64500 Example"})
    assert hosting["classification"] == "hosting"
    assert hosting["provider"] == "Example Hosting"
    unavailable = AbuseIPDBProvider("").lookup("8.8.8.8")
    assert unavailable["residential_proxy"] == "unavailable (no API key)"


def test_verified_crawler_and_spoof(monkeypatch):
    d = detector()
    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("crawl-66-249-66-1.googlebot.com", [], ["66.249.66.1"]))
    monkeypatch.setattr(socket, "gethostbyname", lambda host: "66.249.66.1")
    assert d.analyze("66.249.66.1")["classification"] == "crawler"

    monkeypatch.setattr(socket, "gethostbyaddr", lambda ip: ("spoof.example.net", [], ["66.249.66.1"]))
    assert d.analyze("66.249.66.1")["classification"] == "unknown"


def test_log_parser_counts_ipv4_ipv6_and_skips_private():
    raw = b"""
    8.8.8.8 - - first
    8.8.8.8 second
    2606:4700:4700::1111 third
    192.168.1.1 private
    not-an-ip
    """
    parsed = parse_ip_log(raw)
    assert parsed["counts"]["8.8.8.8"] == 2
    assert parsed["counts"]["2606:4700:4700::1111"] == 1
    assert parsed["unique_ips"] == 2
    assert parsed["skipped_private"] == 1
