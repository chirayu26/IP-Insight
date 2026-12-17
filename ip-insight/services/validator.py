"""IP address validation and special-range detection using Python's ipaddress."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass


class IPValidationError(ValueError):
    """Raised when an input is not a publicly routable IPv4 or IPv6 address."""

    def __init__(self, message: str, reason: str = "invalid", status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedIP:
    """Normalized IP address metadata returned by validate_ip."""

    ip: str
    version: int


def _classify_non_public(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[str, str] | None:
    """Return (reason, explanation) if the address is non-public, else None."""
    if ip_obj.is_loopback:
        return (
            "loopback",
            f"{ip_obj} is a loopback address used only for local host communication and cannot be looked up publicly.",
        )
    if ip_obj.is_link_local:
        return (
            "link-local",
            f"{ip_obj} is a link-local address valid only on a local network segment and has no public geolocation or ISP data.",
        )
    if ip_obj.is_multicast:
        return (
            "multicast",
            f"{ip_obj} is a multicast address used for group traffic rather than a single public host, so no lookup is possible.",
        )
    if ip_obj.is_unspecified:
        return (
            "unspecified",
            f"{ip_obj} is an unspecified address and does not identify a routable public endpoint.",
        )
    if ip_obj.is_reserved:
        return (
            "reserved",
            f"{ip_obj} is an IETF/IANA reserved address and is not assigned for public internet routing.",
        )
    if ip_obj.is_private:
        return (
            "private",
            f"{ip_obj} is a private network address (RFC 1918 / ULA) used only on internal networks and cannot be geolocated publicly.",
        )
    if not ip_obj.is_global:
        return (
            "non-global",
            f"{ip_obj} is not a globally routable public IP address, so public geolocation lookup is not possible.",
        )
    return None


def validate_ip(raw_ip: str) -> ValidatedIP:
    """Validate and normalize an IPv4/IPv6 string for public lookup.

    Raises IPValidationError with a descriptive message if the input is
    malformed or belongs to a private, loopback, link-local, multicast,
    unspecified, or reserved range.
    """
    if not isinstance(raw_ip, str):
        raise IPValidationError("IP address must be provided as text.", reason="invalid")

    cleaned = raw_ip.strip()
    if not cleaned:
        raise IPValidationError("Please enter an IPv4 or IPv6 address.", reason="empty")

    if len(cleaned) > 64:
        raise IPValidationError("Input is too long to be a valid IP address.", reason="invalid")

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise IPValidationError(
            f"'{cleaned}' is not a valid IPv4 or IPv6 address.",
            reason="invalid",
        ) from exc

    non_public = _classify_non_public(ip_obj)
    if non_public is not None:
        reason, explanation = non_public
        raise IPValidationError(explanation, reason=reason)

    return ValidatedIP(ip=ip_obj.compressed, version=ip_obj.version)


def is_public_ip(raw_ip: str | None) -> bool:
    """Return True only if raw_ip is a valid, globally routable IP address."""
    if not raw_ip:
        return False
    try:
        validate_ip(raw_ip)
        return True
    except IPValidationError:
        return False
