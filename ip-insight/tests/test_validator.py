"""Unit tests for services.validator."""

import pytest

from services.validator import IPValidationError, is_public_ip, validate_ip


def test_valid_public_ipv4():
    result = validate_ip("  8.8.8.8  ")
    assert result.ip == "8.8.8.8"
    assert result.version == 4


def test_valid_public_ipv6_normalization():
    result = validate_ip("2001:4860:4860:0000:0000:0000:0000:8888")
    assert result.ip == "2001:4860:4860::8888"
    assert result.version == 6


@pytest.mark.parametrize("bad_input", ["", "   ", "not-an-ip", "999.999.999.999", "8.8.8.8/24", "x" * 70])
def test_invalid_inputs_raise_error(bad_input):
    with pytest.raises(IPValidationError) as exc_info:
        validate_ip(bad_input)
    assert exc_info.value.status_code == 400


@pytest.mark.parametrize(
    "ip_str,expected_reason",
    [
        ("192.168.1.1", "private"),
        ("10.0.0.5", "private"),
        ("172.16.10.1", "private"),
        ("fd12:3456:789a::1", "private"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("169.254.10.20", "link-local"),
        ("fe80::1", "link-local"),
        ("224.0.0.1", "multicast"),
        ("ff02::1", "multicast"),
        ("0.0.0.0", "unspecified"),
        ("::", "unspecified"),
        ("240.0.0.1", "reserved"),
    ],
)
def test_special_ranges_rejected_with_reason(ip_str, expected_reason):
    with pytest.raises(IPValidationError) as exc_info:
        validate_ip(ip_str)
    assert exc_info.value.reason == expected_reason
    assert exc_info.value.status_code == 400


def test_is_public_ip_helper():
    assert is_public_ip("1.1.1.1") is True
    assert is_public_ip("2001:4860:4860::8888") is True
    assert is_public_ip("192.168.0.1") is False
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("invalid") is False
    assert is_public_ip(None) is False
