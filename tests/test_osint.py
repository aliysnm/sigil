from __future__ import annotations

from sigil.osint_engine import (
    _cross_correlate,
    is_private_or_local_ip,
    is_valid_public_domain,
    is_valid_public_ip,
    parse_multi,
)


def test_ssrf_private_and_local_ip_blocking() -> None:
    blocked_ips = [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.4.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
    ]
    for ip in blocked_ips:
        assert is_private_or_local_ip(ip) is True
        ok, _ = is_valid_public_ip(ip)
        assert ok is False

    ok, _ = is_valid_public_ip("8.8.8.8")
    assert ok is True


def test_ssrf_local_domain_blocking() -> None:
    for bad in ["localhost", "router.local", "service.internal", "nas.lan", "printer.home", "not a domain"]:
        ok, _ = is_valid_public_domain(bad)
        assert ok is False

    ok, _ = is_valid_public_domain("example.com")
    assert ok is True


def test_parse_multi_deduplicates_and_caps() -> None:
    items = parse_multi("alpha, Beta; alpha\ngamma,delta,epsilon,zeta", limit=5)
    assert items == ["alpha", "Beta", "gamma", "delta", "epsilon"]


def test_cross_correlate_returns_structured_summary() -> None:
    inputs = {
        "full_name": "The Octocat",
        "usernames": ["octocat"],
        "emails": ["octocat@example.com"],
        "domains": ["example.com"],
    }
    sample = {
        "usernames": {
            "octocat": {
                "rich_profiles": [
                    {
                        "platform": "GitHub",
                        "username": "octocat",
                        "display_name": "The Octocat",
                        "url": "https://github.com/octocat",
                        "email": "octocat@example.com",
                        "blog": "https://example.com",
                    }
                ],
                "wmn_hits": [],
            }
        },
        "emails": [{"email": "octocat@example.com", "domain": "example.com"}],
        "domains": [{"domain": "example.com"}],
    }
    corr = _cross_correlate(inputs, sample)
    assert isinstance(corr, dict)
