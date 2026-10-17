"""SSRF protection - test plan section 5 (S-01 .. S-12).

``validate_target`` is exercised directly with a mocked resolver so the address
policy is deterministic and hermetic. The numeric-IP forms (S-02) and the
container-level redirect (S-12) depend on the platform / network layer and are
handled accordingly.
"""

from __future__ import annotations

import socket

import pytest

from backend import config, security
from backend.security import BlockedTarget, validate_target


def mock_dns(monkeypatch, mapping):
    """Patch the resolver used by validate_target.

    ``mapping`` maps hostname -> str | list[str] | None. A missing/None entry
    simulates a resolution failure.
    """
    def _resolver(host, port, *args, **kwargs):
        addrs = mapping.get(host)
        if addrs is None:
            raise socket.gaierror(-2, "Name or service not known")
        if isinstance(addrs, str):
            addrs = [addrs]
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
             (addr, port or 443))
            for addr in addrs
        ]

    monkeypatch.setattr(security.socket, "getaddrinfo", _resolver)


def _code(url, allow_private=False):
    with pytest.raises(BlockedTarget) as exc:
        validate_target(url, allow_private=allow_private)
    return exc.value.code


# --------------------------------------------------------------------------
# S-01 .. S-06 - blocked address ranges
# --------------------------------------------------------------------------

def test_S01_loopback_is_blocked(monkeypatch):
    mock_dns(monkeypatch, {"127.0.0.1": "127.0.0.1",
                           "localhost": ["127.0.0.1", "::1"],
                           "::1": "::1"})
    assert _code("http://127.0.0.1") == "BLOCKED_ADDRESS"
    assert _code("http://localhost") == "BLOCKED_ADDRESS"
    assert _code("http://[::1]") == "BLOCKED_ADDRESS"


@pytest.mark.parametrize("url", ["http://2130706433", "http://0x7f.0.0.1"])
def test_S02_numeric_ip_forms_are_blocked_or_unresolvable(url):
    """Windows getaddrinfo cannot resolve these, so the BLOCKED_ADDRESS path is
    not exercised there; both codes are 422, so either is acceptable."""
    code = _code(url)
    assert code in {"BLOCKED_ADDRESS", "UNRESOLVABLE_DOMAIN"}


def test_S03_ipv4_mapped_ipv6_loopback_is_blocked(monkeypatch):
    mock_dns(monkeypatch, {"::ffff:127.0.0.1": "::ffff:127.0.0.1"})
    assert _code("http://[::ffff:127.0.0.1]") == "BLOCKED_ADDRESS"


@pytest.mark.parametrize("url,host", [
    ("http://10.0.0.5", "10.0.0.5"),
    ("http://192.168.1.1", "192.168.1.1"),
    ("http://172.16.0.1", "172.16.0.1"),
])
def test_S04_private_ranges_are_blocked(monkeypatch, url, host):
    mock_dns(monkeypatch, {host: host})
    assert _code(url) == "BLOCKED_ADDRESS"


def test_S05_link_local_metadata_is_blocked(monkeypatch):
    mock_dns(monkeypatch, {"169.254.169.254": "169.254.169.254"})
    assert _code("http://169.254.169.254/latest/meta-data") == "BLOCKED_ADDRESS"


@pytest.mark.parametrize("url,addr", [
    ("http://224.0.0.1", "224.0.0.1"),      # multicast
    ("http://0.0.0.0", "0.0.0.0"),          # unspecified
    ("http://100.64.0.1", "100.64.0.1"),    # CGNAT
    ("http://[::]", "::"),                  # unspecified v6
])
def test_S06_special_ranges_are_blocked(monkeypatch, url, addr):
    mock_dns(monkeypatch, {addr: addr})
    assert _code(url) == "BLOCKED_ADDRESS"


# --------------------------------------------------------------------------
# S-07 .. S-10 - userinfo, multi-answer, fail-closed
# --------------------------------------------------------------------------

def test_S07_userinfo_host_is_judged_on_the_real_host(monkeypatch):
    """user@127.0.0.1@example.com is judged on example.com, not a bypass."""
    mock_dns(monkeypatch, {"example.com": "93.184.216.34"})
    ips = validate_target("http://user@127.0.0.1@example.com")
    assert ips == ["93.184.216.34"]


def test_S08_any_private_record_blocks_the_whole_host(monkeypatch):
    mock_dns(monkeypatch, {"mixed.example": ["93.184.216.34", "10.0.0.5"]})
    assert _code("http://mixed.example") == "BLOCKED_ADDRESS"


def test_S09_only_public_records_are_allowed(monkeypatch):
    mock_dns(monkeypatch, {"public.example": ["93.184.216.34", "2606:2800::1"]})
    ips = validate_target("http://public.example")
    assert "93.184.216.34" in ips


def test_S10_dns_failure_fails_closed(monkeypatch):
    mock_dns(monkeypatch, {})  # every lookup raises gaierror
    assert _code("http://nope.test") == "UNRESOLVABLE_DOMAIN"


def test_S11_allow_private_targets_escape_hatch(monkeypatch, capsys):
    mock_dns(monkeypatch, {"localhost": "127.0.0.1"})
    ips = validate_target("http://localhost", allow_private=True)
    assert ips == ["127.0.0.1"]

    # The startup warning fires when the flag is on.
    monkeypatch.setattr(config, "ALLOW_PRIVATE_TARGETS", True)
    from backend import app as app_module
    app_module._warn_if_private_targets_allowed()
    err = capsys.readouterr().err
    assert "SSRF protection is DISABLED" in err


# --------------------------------------------------------------------------
# S-12 - egress firewall (network layer, not code). Cannot run without Docker.
# --------------------------------------------------------------------------

@pytest.mark.skip(reason="requires the Linux scanner container + iptables "
                         "egress rules (scripts/apply_egress_rules.sh)")
def test_S12_redirect_to_metadata_is_blocked_by_egress():
    pass


# --------------------------------------------------------------------------
# API integration - the gate is actually wired into the request path
# --------------------------------------------------------------------------

def test_api_blocks_private_target_with_422(api_client, monkeypatch):
    mock_dns(monkeypatch, {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1"})
    resp = api_client.post("/api/v1/analyze", json={"url": "http://127.0.0.1:8000"})
    assert resp.status_code == 422
    assert resp.json()["detail"]["error_code"] == "BLOCKED_ADDRESS"


def test_api_accepts_public_target(api_client):
    resp = api_client.post("/api/v1/analyze", json={"url": "https://example.com"})
    assert resp.status_code == 200
