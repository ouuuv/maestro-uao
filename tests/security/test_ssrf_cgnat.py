"""A23-M-001: SSRF guard must block CGNAT 100.64.0.0/10 (RFC 6598).

``ipaddress`` reports CGNAT addresses as neither private nor global, so a
guard listing only is_private/is_loopback/is_reserved/is_multicast lets them
through. The guard must require a globally routable address instead, with
the deprecated 6to4 relay range 192.88.99.0/24 blocked explicitly because
``is_global`` is True for it.
"""
import socket

import pytest

from uao.adapters.http import guard_url
from uao.core.types import ErrorCategory, UAOError


def _fake_dns(monkeypatch, answers):
    def fake_gai(host, port, *a, **k):
        out = []
        for addr in answers[host]:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port)))
        return out
    monkeypatch.setattr(socket, "getaddrinfo", fake_gai)


@pytest.mark.parametrize("addr", [
    "100.64.0.1",          # first CGNAT address
    "100.127.255.254",     # last CGNAT address
    "::ffff:6464:0001",    # IPv4-mapped 100.100.0.1 (CGNAT)
    "192.88.99.1",         # deprecated 6to4 relay; is_global is True
    "192.88.99.254",
    "198.18.0.1",          # benchmarking 198.18.0.0/15; already blocked
])
def test_guard_blocks_cgnat_and_6to4_relay(monkeypatch, addr):
    _fake_dns(monkeypatch, {"alias.example": [addr]})
    with pytest.raises(UAOError) as e:
        guard_url("http://alias.example/", {})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK
    assert e.value.retryable is False


def test_guard_blocks_mixed_public_and_cgnat_answers(monkeypatch):
    _fake_dns(monkeypatch, {"alias.example": ["8.8.8.8", "100.64.0.1"]})
    with pytest.raises(UAOError) as e:
        guard_url("http://alias.example/", {})
    assert e.value.category is ErrorCategory.SECURITY_BLOCK


@pytest.mark.parametrize("addr", ["100.128.0.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_guard_still_allows_global_addresses(monkeypatch, addr):
    _fake_dns(monkeypatch, {"alias.example": [addr]})
    assert guard_url("http://alias.example/", {}) == [addr]


def test_allow_private_still_permits_cgnat_explicitly(monkeypatch):
    # A1378-C-002: the manifest request plus an explicit operator
    # host:port entry permits CGNAT; only metadata/link-local stay
    # blocked under it (covered elsewhere).
    _fake_dns(monkeypatch, {"alias.example": ["100.64.0.1"]})
    assert guard_url("http://alias.example/", {"allow_private": True},
                     operator_network_allow=("alias.example:80",)) == ["100.64.0.1"]
