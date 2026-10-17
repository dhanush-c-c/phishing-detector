"""
SSRF protection for the URL scanner (test plan Problem 4).

The scanner hands user-supplied URLs to a headless browser, which will happily
follow redirects and fetch sub-resources on its own. That makes the *server*
the SSRF client: without a guard, ``http://169.254.169.254/`` or
``http://127.0.0.1:8500/`` turn the analyser into a cloud-metadata / internal
port prober.

``validate_target`` is the submit-time control. It is deliberately fail-closed:
an address is allowed only if **every** DNS answer is globally routable and not
multicast. Anything it cannot resolve is rejected rather than passed through.

Note what this does *not* cover - redirects, sub-resources and DNS rebinding
(TOCTOU) are all decided by Chrome *after* this check. Those are handled at the
network layer by the egress firewall in ``scripts/apply_egress_rules.sh``, not
by this function. See the plan's "Why the submit-time check is not enough".
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class BlockedTarget(Exception):
    """A URL that must not be handed to the browser.

    ``code`` is one of the PRD error codes: ``INVALID_URL``,
    ``UNRESOLVABLE_DOMAIN`` or ``BLOCKED_ADDRESS``.
    """

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def _allowed(ip: ipaddress._BaseAddress) -> bool:
    """True only for globally routable, non-multicast addresses.

    ``is_global`` alone is not enough: ``224.0.0.1`` (multicast) is flagged
    global on some Python builds, so multicast is excluded explicitly.
    ``0.0.0.0``/``::`` (unspecified), ``100.64.0.0/10`` (CGNAT), the private
    ranges and link-local all fall out of ``is_global`` already.

    ``ipv4_mapped`` unwrapping is kept for spec completeness; on CPython 3.13
    ``is_global`` already answers correctly for v4-mapped v6 addresses, so this
    is not load-bearing - it is not described as a security control.
    """
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def validate_target(url: str, allow_private: bool = False) -> list[str]:
    """Validate a URL for outbound fetching and return its resolved IPs.

    Raises :class:`BlockedTarget` with a PRD error code on any failure. When
    ``allow_private`` is set (``PD_ALLOW_PRIVATE_TARGETS=1``), the private /
    reserved address check is skipped so local test pages work - but a
    resolution failure still fails closed.

    The host is taken from ``urlparse(url).hostname``, which already handles the
    ``user@host`` case correctly (``user@127.0.0.1@example.com`` resolves to
    ``example.com``), so there is no manual splitting on ``@``.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BlockedTarget(
            "INVALID_URL", f"'{url}' is not a valid http(s) URL with a host")

    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(
            host, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BlockedTarget(
            "UNRESOLVABLE_DOMAIN", f"DNS resolution failed for '{host}': {exc}")
    except OSError as exc:
        raise BlockedTarget(
            "UNRESOLVABLE_DOMAIN", f"DNS lookup error for '{host}': {exc}")

    # Normalise and strip IPv6 zone IDs (fe80::1%eth0 -> fe80::1).
    ips = {info[4][0].split("%")[0] for info in infos}

    if not allow_private:
        for raw in ips:
            if not _allowed(ipaddress.ip_address(raw)):
                raise BlockedTarget(
                    "BLOCKED_ADDRESS",
                    f"address {raw} is not publicly routable")

    return sorted(ips)
