"""DNS helper with configurable servers and a small TTL cache."""

from __future__ import annotations

import threading
import time

import dns.exception
import dns.resolver
import dns.reversename


class DNSClient:
    """Thin wrapper so checks can be tested with a fake resolver."""

    def __init__(self, servers: list[str] | None = None, timeout: float = 5.0, cache_ttl: int = 300):
        self.resolver = dns.resolver.Resolver(configure=not servers)
        if servers:
            self.resolver.nameservers = servers
        self.resolver.lifetime = timeout
        self.resolver.timeout = timeout
        self._cache: dict[tuple[str, str], tuple[float, list[str] | None]] = {}
        self._lock = threading.Lock()
        self._ttl = cache_ttl

    def _query(self, name: str, rtype: str) -> list[str] | None:
        """Return record strings, [] for NXDOMAIN/NOANSWER, None on errors (timeout etc.)."""
        key = (name.lower(), rtype)
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit and hit[0] > now:
                return hit[1]
        try:
            answer = self.resolver.resolve(name, rtype)
            if rtype == "TXT":
                result = [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
            else:
                result = [r.to_text() for r in answer]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            result = []
        except (dns.exception.DNSException, OSError):
            return None
        with self._lock:
            self._cache[key] = (now + self._ttl, result)
        return result

    def txt(self, name: str) -> list[str] | None:
        return self._query(name, "TXT")

    def a(self, name: str) -> list[str] | None:
        return self._query(name, "A")

    def dkim_dnsfunc(self, name, timeout=5):
        """dnsfunc for dkimpy: returns the TXT record as bytes (or b'')."""
        if isinstance(name, bytes):
            name = name.decode("ascii", errors="replace")
        records = self.txt(name.rstrip("."))
        if not records:
            return b""
        return records[0].encode("utf-8")


def reverse_ip(ip: str) -> str:
    """Return the reversed label form used for DNSBL lookups (without trailing zone)."""
    rev = dns.reversename.from_address(ip).to_text(omit_final_dot=True)
    for suffix in (".in-addr.arpa", ".ip6.arpa"):
        if rev.endswith(suffix):
            return rev[: -len(suffix)]
    return rev
