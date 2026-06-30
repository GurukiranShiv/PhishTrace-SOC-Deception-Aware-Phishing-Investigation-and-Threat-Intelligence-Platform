from __future__ import annotations
import ipaddress
import re
import socket

DNS_TIMEOUT_SECONDS = 3
from urllib.parse import urlparse
import idna
try:
    import tldextract
except Exception:  # graceful fallback if dependency is unavailable before pip install
    tldextract = None

PRIVATE_HOST_RE = re.compile(r"^(localhost|127\.|0\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|192\.168\.|169\.254\.|::1|fc00:|fe80:)", re.I)


def extract_domain(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.strip()
    if "://" in candidate:
        host = urlparse(candidate).hostname
    elif "@" in candidate:
        host = candidate.split("@")[-1].strip("> ")
    else:
        host = candidate.split("/")[0].split(":")[0].strip("> ")
    if not host:
        return None
    host = host.lower().rstrip(".")
    try:
        host = idna.decode(host.encode("ascii")) if host.startswith("xn--") or ".xn--" in host else host
    except Exception:
        pass
    return host


def registered_domain(host_or_url: str | None) -> str | None:
    host = extract_domain(host_or_url)
    if not host:
        return None
    if tldextract is not None:
        ext = tldextract.extract(host)
        if not ext.domain or not ext.suffix:
            return host
        # Offline tldextract can mis-handle common public suffixes like co.uk as domain=co, suffix=uk.
        common_second_level_suffixes = {"co.uk", "com.au", "com.br", "co.in", "co.jp", "co.nz", "com.sg"}
        labels = host.split(".")
        if len(labels) >= 3 and ".".join(labels[-2:]) in common_second_level_suffixes:
            return ".".join(labels[-3:]).lower()
        return f"{ext.domain}.{ext.suffix}".lower()
    # Fallback is intentionally simple, with common second-level public suffix handling.
    parts = host.split(".")
    common_second_level_suffixes = {"co.uk", "com.au", "com.br", "co.in", "co.jp", "co.nz", "com.sg"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in common_second_level_suffixes:
        return ".".join(parts[-3:]).lower()
    if len(parts) >= 2:
        return ".".join(parts[-2:]).lower()
    return host


def domain_suffix_match(host_or_url: str | None, allowed_domains: list[str]) -> bool:
    host = extract_domain(host_or_url)
    if not host:
        return False
    host = host.lower()
    for allowed in allowed_domains:
        allowed = allowed.lower().strip()
        if host == allowed or host.endswith("." + allowed):
            return True
    return False


def is_private_or_local_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        return True
    host = parsed.hostname
    if not host:
        return True
    if PRIVATE_HOST_RE.search(host):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        pass
    return False


def safe_resolve_public(host: str) -> bool:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(DNS_TIMEOUT_SECONDS)
    try:
        infos = socket.getaddrinfo(host, None)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
                return False
        return True
    except Exception:
        return False
    finally:
        socket.setdefaulttimeout(old_timeout)
