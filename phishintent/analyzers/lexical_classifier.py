from __future__ import annotations
import math
import re
from urllib.parse import urlparse
from phishintent.utils.domain import registered_domain

SUSPICIOUS_WORDS = [
    "login", "verify", "secure", "account", "update", "billing", "invoice", "wallet", "password",
    "mfa", "otp", "unlock", "suspended", "limited", "alert", "confirm", "recovery", "support"
]


def lexical_score(url: str) -> tuple[int, dict[str, int | float | bool]]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    pathq = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
    rd = registered_domain(url) or host
    features = {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(pathq),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "has_at_symbol": "@" in url,
        "uses_ip_host": bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host)),
        "suspicious_words": sum(1 for w in SUSPICIOUS_WORDS if w in url.lower()),
        "entropy": round(_entropy(url), 3),
    }
    score = 0
    if features["url_length"] > 120: score += 10
    if features["host_length"] > 35: score += 8
    if features["num_dots"] > 4: score += 6
    if features["num_hyphens"] > 3: score += 6
    if features["num_digits"] > 8: score += 6
    if features["has_at_symbol"]: score += 15
    if features["uses_ip_host"]: score += 15
    score += min(18, features["suspicious_words"] * 4)
    if features["entropy"] > 4.6: score += 8
    return min(score, 100), features


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)
