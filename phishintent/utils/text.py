from __future__ import annotations
import hashlib
import re
from bs4 import BeautifulSoup


def strip_html(html: str) -> str:
    if not html:
        return ""
    soup = BeautifulSoup(html, "lxml")
    for tag in soup(["script", "style", "noscript"]):
        tag.extract()
    return re.sub(r"\s+", " ", soup.get_text(" ")).strip()


def sha256_short(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:length]


def compact(value: str | None, limit: int = 500) -> str:
    if not value:
        return ""
    v = re.sub(r"\s+", " ", value).strip()
    return v[:limit]
