from __future__ import annotations
import base64
import html
import re
from urllib.parse import parse_qs, unquote, urljoin, urlparse, urlunparse
import idna
from bs4 import BeautifulSoup
from phishintent.core.schemas import URLCandidate

URL_RE = re.compile(r"(?i)\b(?:hxxps?|https?|ftp)://[^\s<'\")]+|www\.[^\s<'\")]+")
COMMON_TRACKING_PARAMS = {"url", "u", "target", "redirect", "redirect_url", "redir", "link", "to", "dest", "destination", "r", "q"}


def refang(value: str) -> str:
    v = html.unescape(value or "")
    replacements = {
        "hxxps://": "https://",
        "hxxp://": "http://",
        "[.]": ".",
        "(.)": ".",
        "{.}": ".",
        " dot ": ".",
        "[://]": "://",
    }
    low = v.lower()
    for src, dst in replacements.items():
        if src in low:
            v = re.sub(re.escape(src), dst, v, flags=re.I)
            low = v.lower()
    return v.strip("<>.,;!\n\r\t ")


def normalize_url(raw: str, base_url: str | None = None) -> str | None:
    if not raw:
        return None
    raw = refang(raw)
    if raw.startswith("//"):
        raw = "https:" + raw
    if raw.startswith("www."):
        raw = "http://" + raw
    if base_url:
        raw = urljoin(base_url, raw)
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    host = parsed.hostname or ""
    try:
        host_ascii = idna.encode(host).decode("ascii").lower()
    except Exception:
        host_ascii = host.lower()
    netloc = host_ascii
    if parsed.port:
        netloc += f":{parsed.port}"
    clean = parsed._replace(scheme=parsed.scheme.lower(), netloc=netloc, fragment="")
    return urlunparse(clean)


def extract_urls_from_text(text: str, source: str = "text") -> list[URLCandidate]:
    found: list[URLCandidate] = []
    seen: set[str] = set()
    for match in URL_RE.findall(text or ""):
        normalized = normalize_url(match)
        if normalized and normalized not in seen:
            seen.add(normalized)
            found.append(URLCandidate(raw=match, normalized=normalized, defanged=match != refang(match), source=source))
    return found


def extract_urls_from_html(html_text: str) -> list[URLCandidate]:
    results: list[URLCandidate] = []
    seen: set[str] = set()
    soup = BeautifulSoup(html_text or "", "lxml")

    def add_candidate(raw: str | None, source: str, displayed: str | None = None):
        normalized = normalize_url(raw or "")
        if normalized and normalized not in seen:
            seen.add(normalized)
            results.append(URLCandidate(raw=raw or "", normalized=normalized, source=source, displayed_text=displayed))

    # User-clickable links. mailto: is handled separately by the email-deception engine.
    for tag in soup.find_all(["a", "area"]):
        displayed = tag.get_text(" ", strip=True) or None
        add_candidate(tag.get("href"), "html_href", displayed)

    # Form destinations.
    for tag in soup.find_all(["form"]):
        add_candidate(tag.get("action"), "html_form_action")

    # Non-clickable but security-relevant fetches: pixels, remote images, scripts, iframes, stylesheets.
    for tag in soup.find_all(["img", "script", "iframe", "frame", "embed", "source"]):
        add_candidate(tag.get("src"), f"html_{tag.name}_src")
    for tag in soup.find_all(["link", "object"]):
        add_candidate(tag.get("href") or tag.get("data"), f"html_{tag.name}_resource")

    for item in extract_urls_from_text(soup.get_text(" "), source="html_text"):
        if item.normalized not in seen:
            seen.add(item.normalized or item.raw)
            results.append(item)
    return results


def maybe_b64_decode(value: str) -> str | None:
    v = value.strip().strip("'\"")
    if len(v) < 12 or len(v) % 4 not in {0, 2, 3}:
        return None
    padded = v + "=" * ((4 - len(v) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode()).decode("utf-8", errors="ignore")
    except Exception:
        return None
    if "http" in decoded.lower() or "hxxp" in decoded.lower():
        return decoded
    return None


def extract_nested_urls(url: str) -> list[URLCandidate]:
    out: list[URLCandidate] = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    seen: set[str] = set()
    for key, values in params.items():
        if key.lower() not in COMMON_TRACKING_PARAMS and not any("http" in v.lower() or "hxxp" in v.lower() for v in values):
            continue
        for value in values:
            decoded_candidates = [unquote(value)]
            b64 = maybe_b64_decode(value)
            if b64:
                decoded_candidates.append(b64)
            for candidate in decoded_candidates:
                for extracted in extract_urls_from_text(candidate, source=f"nested_param:{key}"):
                    if extracted.normalized and extracted.normalized not in seen:
                        seen.add(extracted.normalized)
                        extracted.decoded_from = url
                        out.append(extracted)
    return out


def dedupe_candidates(candidates: list[URLCandidate]) -> list[URLCandidate]:
    deduped: list[URLCandidate] = []
    seen: set[str] = set()
    for c in candidates:
        key = c.normalized or c.raw
        if key not in seen:
            seen.add(key)
            deduped.append(c)
    return deduped
