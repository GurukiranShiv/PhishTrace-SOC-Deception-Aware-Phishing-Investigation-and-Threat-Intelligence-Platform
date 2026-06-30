from __future__ import annotations
import json
import re
from pathlib import Path
from rapidfuzz import fuzz
from phishintent.utils.domain import domain_suffix_match, registered_domain

DEFAULT_PROFILE_PATH = Path(__file__).resolve().parents[2] / "config" / "brand_profiles.json"

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"(?i)\b(?:hxxps?|https?|ftp)://[^\s<'\")]+|\bwww\.[^\s<'\")]+")
DOMAIN_RE = re.compile(r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z]{2,})+\b", re.I)

# Provider/product words that commonly appear only inside sender addresses/domains.
# We keep them detectable when they appear in the visible body, but not when they are only in URLs/emails.
INFRASTRUCTURE_ONLY_WORDS = {"outlook", "gmail", "hotmail", "live", "icloud", "yahoo"}


class BrandProfileStore:
    def __init__(self, path: Path | str = DEFAULT_PROFILE_PATH):
        self.path = Path(path)
        self.profiles = json.loads(self.path.read_text(encoding="utf-8"))

    def _clean_claim_text(self, text: str) -> str:
        """Remove URLs, email addresses, and bare domains before brand matching.

        This prevents false positives like detecting Microsoft only because the sender is
        user@outlook.com. Brand claims should come from visible identity/body context,
        not infrastructure strings.
        """
        text = text or ""
        text = EMAIL_RE.sub(" ", text)
        text = URL_RE.sub(" ", text)
        text = DOMAIN_RE.sub(" ", text)
        text = re.sub(r"[_\-]+", " ", text)
        return text

    def detect_claimed_brands(self, text: str, threshold: int = 93) -> list[str]:
        text_clean = self._clean_claim_text(text)
        text_l = text_clean.lower()
        found: list[str] = []
        for profile in self.profiles:
            for kw in profile.get("keywords", []):
                kw_l = kw.lower().strip()
                if not kw_l:
                    continue
                # provider words such as outlook/gmail must appear as visible words,
                # not inside stripped email/domain context.
                if kw_l in INFRASTRUCTURE_ONLY_WORDS and kw_l not in text_l:
                    continue
                if re.search(r"\b" + re.escape(kw_l) + r"\b", text_l):
                    found.append(profile["brand"])
                    break
                # fuzzy for longer brand phrases only; avoid fuzzy matching small generic words.
                if len(kw_l) >= 8 and fuzz.partial_ratio(kw_l, text_l[:3000]) >= threshold:
                    found.append(profile["brand"])
                    break
        return sorted(set(found))

    def official_domains(self, brand: str) -> list[str]:
        for p in self.profiles:
            if p["brand"].lower() == brand.lower():
                return p.get("allowed_domains", [])
        return []

    def is_official_brand_domain(self, brand: str, url_or_domain: str | None) -> bool:
        domains = self.official_domains(brand)
        if not domains:
            return False
        return domain_suffix_match(url_or_domain, domains)

    def suspicious_brand_domain_similarity(self, brand: str, observed_domain: str | None) -> tuple[bool, str]:
        rd = registered_domain(observed_domain)
        if not rd:
            return False, ""
        domains = self.official_domains(brand)
        for official in domains:
            official_rd = registered_domain(official) or official
            if rd == official_rd:
                return False, ""
            left = rd.split(".")[0]
            right = official_rd.split(".")[0]
            ratio = fuzz.ratio(left, right)
            partial = fuzz.partial_ratio(left, right)
            if ratio >= 72 or partial >= 88 or right in left or left in right:
                return True, f"Observed domain '{rd}' is visually/textually similar to official brand domain '{official_rd}'."
        return False, ""
