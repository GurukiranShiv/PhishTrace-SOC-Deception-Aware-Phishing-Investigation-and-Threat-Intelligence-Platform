from __future__ import annotations
import httpx
from urllib.parse import urlparse
from phishintent.core.schemas import ThreatIntelEvidence
from phishintent.utils.domain import registered_domain


def check_urlhaus(url: str, timeout: float = 3.0) -> ThreatIntelEvidence:
    try:
        with httpx.Client(timeout=timeout, headers={"User-Agent": "PhishIntentGraph/1.0"}) as client:
            resp = client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            data = resp.json()
            status = data.get("query_status")
            if status == "ok":
                return ThreatIntelEvidence(source="URLhaus", verdict="malicious", details=data)
            if status == "no_results":
                return ThreatIntelEvidence(source="URLhaus", verdict="unknown", details={"query_status": status})
            return ThreatIntelEvidence(source="URLhaus", verdict="unknown", details=data)
    except Exception as exc:
        return ThreatIntelEvidence(source="URLhaus", verdict="error", details={"error": str(exc)})


def check_google_safe_browsing(url: str, api_key: str | None, timeout: float = 3.0) -> ThreatIntelEvidence:
    if not api_key:
        return ThreatIntelEvidence(source="Google Safe Browsing", verdict="unknown", details={"note": "No API key configured"})
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "phishintent-graph", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, json=payload)
            data = resp.json()
            if data.get("matches"):
                return ThreatIntelEvidence(source="Google Safe Browsing", verdict="malicious", details=data)
            return ThreatIntelEvidence(source="Google Safe Browsing", verdict="unknown", details={"matches": []})
    except Exception as exc:
        return ThreatIntelEvidence(source="Google Safe Browsing", verdict="error", details={"error": str(exc)})


def rdap_domain_lookup(url_or_domain: str, timeout: float = 3.0) -> ThreatIntelEvidence:
    domain = registered_domain(url_or_domain)
    if not domain:
        return ThreatIntelEvidence(source="RDAP", verdict="unknown", details={"error": "No registered domain found"})
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code >= 400:
                return ThreatIntelEvidence(source="RDAP", verdict="unknown", details={"domain": domain, "status_code": resp.status_code})
            data = resp.json()
            details = {
                "domain": domain,
                "ldhName": data.get("ldhName"),
                "handle": data.get("handle"),
                "events": data.get("events", []),
                "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if isinstance(ns, dict)],
            }
            return ThreatIntelEvidence(source="RDAP", verdict="unknown", details=details)
    except Exception as exc:
        return ThreatIntelEvidence(source="RDAP", verdict="error", details={"domain": domain, "error": str(exc)})


def enrich_url(url: str, google_api_key: str | None = None, include_network: bool = True) -> list[ThreatIntelEvidence]:
    if not include_network:
        return [ThreatIntelEvidence(source="Network Enrichment", verdict="unknown", details={"note": "Disabled"})]
    return [
        check_urlhaus(url),
        check_google_safe_browsing(url, google_api_key),
        rdap_domain_lookup(url),
    ]
