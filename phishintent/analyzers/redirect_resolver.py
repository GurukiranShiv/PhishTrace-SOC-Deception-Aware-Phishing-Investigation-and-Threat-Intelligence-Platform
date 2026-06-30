from __future__ import annotations
import httpx
from urllib.parse import urljoin, urlparse
from phishintent.core.schemas import RedirectHop
from phishintent.utils.domain import is_private_or_local_url, safe_resolve_public

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PhishIntentGraph/1.0 SecurityResearch"


def resolve_redirects(url: str, timeout: float = 3.0, max_hops: int = 3) -> list[RedirectHop]:
    hops: list[RedirectHop] = []
    current = url
    if is_private_or_local_url(current):
        return [RedirectHop(url=current, status_code=None, location="blocked_private_or_local_target")]
    host = urlparse(current).hostname or ""
    if host and not safe_resolve_public(host):
        return [RedirectHop(url=current, status_code=None, location="blocked_non_public_dns_resolution")]

    try:
        with httpx.Client(follow_redirects=False, timeout=timeout, headers={"User-Agent": USER_AGENT}) as client:
            for _ in range(max_hops):
                try:
                    resp = client.get(current)
                except Exception as exc:
                    hops.append(RedirectHop(url=current, status_code=None, location=f"error:{type(exc).__name__}"))
                    break
                location = resp.headers.get("location")
                hops.append(RedirectHop(url=current, status_code=resp.status_code, location=location))
                if not location or resp.status_code not in {301, 302, 303, 307, 308}:
                    break
                nxt = urljoin(current, location)
                if is_private_or_local_url(nxt):
                    hops.append(RedirectHop(url=nxt, status_code=None, location="blocked_private_or_local_redirect"))
                    break
                current = nxt
    except Exception as exc:
        hops.append(RedirectHop(url=current, status_code=None, location=f"client_error:{type(exc).__name__}"))
    return hops
