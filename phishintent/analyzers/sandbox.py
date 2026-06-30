from __future__ import annotations
from pathlib import Path
from typing import Any
from phishintent.analyzers.page_analyzer import analyze_html
from phishintent.analyzers.brand import BrandProfileStore
from phishintent.core.schemas import PageEvidence
from phishintent.utils.domain import is_private_or_local_url, safe_resolve_public
from urllib.parse import urlparse

PROFILES = [
    {
        "name": "desktop_chrome_js",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
        "viewport": {"width": 1366, "height": 768},
        "java_script_enabled": True,
    },
    {
        "name": "mobile_safari_js",
        "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1",
        "viewport": {"width": 390, "height": 844},
        "java_script_enabled": True,
    },
    {
        "name": "desktop_no_js",
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124 Safari/537.36",
        "viewport": {"width": 1366, "height": 768},
        "java_script_enabled": False,
    },
]


def sandbox_visit(url: str, output_dir: Path, timeout_ms: int = 12000) -> dict[str, PageEvidence]:
    """Visit URL with multiple browser profiles and collect DOM, title, forms, and screenshots.

    Safety: this refuses non-http(s), localhost/private targets before launch. For real phishing links,
    run inside Docker or a disposable VM with no credentials and no internal-network access.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    if is_private_or_local_url(url):
        return {"blocked": PageEvidence(url=url, error="Blocked private/local/non-http target before sandbox visit")}
    host = urlparse(url).hostname or ""
    if host and not safe_resolve_public(host):
        return {"blocked": PageEvidence(url=url, error="Blocked target resolving to non-public IP space")}

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"unavailable": PageEvidence(url=url, error=f"Playwright unavailable: {exc}. Install with: python -m playwright install chromium")}

    results: dict[str, PageEvidence] = {}
    brand_store = BrandProfileStore()

    try:
        manager = sync_playwright()
        p = manager.start()
    except Exception as exc:
        return {"unavailable": PageEvidence(url=url, error=f"Playwright could not start: {type(exc).__name__}: {exc}. Try: python -m playwright install chromium")}

    try:
        try:
            browser = p.chromium.launch(headless=True, args=[
                "--disable-dev-shm-usage",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-sync",
                "--disable-background-networking",
            ])
        except Exception as exc:
            return {"unavailable": PageEvidence(url=url, error=f"Chromium launch failed: {type(exc).__name__}: {exc}. Try: python -m playwright install chromium")}
        try:
            for profile in PROFILES:
                name = profile["name"]
                net_events: list[str] = []
                context = browser.new_context(
                    user_agent=profile["user_agent"],
                    viewport=profile["viewport"],
                    java_script_enabled=profile["java_script_enabled"],
                    accept_downloads=False,
                    ignore_https_errors=True,
                    locale="en-US",
                )
                page = context.new_page()
                page.on("request", lambda req: net_events.append(f"REQ {req.method} {req.url}"))
                page.on("response", lambda resp: net_events.append(f"RESP {resp.status} {resp.url}"))
                try:
                    page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    page.wait_for_timeout(1500)
                    html = page.content()
                    ev = analyze_html(page.url, html, brand_store=brand_store)
                    ev.final_url = page.url
                    ev.network_observations = net_events[:200]
                    screenshot_path = output_dir / f"{name}.png"
                    try:
                        page.screenshot(path=str(screenshot_path), full_page=True, timeout=timeout_ms)
                        ev.screenshot_path = str(screenshot_path)
                    except Exception as shot_exc:
                        ev.network_observations.append(f"screenshot_error:{type(shot_exc).__name__}")
                    results[name] = ev
                except Exception as exc:
                    results[name] = PageEvidence(url=url, error=f"{type(exc).__name__}: {exc}")
                finally:
                    context.close()
        finally:
            browser.close()
    finally:
        try:
            manager.stop()
        except Exception:
            pass

    # Cloaking/differential behavior hint: compare DOM hashes and final URLs.
    hashes = {v.dom_hash for v in results.values() if v.dom_hash}
    finals = {v.final_url for v in results.values() if v.final_url}
    if len(hashes) > 1 or len(finals) > 1:
        for ev in results.values():
            ev.network_observations.append("DIFFERENTIAL_BEHAVIOR: sandbox profiles produced different DOM hashes or final URLs")
    return results
