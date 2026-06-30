from __future__ import annotations
import re
import uuid
from pathlib import Path
from urllib.parse import urlparse, unquote
from email.utils import parseaddr
from bs4 import BeautifulSoup
from phishintent.core.config import settings
from phishintent.core.schemas import (
    ScanResult, ScanRequest, EmailArtifact, DetectionFinding, PhishGraph, GraphNode, GraphEdge,
    URLCandidate, PageEvidence, ThreatIntelEvidence
)
from phishintent.analyzers.email_parser import parse_email
from phishintent.analyzers.url_tools import extract_urls_from_text, extract_nested_urls, dedupe_candidates
from phishintent.analyzers.redirect_resolver import resolve_redirects
from phishintent.analyzers.sandbox import sandbox_visit
from phishintent.analyzers.brand import BrandProfileStore
from phishintent.analyzers.threat_intel import enrich_url
from phishintent.analyzers.lexical_classifier import lexical_score
from phishintent.utils.domain import registered_domain
from phishintent.reports.writer import write_reports

SENSITIVE_ACTION_PATTERNS = {
    "Credential Theft": re.compile(r"password|login|log[ -]?in|sign[ -]?in|sign\.in|verify.*account|account.*verify|reset.*password|unlock.*account|unusual.*sign|secure document|protected document|office.*password|webmail|mailbox|quota|session expired|validate.*email|confirme.*conta|confirmar.*conta|senha|contraseña", re.I),
    "MFA Theft": re.compile(r"mfa|otp|2fa|verification code|security code|authenticator|código de segurança|codigo de seguranca|c[oó]digo de verifica|token de seguran", re.I),
    "Financial Fraud": re.compile(r"payment|wire|invoice|bank|card|billing|refund|crypto|wallet|ach|routing|withdraw|withdrawal|debit|debt|d[eé]bito|valor|multa|fine|tax payment|payment declined|points.*expir|pontos.*expir|loyalty|livelo|pix|boleto|fatura|cart[aã]o|bradesco|itau|nubank|caixa|banco", re.I),
    "PII Harvesting": re.compile(r"ssn|social security|date of birth|passport|driver'?s license|tax|identity|cpf|cnpj|identidade|documento|rg|dados cadastrais|cadastro|validate.*identity", re.I),
    "Malware Delivery": re.compile(r"download|enable macros|invoice attached|open attachment|install|update required|baixar|abrir anexo|arquivo anexado|anexo|documento anexado", re.I),
    "Government / Legal Fine Scam": re.compile(r"multa|tr[âa]nsito|detran|senatran|denatran|sistema nacional de tr[âa]nsito|departamento estadual|cpf|visualizar.*multa|d[eé]bito|notifica|receita federal|imposto|taxa pendente|court|tribunal|legal notice", re.I),
    "Scam / Spam / Suspicious Marketing": re.compile(r"weight[- ]?loss|gewichtsverlust|schnellen gewichtsverlust|keto|ketoxplode|winner-win\.art|win\.art|diet|slimming|fat[- ]?burn|quick weight|miracle|prize|winner|lottery|gift card|free voucher|ganhou|parab[eé]ns|promo[cç][aã]o", re.I),
    "Delivery / Package Scam": re.compile(r"dhl|fedex|ups|usps|correios|shipment|parcel|package|delivery|tracking number|entrega|encomenda|rastreamento|taxa de entrega", re.I),
    "Cloud Document Phishing": re.compile(r"sharepoint|onedrive|google drive|dropbox|docusign|adobe sign|secure document|shared document|documento compartilhado|view document|open document", re.I),
    "Social Media Account Scam": re.compile(r"facebook|instagram|linkedin|twitter|x account|whatsapp|telegram|account restricted|copyright violation|violação de direitos", re.I),
}

FREE_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "proton.me", "protonmail.com",
    "icloud.com", "aol.com", "mail.com", "gmx.com", "zoho.com", "yandex.com"
}

MAILTO_RE = re.compile(r"mailto:([^?&'\" >]+)", re.I)

# Hard safety/performance limits so one email with dozens of newsletter/tracking links
# does not make the API scan every image, CSS, font, and tracking URL.
MAX_NETWORK_ENRICH_URLS = 2
MAX_SANDBOX_URLS = 1
RESOURCE_SOURCES = ("html_img_src", "html_link_resource")
LOW_VALUE_URL_PATTERNS = re.compile(r"/(unsubscribe|preferences|view|open|pixel|track|beacon|collect)/|fonts\.googleapis|google-analytics|cloudfront\.net", re.I)
MARKETING_REDIRECT_DOMAINS = {
    "sendgrid.net", "mailchimp.com", "mandrillapp.com", "constantcontact.com", "clickdimensions.com",
    "hubspotemail.net", "hs-sites.com", "amazonses.com", "sparkpostmail.com", "mktomail.com"
}
SOCIAL_MEDIA_DOMAINS = {
    "twitter.com", "x.com", "facebook.com", "instagram.com", "linkedin.com", "youtube.com",
    "reddit.com", "telegram.me", "t.me"
}
SHORTENER_DOMAINS = {
    "t.co", "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly",
    "buff.ly", "lnkd.in", "s.id", "rb.gy", "shorturl.at", "t.ly", "tiny.cc", "urlz.fr", "bitly.com", "short.io"
}
SUSPICIOUS_CAMPAIGN_TLDS = {"art", "shop", "one", "top", "xyz", "click", "cfd", "icu", "live", "quest", "buzz", "cam", "fit", "rest", "monster", "bar", "sbs", "lol", "beauty"}
HIGH_RISK_SENDER_MISMATCH_IDS = {
    "email.reply_to_mismatch", "email.return_path_mismatch", "email.spf_fail", "email.dmarc_fail"
}
STRONG_PHISHING_FINDING_IDS = {
    "email.brand_sender_mismatch", "email.brand_reply_to_mismatch", "email.mailto_nonbrand_collection",
    "email.brand_nonbrand_action_url", "email.financial_brand_alert_from_nonbrand",
    "url.displayed_actual_mismatch", "brand.lookalike_domain", "page.brand_collection_mismatch",
    "page.password_collection", "page.mfa_collection", "page.payment_collection", "page.external_form_post",
    "ti.malicious_hit", "email.composite_auth_mismatch_shortener", "email.government_fine_scam",
    "email.government_nonofficial_action", "email.suspicious_spam_marketing",
    "url.shortener_action", "email.high_spam_confidence", "email.high_ms_spam_signal", "email.generic_scam_action", "email.external_unsubscribe_tracking",
    "email.cloud_doc_nonbrand_action", "email.delivery_nonofficial_action", "email.financial_or_bank_nonofficial_action"
}


def scan(request: ScanRequest) -> ScanResult:
    scan_id = str(uuid.uuid4())[:12]
    brand_store = BrandProfileStore()
    email: EmailArtifact | None = None
    urls: list[URLCandidate] = []
    raw_context = request.content

    if request.input_type == "email":
        email = parse_email(request.content)
        urls = list(email.urls)
        raw_context = "\n".join([email.subject or "", _from_display_name(email.from_header), email.text_body, _visible_text_from_html(email.html_body)])
    elif request.input_type == "url":
        urls = extract_urls_from_text(request.content, source="direct_url")
        if not urls and request.content.startswith(("http://", "https://", "hxxp")):
            urls = extract_urls_from_text(request.content + " ", source="direct_url")
    else:
        urls = extract_urls_from_text(request.content, source="text")

    for candidate in list(urls):
        if candidate.normalized:
            urls.extend(extract_nested_urls(candidate.normalized))
    urls = dedupe_candidates(urls)

    claimed_brands = brand_store.detect_claimed_brands(raw_context)
    findings: list[DetectionFinding] = []
    redirect_chains = {}
    page_evidence: dict[str, PageEvidence] = {}
    threat_intel: dict[str, list[ThreatIntelEvidence]] = {}

    enable_network = settings.enable_network_enrichment if request.enable_network_enrichment is None else request.enable_network_enrichment
    enable_sandbox = settings.enable_sandbox if request.enable_sandbox is None else request.enable_sandbox

    # Email deception findings
    if email:
        return_path_domain = registered_domain(email.return_path)
        if email.reply_to_domain and email.from_domain and email.reply_to_domain != email.from_domain:
            findings.append(DetectionFinding(
                id="email.reply_to_mismatch", title="Reply-To domain differs from From domain", severity="medium", score=10,
                category="email_deception", evidence=f"From domain '{email.from_domain}' but Reply-To domain '{email.reply_to_domain}'."
            ))
        if return_path_domain and email.from_domain and return_path_domain != email.from_domain:
            findings.append(DetectionFinding(
                id="email.return_path_mismatch", title="Return-Path domain differs from From domain", severity="medium", score=8,
                category="email_deception", evidence=f"From domain '{email.from_domain}' but Return-Path domain '{return_path_domain}'."
            ))
        for auth_name in ["spf", "dkim", "dmarc"]:
            verdict = getattr(email, auth_name)
            if verdict in {"fail", "softfail", "permerror"}:
                findings.append(DetectionFinding(
                    id=f"email.{auth_name}_fail", title=f"{auth_name.upper()} authentication did not pass", severity="medium", score=8,
                    category="email_authentication", evidence=f"{auth_name.upper()} result was '{verdict}'."
                ))
            elif verdict == "none" and any(brand_store.official_domains(b) for b in claimed_brands):
                findings.append(DetectionFinding(
                    id=f"email.{auth_name}_none_claimed_brand", title=f"{auth_name.upper()} is missing for claimed-brand email", severity="medium", score=6,
                    category="email_authentication", evidence=f"{auth_name.upper()} result was 'none' while the message claims/references {', '.join(claimed_brands)}."
                ))
        if claimed_brands:
            for brand in claimed_brands:
                if not brand_store.official_domains(brand):
                    continue
                if email.from_domain and not brand_store.is_official_brand_domain(brand, email.from_domain):
                    findings.append(DetectionFinding(
                        id="email.brand_sender_mismatch", title="Claimed brand does not match sender domain", severity="high", score=20,
                        category="claim_reality_mismatch", evidence=f"Email claims/mentions '{brand}', but sender domain is '{email.from_domain}'."
                    ))
                if email.reply_to_domain and not brand_store.is_official_brand_domain(brand, email.reply_to_domain):
                    sev = "high" if email.reply_to_domain in FREE_EMAIL_DOMAINS else "medium"
                    score_boost = 18 if email.reply_to_domain in FREE_EMAIL_DOMAINS else 12
                    findings.append(DetectionFinding(
                        id="email.brand_reply_to_mismatch", title="Claimed brand uses non-brand Reply-To", severity=sev, score=score_boost,
                        category="claim_reality_mismatch", evidence=f"Email claims/mentions '{brand}', but replies go to '{email.reply_to_domain}'."
                    ))
        if claimed_brands and email.from_domain and SENSITIVE_ACTION_PATTERNS["Financial Fraud"].search(raw_context or ""):
            if any(brand_store.official_domains(brand) and not brand_store.is_official_brand_domain(brand, email.from_domain) for brand in claimed_brands):
                findings.append(DetectionFinding(
                    id="email.financial_brand_alert_from_nonbrand", title="Financial/crypto brand alert from non-brand sender", severity="high", score=15,
                    category="claim_reality_mismatch", evidence=f"Message uses financial/crypto action language while claiming {', '.join(claimed_brands)}, but sender domain is '{email.from_domain}'."
                ))

        if re.search(r"importance:\s*high|x-priority:\s*1", request.content, re.I):
            findings.append(DetectionFinding(
                id="email.priority_urgency", title="Message uses high-importance/priority headers", severity="low", score=5,
                category="social_engineering", evidence="High importance or priority headers were present in the message."
            ))

        # Microsoft/Exchange anti-spam signals are not a final verdict, but they are useful
        # when combined with our deception graph. SCL>=5 or BCL>=7 raises analyst attention.
        scl, bcl = _extract_ms_antispam_scores(request.content if isinstance(request.content, str) else "")
        if scl is not None and scl >= 5:
            findings.append(DetectionFinding(
                id="email.ms_scl_high", title="Microsoft spam-confidence level is high", severity="medium" if scl < 8 else "high", score=8 if scl < 8 else 14,
                category="mailbox_filter_signal", evidence=f"Microsoft SCL header value was {scl}."
            ))
        if bcl is not None and bcl >= 7:
            findings.append(DetectionFinding(
                id="email.ms_bcl_high", title="Bulk complaint level is high", severity="medium", score=8,
                category="mailbox_filter_signal", evidence=f"Microsoft BCL header value was {bcl}."
            ))

        hidden_pixels = _detect_hidden_tracking_images(email.html_body or "")
        for pixel in hidden_pixels[:3]:
            pixel_score = 0 if _email_auth_all_pass(email) else 8
            findings.append(DetectionFinding(
                id="email.hidden_tracking_pixel", title="Hidden tracking pixel detected", severity="info" if pixel_score == 0 else "medium", score=pixel_score,
                category="tracking_and_delivery", evidence=f"Hidden 0/1-pixel remote image was found: {pixel}."
            ))

        # Suspicious unsubscribe/remove-yourself links are common in spam/scam campaigns,
        # especially when the unsubscribe host differs from the claimed/sender domain.
        if re.search(r"unsubscribe|remove yourself from our emails", email.html_body or "", re.I):
            unsub_domains = sorted({registered_domain(u.normalized) for u in urls if u.normalized and re.search(r"unsubscribe|remove|optout|opt-out", (u.normalized + ' ' + (u.displayed_text or '')), re.I)})
            if unsub_domains and email.from_domain and any(d and d != email.from_domain for d in unsub_domains):
                suspicious_unsub = not _email_auth_all_pass(email)
                findings.append(DetectionFinding(
                    id="email.suspicious_unsubscribe_domain", title="Unsubscribe/remove link uses unrelated domain", severity="medium" if suspicious_unsub else "info", score=8 if suspicious_unsub else 0,
                    category="spam_scam_delivery", evidence=f"Unsubscribe/remove link uses domain(s) {', '.join(unsub_domains)} while From domain is '{email.from_domain}'."
                ))

        # Composite patterns learned from the false negatives: authentication failure +
        # sender/reply mismatch + shortened/action link should not remain 'low'.
        if _has_failed_auth(email) and _has_sender_mismatch(email) and _contains_shortener_url(urls):
            findings.append(DetectionFinding(
                id="email.composite_auth_mismatch_shortener", title="Failed authentication plus sender mismatch and shortened link", severity="high", score=18,
                category="composite_deception", evidence="SPF/DKIM/DMARC did not fully pass, Reply-To/Return-Path differed from From, and a shortened/action URL was present."
            ))

        if SENSITIVE_ACTION_PATTERNS["Government / Legal Fine Scam"].search(raw_context or ""):
            findings.append(DetectionFinding(
                id="email.government_fine_scam", title="Government/legal fine social-engineering language", severity="high", score=16,
                category="social_engineering", evidence="Message uses traffic-fine/government/legal-debt language such as DETRAN, multa, trânsito, CPF, or débito."
            ))
            for u in urls:
                if not _is_actionable_url(u):
                    continue
                d = registered_domain(u.normalized)
                if d and not d.endswith("gov.br"):
                    findings.append(DetectionFinding(
                        id="email.government_nonofficial_action", title="Government/legal fine action link uses non-official domain", severity="high", score=22,
                        category="claim_reality_mismatch", evidence=f"Government/fine-themed email sends the victim to non-official domain '{d}': {u.normalized}."
                    ))
                    break

        if SENSITIVE_ACTION_PATTERNS["Scam / Spam / Suspicious Marketing"].search(raw_context or "") and (_has_failed_auth(email) or _has_sender_mismatch(email) or _contains_shortener_url(urls)):
            findings.append(DetectionFinding(
                id="email.suspicious_spam_marketing", title="Suspicious spam/scam marketing pattern", severity="medium", score=14,
                category="spam_scam_delivery", evidence="Health/weight-loss/winner-style marketing language appears together with failed authentication, sender mismatch, or a shortened action link."
            ))

        if _has_failed_auth(email) and _has_sender_mismatch(email) and any(_is_actionable_url(u) for u in urls):
            findings.append(DetectionFinding(
                id="email.generic_scam_action", title="Failed authentication plus sender mismatch and action link", severity="medium", score=12,
                category="composite_deception", evidence="Message failed authentication, used reply/return-path mismatch, and included at least one clickable action URL."
            ))

        if any(f.id in {"email.ms_scl_high", "email.ms_bcl_high"} for f in findings) and (_has_failed_auth(email) or _has_sender_mismatch(email)):
            findings.append(DetectionFinding(
                id="email.high_ms_spam_signal", title="Mailbox filter signal supports suspicious classification", severity="medium", score=10,
                category="mailbox_filter_signal", evidence="Microsoft anti-spam headers were elevated together with authentication or sender mismatch evidence."
            ))

        # Intent-specific non-official action-link checks for broad corpus patterns.
        for intent_name, finding_id, title, score in [
            ("Cloud Document Phishing", "email.cloud_doc_nonbrand_action", "Cloud/document lure sends user to non-official action domain", 16),
            ("Delivery / Package Scam", "email.delivery_nonofficial_action", "Delivery/package lure sends user to non-official action domain", 14),
            ("Financial Fraud", "email.financial_or_bank_nonofficial_action", "Financial/banking lure sends user to unrelated action domain", 16),
        ]:
            if SENSITIVE_ACTION_PATTERNS[intent_name].search(raw_context or ""):
                for u in urls:
                    if not _is_actionable_url(u):
                        continue
                    d = registered_domain(u.normalized)
                    if d and email.from_domain and d != email.from_domain and not _is_marketing_redirector(d) and not _is_social_or_brand_support_domain(d):
                        findings.append(DetectionFinding(
                            id=finding_id, title=title, severity="medium", score=score,
                            category="claim_reality_mismatch", evidence=f"{intent_name} language is present and the action URL uses unrelated domain '{d}': {u.normalized}."
                        ))
                        break
        for mailto in sorted(set(MAILTO_RE.findall(email.html_body or ""))):
            addr = unquote(mailto).strip()
            mailto_domain = registered_domain(addr)
            if claimed_brands and mailto_domain and any(not brand_store.is_official_brand_domain(b, mailto_domain) for b in claimed_brands):
                findings.append(DetectionFinding(
                    id="email.mailto_nonbrand_collection", title="Brand email drives response to non-brand mailbox", severity="high", score=22,
                    category="response_redirection", evidence=f"Clickable action uses mailto:{addr}, which is not an official domain for claimed brand(s): {', '.join(claimed_brands)}."
                ))

    # Displayed-link deception findings
    for u in urls:
        if u.displayed_text and u.normalized:
            displayed_urls = extract_urls_from_text(u.displayed_text, source="displayed_text")
            for displayed in displayed_urls:
                d1 = registered_domain(displayed.normalized)
                d2 = registered_domain(u.normalized)
                if d1 and d2 and d1 != d2:
                    findings.append(DetectionFinding(
                        id="url.displayed_actual_mismatch", title="Displayed link domain differs from actual href", severity="high", score=20,
                        category="link_deception", evidence=f"Displayed text suggests '{d1}', but the actual link goes to '{d2}'."
                    ))

    # Claim-vs-reality check for primary clickable links. This is different from reputation: if an email claims a brand
    # but sends the victim to a non-brand, non-social, non-marketing action URL, that is direct deception evidence.
    if claimed_brands:
        for u in urls:
            if not _is_actionable_url(u):
                continue
            domain = registered_domain(u.normalized)
            if not domain or _is_marketing_redirector(domain) or _is_social_or_brand_support_domain(domain):
                continue
            for brand in claimed_brands:
                if not brand_store.official_domains(brand):
                    continue
                if not brand_store.is_official_brand_domain(brand, domain):
                    findings.append(DetectionFinding(
                        id="email.brand_nonbrand_action_url", title="Claimed brand uses non-brand action link", severity="high", score=20,
                        category="claim_reality_mismatch", evidence=f"Email claims/mentions '{brand}', but a clickable action URL goes to non-brand domain '{domain}': {u.normalized}."
                    ))
                    break

    scan_dir = settings.reports_dir / scan_id
    sandbox_dir = scan_dir / "screenshots"

    network_budget = 0
    sandbox_budget = 0

    for u in urls:
        if not u.normalized:
            continue
        url = u.normalized
        if u.source.startswith("html_img_src") and re.search(r"/(track|pixel|open|beacon|collect)/", urlparse(url).path, re.I):
            findings.append(DetectionFinding(
                id="email.remote_tracking_pixel", title="Remote tracking pixel detected", severity="medium", score=10,
                category="tracking_and_delivery", evidence=f"Hidden/remote image beacon detected: {url}."
            ))
        chain = []
        if enable_network and _should_enrich_url(u, network_budget):
            network_budget += 1
            try:
                chain = resolve_redirects(url)
            except Exception as exc:
                findings.append(DetectionFinding(
                    id="url.redirect_resolution_error", title="Redirect resolution failed", severity="low", score=0,
                    category="analysis_error", evidence=f"Redirect resolver error for {url}: {type(exc).__name__}: {exc}"
                ))
        redirect_chains[url] = chain
        initial_domain = registered_domain(url)
        final_url = chain[-1].url if chain else url
        final_domain = registered_domain(final_url) if final_url else None
        marketing_gateway = bool(initial_domain and _is_marketing_redirector(initial_domain))
        if _is_actionable_url(u) and initial_domain in SHORTENER_DOMAINS:
            findings.append(DetectionFinding(
                id="url.shortener_action", title="Action link uses URL shortener", severity="medium", score=10,
                category="link_obfuscation", evidence=f"Clickable/action URL uses shortener domain '{initial_domain}': {url}."
            ))
        if _is_actionable_url(u):
            tld = _url_tld(initial_domain)
            if tld in SUSPICIOUS_CAMPAIGN_TLDS and not marketing_gateway:
                findings.append(DetectionFinding(
                    id="url.suspicious_campaign_tld", title="Action URL uses high-risk campaign-style TLD", severity="medium", score=6,
                    category="url_structure", evidence=f"Action URL domain '{initial_domain}' uses TLD '.{tld}', often seen in disposable campaign infrastructure."
                ))
        if len(chain) > 2 and not marketing_gateway:
            findings.append(DetectionFinding(
                id="url.multi_redirect", title="Multiple redirects observed", severity="medium", score=8,
                category="evasion", evidence=f"URL produced {len(chain)} redirect/response hops."
            ))
        elif len(chain) > 2 and marketing_gateway:
            findings.append(DetectionFinding(
                id="url.marketing_redirect_chain", title="Marketing/tracking redirect chain observed", severity="info", score=0,
                category="tracking_and_delivery", evidence=f"URL used known marketing redirector '{initial_domain}' with {len(chain)} hops; not scored as phishing by itself."
            ))
        if final_url and final_domain and initial_domain != final_domain and not marketing_gateway and not _same_social_family(initial_domain, final_domain):
            findings.append(DetectionFinding(
                id="url.cross_domain_redirect", title="Cross-domain redirect", severity="medium", score=8,
                category="redirect_behavior", evidence=f"Initial domain '{initial_domain}' redirected or resolved to '{final_domain}'."
            ))

        if _is_actionable_url(u) and not marketing_gateway:
            lex_score, lex_features = lexical_score(url)
            if lex_score >= 35:
                findings.append(DetectionFinding(
                    id="url.lexical_suspicion", title="Suspicious URL structure", severity="low" if lex_score < 50 else "medium", score=min(8, lex_score // 8),
                    category="baseline_url_classifier", evidence=f"Lexical baseline score {lex_score}/100 with features {lex_features}."
                ))

        if enable_network and _should_enrich_url(u, network_budget):
            try:
                threat_intel[url] = enrich_url(url, settings.google_safe_browsing_api_key, include_network=True)
            except Exception as exc:
                threat_intel[url] = [ThreatIntelEvidence(source="Network Enrichment", verdict="error", details={"error": f"{type(exc).__name__}: {exc}"})]
            for ti in threat_intel[url]:
                if ti.verdict == "malicious":
                    findings.append(DetectionFinding(
                        id="ti.malicious_hit", title=f"Threat-intelligence hit from {ti.source}", severity="critical", score=25,
                        category="threat_intel", evidence=f"{ti.source} returned malicious verdict."
                    ))
        elif enable_network:
            threat_intel[url] = [ThreatIntelEvidence(source="Network Enrichment", verdict="unknown", details={"note": "Skipped by budget/resource filter to keep scan stable"})]
        else:
            threat_intel[url] = enrich_url(url, None, include_network=False)

        # Brand similarity against URL domain
        for brand in claimed_brands:
            similar, reason = brand_store.suspicious_brand_domain_similarity(brand, url)
            if similar and not brand_store.is_official_brand_domain(brand, url):
                findings.append(DetectionFinding(
                    id="brand.lookalike_domain", title="Lookalike brand domain detected", severity="high", score=18,
                    category="brand_impersonation", evidence=reason
                ))

        if enable_sandbox and _should_sandbox_url(u, sandbox_budget):
            sandbox_budget += 1
            try:
                sandbox_results = sandbox_visit(url, sandbox_dir / safe_filename(url), settings.sandbox_timeout_ms)
            except Exception as exc:
                sandbox_results = {"error": PageEvidence(url=url, error=f"Sandbox error: {type(exc).__name__}: {exc}")}
            for profile_name, ev in sandbox_results.items():
                key = f"{url}::{profile_name}"
                page_evidence[key] = ev
                findings.extend(_page_findings(ev, claimed_brands, brand_store))
        elif enable_sandbox:
            page_evidence[f"{url}::skipped"] = PageEvidence(url=url, error="Sandbox skipped by resource/budget filter")
        else:
            # Sandbox disabled: page behavior evidence unavailable, but keep scan stable.
            pass

    detected_intentions = sorted(_detect_intentions(raw_context, page_evidence))
    finding_ids = {f.id for f in findings}
    if "email.government_fine_scam" in finding_ids and "Government / Legal Fine Scam" not in detected_intentions:
        detected_intentions.append("Government / Legal Fine Scam")
    if "email.suspicious_spam_marketing" in finding_ids and "Scam / Spam / Suspicious Marketing" not in detected_intentions:
        detected_intentions.append("Scam / Spam / Suspicious Marketing")
    if any(f.id in {"url.displayed_actual_mismatch", "email.brand_sender_mismatch"} for f in findings) and not detected_intentions:
        detected_intentions.append("Brand Impersonation / Social Engineering")
    detected_intentions = sorted(set(detected_intentions))

    raw_score = min(100, sum(max(0, f.score) for f in findings))
    score = _contextual_score(raw_score, email, claimed_brands, detected_intentions, findings, urls, brand_store)
    verdict = _verdict(score)
    graph = _build_graph(email, urls, claimed_brands, page_evidence, findings)
    recommended_actions = _recommended_actions(verdict, urls, claimed_brands, detected_intentions)
    siem_queries = _siem_queries(urls, email)

    result = ScanResult(
        scan_id=scan_id,
        input_type=request.input_type,
        verdict=verdict,
        risk_score=score,
        detected_intentions=detected_intentions,
        claimed_brands=claimed_brands,
        email=email,
        urls=urls,
        redirect_chains=redirect_chains,
        page_evidence=page_evidence,
        threat_intel=threat_intel,
        findings=findings,
        graph=graph,
        recommended_actions=recommended_actions,
        siem_queries=siem_queries,
    )
    paths = write_reports(result, scan_dir)
    result.report_paths = {k: str(v) for k, v in paths.items()}
    # Re-write JSON after report_paths are set.
    write_reports(result, scan_dir)
    return result




def _from_display_name(from_header: str | None) -> str:
    if not from_header:
        return ""
    name, addr = parseaddr(from_header)
    # Keep the human-visible display name, not the email/domain. If no display name
    # exists, do not treat the mailbox provider as a claimed brand.
    return name or ""


def _extract_ms_antispam_scores(raw_email: str) -> tuple[int | None, int | None]:
    scl = None
    bcl = None
    m = re.search(r"\bSCL[:=]\s*(-?\d+)", raw_email or "", re.I)
    if m:
        try:
            scl = int(m.group(1))
        except ValueError:
            pass
    m = re.search(r"\bBCL[:=]\s*(\d+)", raw_email or "", re.I)
    if m:
        try:
            bcl = int(m.group(1))
        except ValueError:
            pass
    return scl, bcl


def _detect_hidden_tracking_images(html_text: str) -> list[str]:
    out: list[str] = []
    soup = BeautifulSoup(html_text or "", "lxml")
    for img in soup.find_all("img"):
        src = img.get("src") or ""
        w = (img.get("width") or "").strip().lower().replace("px", "")
        h = (img.get("height") or "").strip().lower().replace("px", "")
        style = (img.get("style") or "").lower()
        hidden = False
        if (w in {"0", "1"} and h in {"0", "1"}) or "visibility:hidden" in style or "display:none" in style or "width:0" in style or "height:0" in style:
            hidden = True
        if hidden and src:
            out.append(src)
    return out


def _contains_shortener_url(urls: list[URLCandidate]) -> bool:
    return any(registered_domain(u.normalized) in SHORTENER_DOMAINS for u in urls if u.normalized and _is_actionable_url(u))


def _has_failed_auth(email: EmailArtifact | None) -> bool:
    if not email:
        return False
    return any(getattr(email, n) in {"fail", "softfail", "permerror"} for n in ["spf", "dkim", "dmarc"])


def _has_sender_mismatch(email: EmailArtifact | None) -> bool:
    if not email:
        return False
    rp = registered_domain(email.return_path)
    return bool((email.reply_to_domain and email.from_domain and email.reply_to_domain != email.from_domain) or (rp and email.from_domain and rp != email.from_domain))


def _url_tld(domain: str | None) -> str | None:
    if not domain or "." not in domain:
        return None
    return domain.rsplit(".", 1)[-1].lower()

def _is_actionable_url(candidate: URLCandidate) -> bool:
    url = candidate.normalized or ""
    if not url.startswith(("http://", "https://")):
        return False
    if candidate.source.startswith(RESOURCE_SOURCES):
        return False
    if LOW_VALUE_URL_PATTERNS.search(url):
        return False
    return candidate.source in {"html_href", "email_text", "direct_url", "text"} or candidate.source.startswith("nested_param")


def _is_marketing_redirector(domain: str | None) -> bool:
    if not domain:
        return False
    return any(domain == d or domain.endswith("." + d) for d in MARKETING_REDIRECT_DOMAINS)


def _is_social_or_brand_support_domain(domain: str | None) -> bool:
    if not domain:
        return False
    return any(domain == d or domain.endswith("." + d) for d in SOCIAL_MEDIA_DOMAINS)


def _same_social_family(d1: str | None, d2: str | None) -> bool:
    if not d1 or not d2:
        return False
    return d1 in SOCIAL_MEDIA_DOMAINS and d2 in SOCIAL_MEDIA_DOMAINS


def _email_auth_all_pass(email: EmailArtifact | None) -> bool:
    if not email:
        return False
    return email.spf == "pass" and email.dkim == "pass" and email.dmarc == "pass"


def _has_strong_phishing_evidence(findings: list[DetectionFinding]) -> bool:
    return any(f.id in STRONG_PHISHING_FINDING_IDS and f.score > 0 for f in findings)


def _contextual_score(raw_score: int, email: EmailArtifact | None, brands: list[str], intentions: list[str], findings: list[DetectionFinding], urls: list[URLCandidate], brand_store: BrandProfileStore) -> int:
    # High scores require strong deception evidence, malicious TI, or sensitive collection.
    # Long marketing links, SendGrid redirects, pixels, fonts, and CDNs should not by themselves create a phishing verdict.
    strong = _has_strong_phishing_evidence(findings)
    finding_ids = {f.id for f in findings}
    intent_set = set(intentions)

    if email and _email_auth_all_pass(email) and not strong:
        return min(raw_score, 24)

    # Spam/scam marketing is suspicious, but avoid calling it high-confidence phishing unless
    # there is credential collection, financial fraud, malicious TI, or explicit brand/government impersonation.
    if intent_set and intent_set <= {"Scam / Spam / Suspicious Marketing"}:
        if not ({"ti.malicious_hit", "page.password_collection", "page.payment_collection", "page.brand_collection_mismatch", "email.brand_sender_mismatch", "email.government_nonofficial_action"} & finding_ids):
            return min(raw_score, 55)

    if not brands and not intentions and not strong:
        # If there are multiple authentication/sender-link anomalies, keep it suspicious rather than low.
        ids = {f.id for f in findings}
        if ({"email.reply_to_mismatch", "email.return_path_mismatch"} & ids and {"email.spf_fail", "email.dmarc_fail"} & ids and ("url.shortener_action" in ids or "email.generic_scam_action" in ids)):
            return max(min(raw_score, 55), 35)
        return min(raw_score, 29)
    if not strong and all(f.category in {"baseline_url_classifier", "redirect_behavior", "evasion", "tracking_and_delivery", "analysis_error"} for f in findings):
        return min(raw_score, 29)
    return raw_score


def _should_enrich_url(candidate: URLCandidate, current_count: int) -> bool:
    if current_count >= MAX_NETWORK_ENRICH_URLS:
        return False
    url = candidate.normalized or ""
    if candidate.source.startswith(RESOURCE_SOURCES):
        return False
    return _is_actionable_url(candidate)


def _should_sandbox_url(candidate: URLCandidate, current_count: int) -> bool:
    if current_count >= MAX_SANDBOX_URLS:
        return False
    if not _is_actionable_url(candidate):
        return False
    domain = registered_domain(candidate.normalized)
    if _is_marketing_redirector(domain):
        return False
    return True


def _visible_text_from_html(html_text: str) -> str:
    if not html_text:
        return ""
    soup = BeautifulSoup(html_text, "lxml")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    return soup.get_text(" ", strip=True)


def _page_findings(ev: PageEvidence, claimed_brands: list[str], brand_store: BrandProfileStore) -> list[DetectionFinding]:
    findings: list[DetectionFinding] = []
    if ev.error:
        return findings
    page_brands = ev.detected_brands
    all_brands = sorted(set(claimed_brands + page_brands))
    if ev.has_password_field:
        findings.append(DetectionFinding(
            id="page.password_collection", title="Page collects password-like input", severity="high", score=20,
            category="credential_harvesting", evidence=f"Password-like field detected on {ev.final_url or ev.url}."
        ))
    if ev.has_mfa_field:
        findings.append(DetectionFinding(
            id="page.mfa_collection", title="Page collects MFA/OTP-like input", severity="critical", score=25,
            category="mfa_harvesting", evidence=f"MFA/OTP-like field detected on {ev.final_url or ev.url}."
        ))
    if ev.has_payment_field:
        findings.append(DetectionFinding(
            id="page.payment_collection", title="Page collects payment data", severity="high", score=20,
            category="financial_fraud", evidence=f"Payment-like field detected on {ev.final_url or ev.url}."
        ))
    if ev.has_pii_field:
        findings.append(DetectionFinding(
            id="page.pii_collection", title="Page collects PII-like data", severity="high", score=18,
            category="pii_harvesting", evidence=f"PII-like field detected on {ev.final_url or ev.url}."
        ))
    for brand in all_brands:
        if not brand_store.is_official_brand_domain(brand, ev.final_url or ev.url) and (ev.has_password_field or ev.has_mfa_field or ev.has_payment_field or ev.has_pii_field):
            findings.append(DetectionFinding(
                id="page.brand_collection_mismatch", title="Brand shown with sensitive collection on non-brand domain", severity="critical", score=30,
                category="deception_proof", evidence=f"Page references '{brand}' and collects sensitive data, but final URL is not an official {brand} domain: {ev.final_url or ev.url}."
            ))
    if ev.external_post_targets:
        findings.append(DetectionFinding(
            id="page.external_form_post", title="Form submits to external domain", severity="high", score=18,
            category="data_exfiltration_behavior", evidence=f"External form action targets: {', '.join(ev.external_post_targets[:3])}."
        ))
    if any("DIFFERENTIAL_BEHAVIOR" in n for n in ev.network_observations):
        findings.append(DetectionFinding(
            id="sandbox.differential_behavior", title="Possible cloaking/differential behavior", severity="high", score=20,
            category="evasion", evidence="Different sandbox browser profiles produced different final URLs or DOM hashes."
        ))
    return findings


def _detect_intentions(text: str, page_evidence: dict[str, PageEvidence]) -> set[str]:
    detected: set[str] = set()
    for name, pattern in SENSITIVE_ACTION_PATTERNS.items():
        if pattern.search(text or ""):
            detected.add(name)
    for ev in page_evidence.values():
        if ev.has_password_field: detected.add("Credential Theft")
        if ev.has_mfa_field: detected.add("MFA Theft")
        if ev.has_payment_field: detected.add("Financial Fraud")
        if ev.has_pii_field: detected.add("PII Harvesting")
    return detected


def _verdict(score: int) -> str:
    if score >= 80:
        return "high_confidence_phishing"
    if score >= 60:
        return "likely_phishing"
    if score >= 30:
        return "suspicious"
    return "low"


def _build_graph(email: EmailArtifact | None, urls: list[URLCandidate], brands: list[str], pages: dict[str, PageEvidence], findings: list[DetectionFinding]) -> PhishGraph:
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    def add_node(node_id: str, label: str, type_: str, **props):
        nodes[node_id] = GraphNode(id=node_id, label=label, type=type_, properties=props)

    add_node("scan", "Scan", "case")
    if email:
        add_node("email", email.subject or "Email", "email", from_domain=email.from_domain, reply_to_domain=email.reply_to_domain)
        edges.append(GraphEdge(source="scan", target="email", relation="contains"))
        if email.from_domain:
            add_node(f"domain:{email.from_domain}", email.from_domain, "domain")
            edges.append(GraphEdge(source="email", target=f"domain:{email.from_domain}", relation="sent_from"))
    for brand in brands:
        add_node(f"brand:{brand}", brand, "brand")
        edges.append(GraphEdge(source="scan", target=f"brand:{brand}", relation="claims_or_references"))
    for u in urls:
        if not u.normalized: continue
        add_node(f"url:{u.normalized}", u.normalized, "url", source=u.source, displayed_text=u.displayed_text)
        edges.append(GraphEdge(source="email" if email else "scan", target=f"url:{u.normalized}", relation="contains_url"))
        rd = registered_domain(u.normalized)
        if rd:
            add_node(f"domain:{rd}", rd, "domain")
            edges.append(GraphEdge(source=f"url:{u.normalized}", target=f"domain:{rd}", relation="resolves_to_domain"))
    for key, ev in pages.items():
        page_id = f"page:{key}"
        add_node(page_id, ev.title or ev.final_url or ev.url, "page", final_url=ev.final_url, dom_hash=ev.dom_hash)
        edges.append(GraphEdge(source="scan", target=page_id, relation="observed_page"))
        for brand in ev.detected_brands:
            add_node(f"brand:{brand}", brand, "brand")
            edges.append(GraphEdge(source=page_id, target=f"brand:{brand}", relation="displays_brand"))
        if ev.has_password_field:
            add_node("artifact:password", "Password field", "sensitive_collection")
            edges.append(GraphEdge(source=page_id, target="artifact:password", relation="collects"))
    for idx, f in enumerate(findings):
        node_id = f"finding:{idx}:{f.id}"
        add_node(node_id, f.title, "finding", severity=f.severity, score=f.score, category=f.category)
        edges.append(GraphEdge(source="scan", target=node_id, relation="has_finding"))
    return PhishGraph(nodes=list(nodes.values()), edges=edges)


def _recommended_actions(verdict: str, urls: list[URLCandidate], brands: list[str], intentions: list[str]) -> list[str]:
    domains = sorted({registered_domain(u.normalized) for u in urls if u.normalized and registered_domain(u.normalized)})
    actions = []
    if verdict in {"likely_phishing", "high_confidence_phishing"}:
        actions.extend([
            "Quarantine the original email and similar messages.",
            "Block extracted URLs/domains at email gateway, proxy, DNS, or EDR where appropriate.",
            "Search mail logs for the same sender, subject, URLs, and recipient population.",
            "Search DNS/proxy logs for users who accessed the extracted domains.",
            "If credential theft is suspected, force password reset and revoke active sessions for impacted users.",
        ])
    else:
        actions.extend([
            "Review findings manually before taking blocking action.",
            "Submit suspicious URLs to sandbox/reputation tools if network enrichment was disabled.",
        ])
    if domains:
        actions.append("Extracted domains: " + ", ".join(domains[:20]))
    if brands:
        actions.append("Claimed/referenced brands: " + ", ".join(brands))
    if intentions:
        actions.append("Detected attacker intention(s): " + ", ".join(intentions))
    return actions


def _siem_queries(urls: list[URLCandidate], email: EmailArtifact | None) -> dict[str, str]:
    domains = sorted({registered_domain(u.normalized) for u in urls if u.normalized and registered_domain(u.normalized)})
    url_terms = sorted({u.normalized for u in urls if u.normalized})
    domain_filter_spl = " OR ".join([f'domain="{d}"' for d in domains]) or 'domain="example.com"'
    url_filter_kql = ", ".join([f'"{u}"' for u in url_terms[:20]]) or '"https://example.com"'
    sender = email.from_email if email and email.from_email else "sender@example.com"
    return {
        "splunk": f'''index=email OR index=proxy OR index=dns ({domain_filter_spl})\n| stats count min(_time) as firstSeen max(_time) as lastSeen values(user) as users values(url) as urls by src_ip domain''',
        "sentinel_kql": f'''let SuspiciousUrls = dynamic([{url_filter_kql}]);\nEmailUrlInfo\n| where Url in~ (SuspiciousUrls) or Url has_any ({', '.join([repr(d) for d in domains])})\n| join kind=leftouter EmailEvents on NetworkMessageId\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, Url, NetworkMessageId''',
        "gmail_search": f'''from:({sender}) OR ({' OR '.join(domains) if domains else 'example.com'})'''
    }


def safe_filename(url: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", url)[:100]
