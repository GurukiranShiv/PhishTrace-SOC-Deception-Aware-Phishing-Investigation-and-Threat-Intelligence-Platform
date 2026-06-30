from __future__ import annotations
import re
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from phishintent.core.schemas import PageEvidence, FormEvidence, FormField
from phishintent.analyzers.brand import BrandProfileStore
from phishintent.utils.text import compact, sha256_short, strip_html
from phishintent.utils.domain import registered_domain

PASSWORD_RE = re.compile(r"password|passwd|passcode|pwd", re.I)
MFA_RE = re.compile(r"mfa|otp|2fa|verification code|security code|authenticator|one[- ]?time", re.I)
PAYMENT_RE = re.compile(r"card|ccnum|credit|cvv|cvc|expiry|expir|billing|iban|routing|account number", re.I)
PII_RE = re.compile(r"ssn|social security|dob|birth|passport|driver|address|tax|national id", re.I)


def analyze_html(url: str, html: str, brand_store: BrandProfileStore | None = None) -> PageEvidence:
    brand_store = brand_store or BrandProfileStore()
    soup = BeautifulSoup(html or "", "lxml")
    title = soup.title.get_text(" ", strip=True) if soup.title else None
    text = strip_html(html)
    detected_brands = brand_store.detect_claimed_brands(" ".join([title or "", text[:5000]]))

    forms: list[FormEvidence] = []
    external_targets: list[str] = []
    base_domain = registered_domain(url)

    for form in soup.find_all("form"):
        action = form.get("action")
        action_abs = urljoin(url, action) if action else url
        method = (form.get("method") or "GET").upper()
        fields: list[FormField] = []
        concat = " "
        for inp in form.find_all(["input", "textarea", "select"]):
            field = FormField(
                name=inp.get("name"),
                field_type=inp.get("type") or inp.name,
                placeholder=inp.get("placeholder"),
                autocomplete=inp.get("autocomplete"),
            )
            fields.append(field)
            concat += " ".join([field.name or "", field.field_type or "", field.placeholder or "", field.autocomplete or ""]) + " "
        form_ev = FormEvidence(
            action=action_abs,
            method=method,
            fields=fields,
            collects_password=bool(PASSWORD_RE.search(concat)),
            collects_mfa=bool(MFA_RE.search(concat)),
            collects_payment=bool(PAYMENT_RE.search(concat)),
            collects_pii=bool(PII_RE.search(concat)),
        )
        forms.append(form_ev)
        action_domain = registered_domain(action_abs)
        if action_domain and base_domain and action_domain != base_domain:
            external_targets.append(action_abs)

    # Some phishing pages build forms with JavaScript without a form tag.
    all_inputs = " ".join(
        " ".join(filter(None, [tag.get("name"), tag.get("type"), tag.get("placeholder"), tag.get("autocomplete")]))
        for tag in soup.find_all(["input", "textarea", "select"])
    )

    return PageEvidence(
        url=url,
        final_url=url,
        title=title,
        text_sample=compact(text, 1000),
        detected_brands=detected_brands,
        forms=forms,
        has_password_field=any(f.collects_password for f in forms) or bool(PASSWORD_RE.search(all_inputs)),
        has_payment_field=any(f.collects_payment for f in forms) or bool(PAYMENT_RE.search(all_inputs)),
        has_mfa_field=any(f.collects_mfa for f in forms) or bool(MFA_RE.search(all_inputs)),
        has_pii_field=any(f.collects_pii for f in forms) or bool(PII_RE.search(all_inputs)),
        external_post_targets=external_targets,
        dom_hash=sha256_short(str(soup), 20),
    )
