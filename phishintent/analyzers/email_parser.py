from __future__ import annotations
import re
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from phishintent.core.schemas import EmailArtifact
from phishintent.analyzers.url_tools import extract_urls_from_text, extract_urls_from_html, extract_nested_urls, dedupe_candidates
from phishintent.utils.domain import registered_domain

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def _extract_email_address(header_value: str | None) -> str | None:
    """Return an address even when the header is malformed, e.g. name ,_<user@example.com>."""
    if not header_value:
        return None
    _name, parsed = parseaddr(header_value or "")
    if parsed and "@" in parsed:
        return parsed.strip().strip("<>")
    match = EMAIL_RE.search(header_value)
    return match.group(0) if match else None


def _decode_part_payload(part) -> str:
    try:
        payload = part.get_content()
        if isinstance(payload, str):
            return payload
    except Exception:
        pass
    try:
        payload = part.get_payload(decode=True)
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="ignore") if payload else ""
    except Exception:
        return ""


def parse_auth_results(auth: str | None) -> dict[str, str | None]:
    results = {"spf": None, "dkim": None, "dmarc": None}
    if not auth:
        return results
    for name, verdict in AUTH_RE.findall(auth):
        results[name.lower()] = verdict.lower()
    return results


def parse_email(raw_email: str | bytes) -> EmailArtifact:
    if isinstance(raw_email, bytes):
        msg = BytesParser(policy=policy.default).parsebytes(raw_email)
    else:
        try:
            msg = Parser(policy=policy.default).parsestr(raw_email)
        except Exception:
            msg = Parser().parsestr(raw_email)

    from_header = msg.get("From")
    from_name, _parsed_from_email = parseaddr(from_header or "")
    from_email = _extract_email_address(from_header)
    reply_to = msg.get("Reply-To")
    reply_email = _extract_email_address(reply_to)
    return_path = msg.get("Return-Path")
    auth = msg.get("Authentication-Results") or msg.get("ARC-Authentication-Results")
    auth_parts = parse_auth_results(auth)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = part.get_content_disposition()
            filename = part.get_filename()
            if filename:
                attachments.append(filename)
            if disposition == "attachment":
                continue
            if content_type == "text/plain":
                text_parts.append(_decode_part_payload(part))
            elif content_type == "text/html":
                html_parts.append(_decode_part_payload(part))
    else:
        ctype = msg.get_content_type()
        if ctype == "text/html":
            html_parts.append(_decode_part_payload(msg))
        else:
            text_parts.append(_decode_part_payload(msg))

    text_body = "\n".join(text_parts)
    html_body = "\n".join(html_parts)
    urls = []
    urls.extend(extract_urls_from_text(text_body, source="email_text"))
    urls.extend(extract_urls_from_html(html_body))
    for candidate in list(urls):
        if candidate.normalized:
            urls.extend(extract_nested_urls(candidate.normalized))
    urls = dedupe_candidates(urls)

    return EmailArtifact(
        subject=msg.get("Subject"),
        from_header=from_header,
        from_email=from_email or None,
        from_domain=registered_domain(from_email),
        reply_to=reply_to,
        reply_to_domain=registered_domain(reply_email),
        return_path=return_path,
        authentication_results=auth,
        spf=auth_parts["spf"],
        dkim=auth_parts["dkim"],
        dmarc=auth_parts["dmarc"],
        received_count=len(msg.get_all("Received", [])),
        text_body=text_body,
        html_body=html_body,
        attachment_names=attachments,
        urls=urls,
    )
