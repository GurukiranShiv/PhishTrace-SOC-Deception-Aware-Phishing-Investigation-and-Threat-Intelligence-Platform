from __future__ import annotations
from typing import Any, Literal
from pydantic import BaseModel, Field


class URLCandidate(BaseModel):
    raw: str
    normalized: str | None = None
    defanged: bool = False
    source: str = "unknown"
    displayed_text: str | None = None
    decoded_from: str | None = None


class EmailArtifact(BaseModel):
    subject: str | None = None
    from_header: str | None = None
    from_email: str | None = None
    from_domain: str | None = None
    reply_to: str | None = None
    reply_to_domain: str | None = None
    return_path: str | None = None
    authentication_results: str | None = None
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    received_count: int = 0
    text_body: str = ""
    html_body: str = ""
    attachment_names: list[str] = Field(default_factory=list)
    urls: list[URLCandidate] = Field(default_factory=list)


class FormField(BaseModel):
    name: str | None = None
    field_type: str | None = None
    placeholder: str | None = None
    autocomplete: str | None = None


class FormEvidence(BaseModel):
    action: str | None = None
    method: str | None = None
    fields: list[FormField] = Field(default_factory=list)
    collects_password: bool = False
    collects_mfa: bool = False
    collects_payment: bool = False
    collects_pii: bool = False


class PageEvidence(BaseModel):
    url: str
    final_url: str | None = None
    title: str | None = None
    text_sample: str | None = None
    detected_brands: list[str] = Field(default_factory=list)
    forms: list[FormEvidence] = Field(default_factory=list)
    has_password_field: bool = False
    has_payment_field: bool = False
    has_mfa_field: bool = False
    has_pii_field: bool = False
    external_post_targets: list[str] = Field(default_factory=list)
    dom_hash: str | None = None
    screenshot_path: str | None = None
    network_observations: list[str] = Field(default_factory=list)
    error: str | None = None


class RedirectHop(BaseModel):
    url: str
    status_code: int | None = None
    location: str | None = None


class ThreatIntelEvidence(BaseModel):
    source: str
    verdict: Literal["malicious", "suspicious", "clean", "unknown", "error"] = "unknown"
    details: dict[str, Any] = Field(default_factory=dict)


class DetectionFinding(BaseModel):
    id: str
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    score: int
    evidence: str
    category: str


class GraphNode(BaseModel):
    id: str
    label: str
    type: str
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relation: str
    properties: dict[str, Any] = Field(default_factory=dict)


class PhishGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class ScanRequest(BaseModel):
    input_type: Literal["email", "url", "text"]
    content: str
    enable_sandbox: bool | None = None
    enable_network_enrichment: bool | None = None


class ScanResult(BaseModel):
    scan_id: str
    input_type: str
    verdict: Literal["low", "suspicious", "likely_phishing", "high_confidence_phishing"]
    risk_score: int
    detected_intentions: list[str] = Field(default_factory=list)
    claimed_brands: list[str] = Field(default_factory=list)
    email: EmailArtifact | None = None
    urls: list[URLCandidate] = Field(default_factory=list)
    redirect_chains: dict[str, list[RedirectHop]] = Field(default_factory=dict)
    page_evidence: dict[str, PageEvidence] = Field(default_factory=dict)
    threat_intel: dict[str, list[ThreatIntelEvidence]] = Field(default_factory=dict)
    findings: list[DetectionFinding] = Field(default_factory=list)
    graph: PhishGraph = Field(default_factory=PhishGraph)
    recommended_actions: list[str] = Field(default_factory=list)
    siem_queries: dict[str, str] = Field(default_factory=dict)
    report_paths: dict[str, str] = Field(default_factory=dict)
