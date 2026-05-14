"""Typed models for the cvebrief multi-agent pipeline."""

from enum import Enum

from pydantic import BaseModel, Field


class CVSSVersion(str, Enum):
    """Supported CVSS versions."""

    V2 = "2.0"
    V3 = "3.0"
    V31 = "3.1"
    V4 = "4.0"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    """Severity labels used across NVD and generated briefs."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class PipelineState(BaseModel):
    """
    Shared state object maintained by the orchestrator.

    Each stage enriches this object with a validated model.
    """

    query: str
    normalized_cve_id: str | None = None
    raw_findings: "RawFindings | None" = None
    structured_summary: "StructuredSummary | None" = None
    crossref_data: "CrossRefData | None" = None
    final_brief: "FinalBrief | None" = None
    pipeline_log: list[str] = Field(default_factory=list)


class WebSource(BaseModel):
    """A single source document fetched from the web."""

    url: str
    title: str | None = None
    snippet: str
    fetched_at: str


class NVDEntry(BaseModel):
    """Parsed NVD API response for a single CVE."""

    cve_id: str
    description: str
    cvss_version: CVSSVersion
    cvss_score: float | None = None
    severity: Severity
    vector_string: str | None = None
    published_date: str | None = None
    last_modified: str | None = None
    references: list[str] = Field(default_factory=list)
    cpe_affected: list[str] = Field(default_factory=list)
    weaknesses: list[str] = Field(default_factory=list)


class RawFindings(BaseModel):
    """
    Output of SearchAgent.

    Contains unprocessed source material for the SummarizerAgent.
    """

    query: str
    nvd_entry: NVDEntry | None = None
    web_sources: list[WebSource] = Field(default_factory=list)
    search_queries_used: list[str] = Field(default_factory=list)
    search_errors: list[str] = Field(default_factory=list)
    total_sources: int = 0


class AffectedProduct(BaseModel):
    """One affected product and version range."""

    vendor: str | None = None
    product: str
    versions_affected: list[str] = Field(default_factory=list)
    versions_fixed: list[str] = Field(default_factory=list)


class AttackVector(str, Enum):
    """CVSS-style attack vector values."""

    NETWORK = "network"
    ADJACENT = "adjacent"
    LOCAL = "local"
    PHYSICAL = "physical"
    UNKNOWN = "unknown"


class StructuredSummary(BaseModel):
    """
    Canonical structured summary produced from raw findings.

    This model feeds the cross-reference and brief writer stages.
    """

    cve_id: str
    title: str = Field(..., description="Short human-readable title for the vulnerability")
    description: str = Field(..., description="Plain English description, 2-4 sentences")
    cvss_score: float | None = None
    severity: Severity
    attack_vector: AttackVector
    requires_authentication: bool
    requires_user_interaction: bool
    confidentiality_impact: str | None = None
    integrity_impact: str | None = None
    availability_impact: str | None = None
    affected_products: list[AffectedProduct] = Field(default_factory=list)
    published_date: str | None = None
    patch_available: bool
    patch_urls: list[str] = Field(default_factory=list)
    cwe_ids: list[str] = Field(default_factory=list)
    known_exploited: bool = False
    summarizer_confidence: float = Field(..., ge=0.0, le=1.0)
    notes: str | None = Field(None, description="Anything ambiguous the summarizer could not resolve")


class ExploitReference(BaseModel):
    """A public exploit or proof-of-concept reference."""

    source: str = Field(..., description="e.g. ExploitDB, GitHub, Packet Storm")
    url: str
    description: str
    exploit_type: str | None = None
    published_date: str | None = None


class RelatedCVE(BaseModel):
    """A CVE related to the primary vulnerability."""

    cve_id: str
    relationship: str = Field(..., description="e.g. same library, same vendor, prerequisite, variant")
    severity: Severity
    brief_description: str


class CrossRefData(BaseModel):
    """Output of CrossRefAgent."""

    cve_id: str
    exploit_references: list[ExploitReference] = Field(default_factory=list)
    related_cves: list[RelatedCVE] = Field(default_factory=list)
    threat_intel_snippets: list[str] = Field(default_factory=list)
    actively_exploited_in_wild: bool = False
    ransomware_associated: bool = False
    nation_state_associated: bool = False
    affected_sector_tags: list[str] = Field(default_factory=list)
    crossref_confidence: float = Field(..., ge=0.0, le=1.0)


class PriorityLevel(str, Enum):
    """Remediation priority levels."""

    PATCH_NOW = "patch_now"
    PATCH_THIS_WEEK = "patch_this_week"
    PATCH_THIS_MONTH = "patch_this_month"
    MONITOR = "monitor"
    INFORMATIONAL = "informational"


class FinalBrief(BaseModel):
    """Output of BriefWriterAgent and the final deliverable."""

    cve_id: str
    title: str
    executive_summary: str = Field(..., description="3-5 sentences for a non-technical manager")
    technical_summary: str = Field(..., description="5-10 sentences for a security engineer")
    priority: PriorityLevel
    priority_rationale: str
    immediate_actions: list[str] = Field(..., description="Ordered list of concrete steps to take right now")
    detection_guidance: str = Field(..., description="How to detect exploitation attempts in logs or network traffic")
    affected_products_markdown: str
    cvss_score: float | None = None
    severity: Severity
    patch_available: bool
    patch_urls: list[str]
    exploit_available: bool
    related_cves_markdown: str
    references_markdown: str
    generated_at: str
    model_used: str
    pipeline_version: str = "1.0.0"


def severity_rank(severity: Severity) -> int:
    """Return an integer rank for severity comparisons."""
    ranks = {
        Severity.NONE: 0,
        Severity.UNKNOWN: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    return ranks[severity]


PipelineState.model_rebuild()
