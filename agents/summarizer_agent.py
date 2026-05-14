"""SummarizerAgent implementation."""

from agents.base import BaseAgent
from prompts.summarizer_prompt import SUMMARIZER_SYSTEM_PROMPT, build_summarizer_user_message
from schema import AffectedProduct, AttackVector, RawFindings, Severity, StructuredSummary


class SummarizerAgent(BaseAgent):
    """Extract structured fields from RawFindings."""

    @property
    def name(self) -> str:
        """Return the agent display name."""
        return "SummarizerAgent"

    def run(self, input_data: object) -> StructuredSummary:
        """
        Run the summarizer stage.

        Args:
            input_data: RawFindings produced by SearchAgent.

        Returns:
            StructuredSummary with validated vulnerability fields.
        """
        raw_findings = input_data if isinstance(input_data, RawFindings) else RawFindings(query=str(input_data))
        self.log("Extracting structured vulnerability fields.")
        try:
            response = self.client.messages.create(
                model=self.model,
                system=SUMMARIZER_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": build_summarizer_user_message(raw_findings)}],
                max_tokens=2048,
                temperature=0,
            )
            return StructuredSummary.model_validate(self.parse_json_response(response))
        except Exception as exc:
            self.log(f"Claude summarization failed: {exc}. Using deterministic fallback.")
            return self._fallback_summary(raw_findings)

    def _fallback_summary(self, raw_findings: RawFindings) -> StructuredSummary:
        """Build a conservative StructuredSummary from NVD data and source snippets."""
        nvd = raw_findings.nvd_entry
        cve_id = nvd.cve_id if nvd else raw_findings.query
        vector = nvd.vector_string if nvd else None
        products = [_product_from_cpe(cpe) for cpe in (nvd.cpe_affected if nvd else [])]
        patch_urls = [
            url
            for url in (nvd.references if nvd else [])
            if any(token in url.lower() for token in ["patch", "security", "advisory", "release", "update"])
        ]
        return StructuredSummary(
            cve_id=cve_id,
            title=_fallback_title(cve_id, nvd.description if nvd else raw_findings.query),
            description=nvd.description if nvd else f"Insufficient structured data was found for {raw_findings.query}.",
            cvss_score=nvd.cvss_score if nvd else None,
            severity=nvd.severity if nvd else Severity.UNKNOWN,
            attack_vector=_attack_vector_from_vector(vector),
            requires_authentication=_requires_authentication(vector),
            requires_user_interaction=_requires_user_interaction(vector),
            confidentiality_impact=_impact_from_vector(vector, "C"),
            integrity_impact=_impact_from_vector(vector, "I"),
            availability_impact=_impact_from_vector(vector, "A"),
            affected_products=products,
            published_date=nvd.published_date if nvd else None,
            patch_available=bool(patch_urls),
            patch_urls=patch_urls,
            cwe_ids=nvd.weaknesses if nvd else [],
            known_exploited=False,
            summarizer_confidence=0.75 if nvd else 0.35,
            notes=None if nvd else "No NVD entry was available in raw findings.",
        )


def _fallback_title(cve_id: str, description: str) -> str:
    """Create a short title from the CVE ID and description."""
    first_sentence = description.split(".")[0].strip()
    if first_sentence:
        return f"{cve_id}: {first_sentence[:90]}"
    return f"{cve_id}: Vulnerability summary"


def _attack_vector_from_vector(vector: str | None) -> AttackVector:
    """Infer attack vector from a CVSS vector string."""
    if not vector:
        return AttackVector.UNKNOWN
    if "AV:N" in vector:
        return AttackVector.NETWORK
    if "AV:A" in vector:
        return AttackVector.ADJACENT
    if "AV:L" in vector:
        return AttackVector.LOCAL
    if "AV:P" in vector:
        return AttackVector.PHYSICAL
    return AttackVector.UNKNOWN


def _requires_authentication(vector: str | None) -> bool:
    """Infer whether privileges are required from a CVSS vector string."""
    if not vector:
        return False
    return "PR:L" in vector or "PR:H" in vector or "Au:S" in vector or "Au:M" in vector


def _requires_user_interaction(vector: str | None) -> bool:
    """Infer whether user interaction is required from a CVSS vector string."""
    if not vector:
        return False
    return "UI:R" in vector


def _impact_from_vector(vector: str | None, metric: str) -> str | None:
    """Infer impact level from a CVSS vector string."""
    if not vector:
        return None
    if f"{metric}:H" in vector:
        return "high"
    if f"{metric}:L" in vector:
        return "low"
    if f"{metric}:N" in vector:
        return "none"
    return None


def _product_from_cpe(cpe: str) -> AffectedProduct:
    """Convert a CPE string into an approximate AffectedProduct."""
    parts = cpe.split(":")
    vendor = parts[3] if len(parts) > 3 and parts[3] != "*" else None
    product = parts[4] if len(parts) > 4 and parts[4] != "*" else cpe
    version = parts[5] if len(parts) > 5 and parts[5] != "*" else "unknown"
    return AffectedProduct(vendor=vendor, product=product, versions_affected=[version])
