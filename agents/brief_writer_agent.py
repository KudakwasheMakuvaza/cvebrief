"""BriefWriterAgent implementation."""

from datetime import datetime, timezone

from agents.base import BaseAgent
from prompts.brief_writer_prompt import BRIEF_WRITER_SYSTEM_PROMPT, build_brief_writer_user_message
from schema import CrossRefData, FinalBrief, PriorityLevel, Severity, StructuredSummary


class BriefWriterAgent(BaseAgent):
    """Write the final CVE intelligence brief."""

    @property
    def name(self) -> str:
        """Return the agent display name."""
        return "BriefWriterAgent"

    def run(self, input_data: object) -> FinalBrief:
        """
        Run the final brief writer stage.

        Args:
            input_data: Tuple of StructuredSummary and CrossRefData.

        Returns:
            FinalBrief containing the final markdown-ready intelligence brief.
        """
        summary, crossref = input_data
        self.log(f"Writing final brief for {summary.cve_id}.")
        try:
            response = self.client.messages.create(
                model=self.model,
                system=BRIEF_WRITER_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": build_brief_writer_user_message(summary, crossref)}],
                max_tokens=4096,
                temperature=0,
            )
            data = self.parse_json_response(response)
            data["model_used"] = data.get("model_used") or self.model
            return FinalBrief.model_validate(data)
        except Exception as exc:
            self.log(f"Claude brief writing failed: {exc}. Using deterministic fallback.")
            return self._fallback_brief(summary, crossref)

    def _fallback_brief(self, summary: StructuredSummary, crossref: CrossRefData) -> FinalBrief:
        """Build a deterministic FinalBrief from structured pipeline data."""
        priority = _priority_from_data(summary, crossref)
        exploit_available = bool(crossref.exploit_references)
        return FinalBrief(
            cve_id=summary.cve_id,
            title=summary.title,
            executive_summary=(
                f"{summary.cve_id} is rated {summary.severity.value} with CVSS "
                f"{summary.cvss_score if summary.cvss_score is not None else 'unknown'}. "
                f"{summary.description} Patch status is "
                f"{'available' if summary.patch_available else 'not confirmed'}."
            ),
            technical_summary=(
                f"Attack vector: {summary.attack_vector.value}. "
                f"Authentication required: {summary.requires_authentication}. "
                f"User interaction required: {summary.requires_user_interaction}. "
                f"Known exploit references found: {len(crossref.exploit_references)}. "
                f"Cross-reference confidence: {crossref.crossref_confidence:.0%}."
            ),
            priority=priority,
            priority_rationale=_priority_rationale(summary, crossref, priority),
            immediate_actions=_immediate_actions(summary),
            detection_guidance=_detection_guidance(summary, crossref),
            affected_products_markdown=_affected_products_markdown(summary),
            cvss_score=summary.cvss_score,
            severity=summary.severity,
            patch_available=summary.patch_available,
            patch_urls=summary.patch_urls,
            exploit_available=exploit_available,
            related_cves_markdown=_related_cves_markdown(crossref),
            references_markdown=_references_markdown(summary, crossref),
            generated_at=datetime.now(timezone.utc).isoformat(),
            model_used=self.model,
        )


def _priority_from_data(summary: StructuredSummary, crossref: CrossRefData) -> PriorityLevel:
    """Choose a priority level from severity, exploitability, and patch status."""
    score = summary.cvss_score or 0.0
    if score >= 9.0 and summary.attack_vector.value == "network" and not summary.requires_authentication:
        if crossref.actively_exploited_in_wild or crossref.exploit_references:
            return PriorityLevel.PATCH_NOW
    if score >= 7.0 and summary.patch_available:
        return PriorityLevel.PATCH_THIS_WEEK
    if score >= 4.0:
        return PriorityLevel.PATCH_THIS_MONTH
    if summary.severity in {Severity.LOW, Severity.UNKNOWN}:
        return PriorityLevel.MONITOR
    return PriorityLevel.INFORMATIONAL


def _priority_rationale(summary: StructuredSummary, crossref: CrossRefData, priority: PriorityLevel) -> str:
    """Explain why a priority was selected."""
    signals = [
        f"severity {summary.severity.value}",
        f"CVSS {summary.cvss_score if summary.cvss_score is not None else 'unknown'}",
        f"attack vector {summary.attack_vector.value}",
        f"exploit references {len(crossref.exploit_references)}",
    ]
    if crossref.actively_exploited_in_wild:
        signals.append("active exploitation indicated")
    return f"Priority {priority.value} is based on " + ", ".join(signals) + "."


def _immediate_actions(summary: StructuredSummary) -> list[str]:
    """Build immediate action recommendations."""
    actions = []
    if summary.patch_available:
        actions.append("Apply the vendor patch or upgrade to a fixed version.")
    else:
        actions.append("Identify exposed assets and monitor vendor advisories for a patch.")
    actions.append("Inventory systems that match the affected product and version data.")
    actions.append("Review logs and alerts for exploitation indicators related to this vulnerability.")
    if summary.patch_urls:
        actions.append("Review the referenced vendor patch URLs before change rollout.")
    return actions


def _detection_guidance(summary: StructuredSummary, crossref: CrossRefData) -> str:
    """Build detection guidance for logs and network traffic."""
    guidance = (
        f"Search application, authentication, web, and network logs for errors or payloads associated with "
        f"{summary.cve_id}. Prioritize internet-facing systems and any products listed in affected products."
    )
    if crossref.threat_intel_snippets:
        guidance += " Review cross-reference snippets for specific indicators and payload patterns."
    return guidance


def _affected_products_markdown(summary: StructuredSummary) -> str:
    """Render affected products as a markdown table."""
    rows = ["| Vendor | Product | Affected Versions | Fixed In |", "|---|---|---|---|"]
    if not summary.affected_products:
        rows.append("| Unknown | Unknown | Unknown | Unknown |")
    for product in summary.affected_products:
        rows.append(
            "| "
            f"{product.vendor or 'Unknown'} | {product.product} | "
            f"{', '.join(product.versions_affected) or 'Unknown'} | "
            f"{', '.join(product.versions_fixed) or 'Unknown'} |"
        )
    return "\n".join(rows)


def _related_cves_markdown(crossref: CrossRefData) -> str:
    """Render related CVEs as markdown."""
    if not crossref.related_cves:
        return "No related CVEs identified."
    rows = ["| CVE | Relationship | Severity | Description |", "|---|---|---|---|"]
    for related in crossref.related_cves:
        rows.append(f"| {related.cve_id} | {related.relationship} | {related.severity.value} | {related.brief_description} |")
    return "\n".join(rows)


def _references_markdown(summary: StructuredSummary, crossref: CrossRefData) -> str:
    """Render references as a markdown list."""
    urls = list(summary.patch_urls)
    urls.extend(item.url for item in crossref.exploit_references)
    if not urls:
        return "- No references available."
    return "\n".join(f"- {url}" for url in dict.fromkeys(urls))
