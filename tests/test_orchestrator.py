"""Tests for orchestrator pipeline coordination."""

from unittest.mock import MagicMock, patch

from orchestrator import Orchestrator
from schema import (
    AttackVector,
    CrossRefData,
    FinalBrief,
    PriorityLevel,
    RawFindings,
    Severity,
    StructuredSummary,
)


def make_summary() -> StructuredSummary:
    """Build a valid StructuredSummary for orchestrator tests."""
    return StructuredSummary(
        cve_id="CVE-2021-44228",
        title="Log4Shell",
        description="Remote code execution in Apache Log4j.",
        cvss_score=10.0,
        severity=Severity.CRITICAL,
        attack_vector=AttackVector.NETWORK,
        requires_authentication=False,
        requires_user_interaction=False,
        patch_available=True,
        patch_urls=["https://logging.apache.org/log4j/2.x/security.html"],
        summarizer_confidence=0.95,
    )


def make_brief() -> FinalBrief:
    """Build a valid FinalBrief for orchestrator tests."""
    return FinalBrief(
        cve_id="CVE-2021-44228",
        title="Log4Shell",
        executive_summary="Apache Log4j remote code execution requires immediate patching.",
        technical_summary="Attackers can trigger JNDI lookups through logged input.",
        priority=PriorityLevel.PATCH_NOW,
        priority_rationale="Critical severity and network exploitation.",
        immediate_actions=["Upgrade Log4j to a fixed version."],
        detection_guidance="Search logs for jndi payloads.",
        affected_products_markdown="| Vendor | Product | Affected Versions | Fixed In |\n|---|---|---|---|",
        cvss_score=10.0,
        severity=Severity.CRITICAL,
        patch_available=True,
        patch_urls=["https://logging.apache.org/log4j/2.x/security.html"],
        exploit_available=True,
        related_cves_markdown="No related CVEs identified.",
        references_markdown="- https://logging.apache.org/log4j/2.x/security.html",
        generated_at="2026-05-14T00:00:00Z",
        model_used="test-model",
    )


def test_pipeline_completes_with_mocked_agents():
    """The orchestrator passes typed outputs through all stages."""
    with patch("orchestrator.SearchAgent") as mock_search, patch("orchestrator.SummarizerAgent") as mock_summarizer, patch(
        "orchestrator.CrossRefAgent"
    ) as mock_crossref, patch("orchestrator.BriefWriterAgent") as mock_writer:
        mock_search.return_value.run.return_value = RawFindings(query="CVE-2021-44228")
        mock_summarizer.return_value.run.return_value = make_summary()
        mock_crossref.return_value.run.return_value = CrossRefData(
            cve_id="CVE-2021-44228", actively_exploited_in_wild=True, crossref_confidence=0.9
        )
        mock_writer.return_value.run.return_value = make_brief()

        state = Orchestrator(api_key="test-key", model="test-model").run("CVE-2021-44228")

    assert state.final_brief is not None
    assert state.final_brief.cve_id == "CVE-2021-44228"
    assert "CrossRefAgent completed" in state.pipeline_log


def test_pipeline_continues_when_crossref_skipped():
    """The orchestrator skips CrossRefAgent when requested."""
    with patch("orchestrator.SearchAgent") as mock_search, patch("orchestrator.SummarizerAgent") as mock_summarizer, patch(
        "orchestrator.CrossRefAgent"
    ) as mock_crossref, patch("orchestrator.BriefWriterAgent") as mock_writer:
        mock_search.return_value.run.return_value = RawFindings(query="CVE-2021-44228")
        mock_summarizer.return_value.run.return_value = make_summary()
        mock_writer.return_value.run.return_value = make_brief()
        orchestrator = Orchestrator(api_key="test-key", model="test-model", skip="crossref")
        orchestrator.client = MagicMock()
        state = orchestrator.run("CVE-2021-44228")

    mock_crossref.assert_not_called()
    assert state.crossref_data is not None
    assert state.crossref_data.crossref_confidence == 0.0
    assert "CrossRefAgent skipped" in state.pipeline_log
