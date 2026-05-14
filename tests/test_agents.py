"""Tests for agent behavior and typed outputs."""

import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agents.brief_writer_agent import BriefWriterAgent
from agents.search_agent import SearchAgent
from agents.summarizer_agent import SummarizerAgent
from schema import (
    AttackVector,
    CrossRefData,
    FinalBrief,
    NVDEntry,
    PriorityLevel,
    RawFindings,
    Severity,
    StructuredSummary,
    CVSSVersion,
)


def make_nvd_entry() -> NVDEntry:
    """Build a valid NVD entry for tests."""
    return NVDEntry(
        cve_id="CVE-2021-44228",
        description="Apache Log4j remote code execution.",
        cvss_version=CVSSVersion.V31,
        cvss_score=10.0,
        severity=Severity.CRITICAL,
        vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        published_date="2021-12-10T10:15:09.143",
        references=["https://logging.apache.org/log4j/2.x/security.html"],
        cpe_affected=["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"],
        weaknesses=["CWE-917"],
    )


def make_summary() -> StructuredSummary:
    """Build a valid structured summary for tests."""
    raw = RawFindings(query="CVE-2021-44228", nvd_entry=make_nvd_entry())
    return SummarizerAgent(Mock(), "test-model")._fallback_summary(raw)


def make_crossref() -> CrossRefData:
    """Build valid cross-reference data for tests."""
    return CrossRefData(cve_id="CVE-2021-44228", actively_exploited_in_wild=True, crossref_confidence=0.8)


def test_summarizer_fallback_from_nvd():
    """Summarizer fallback extracts fields from NVD data."""
    raw = RawFindings(query="CVE-2021-44228", nvd_entry=make_nvd_entry())
    summary = SummarizerAgent(Mock(), "test-model")._fallback_summary(raw)
    assert summary.cve_id == "CVE-2021-44228"
    assert summary.attack_vector == AttackVector.NETWORK
    assert summary.requires_authentication is False
    assert summary.requires_user_interaction is False


def test_search_agent_tool_result_uses_exact_tool_id():
    """The tool loop returns tool_result blocks using Claude's tool_use id."""
    client = Mock()
    tool_block = SimpleNamespace(type="tool_use", id="toolu_123", name="web_search", input={"query": "CVE-2021-44228"})
    text_block = SimpleNamespace(type="text", text='{"done": true}')
    client.messages.create.side_effect = [
        SimpleNamespace(content=[tool_block]),
        SimpleNamespace(content=[text_block]),
    ]
    agent = SearchAgent(client, "test-model")
    with patch("agents.search_agent.search", return_value=[]):
        agent._web_sources = []
        agent._queries_used = []
        agent._errors = []
        agent._nvd_entry = None
        final_text, messages = agent._run_tool_loop([{"role": "user", "content": "research"}])

    assert final_text == '{"done": true}'
    result_message = messages[2]
    assert result_message["content"][0]["tool_use_id"] == "toolu_123"


def test_brief_writer_fallback_returns_final_brief():
    """Brief writer fallback returns a valid FinalBrief."""
    brief = BriefWriterAgent(Mock(), "test-model")._fallback_brief(make_summary(), make_crossref())
    assert isinstance(brief, FinalBrief)
    assert brief.priority == PriorityLevel.PATCH_NOW
    assert brief.cve_id == "CVE-2021-44228"


def test_brief_writer_parses_mocked_claude_json():
    """Brief writer parses mocked Claude JSON into a FinalBrief."""
    summary = make_summary()
    crossref = make_crossref()
    fallback = BriefWriterAgent(Mock(), "test-model")._fallback_brief(summary, crossref)
    client = Mock()
    client.messages.create.return_value = SimpleNamespace(
        content=[SimpleNamespace(type="text", text=json.dumps(fallback.model_dump(mode="json")))]
    )
    result = BriefWriterAgent(client, "test-model").run((summary, crossref))
    assert result.cve_id == "CVE-2021-44228"
