"""CrossRefAgent implementation."""

import json
import re

from agents.base import BaseAgent
from prompts.crossref_prompt import CROSSREF_SYSTEM_PROMPT, build_crossref_user_message
from schema import CrossRefData, ExploitReference, RelatedCVE, Severity, StructuredSummary, WebSource
from tools.fetcher import fetch_url
from tools.web_search import search

TOOLS = [
    {
        "name": "web_search",
        "description": "Search the web for exploits, active exploitation, threat intel, and related CVEs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query string"},
                "max_results": {"type": "integer", "description": "Maximum number of results", "default": 5},
            },
            "required": ["query"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch the full text content of a URL.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Full URL to fetch"}},
            "required": ["url"],
        },
    },
]


class CrossRefAgent(BaseAgent):
    """Find exploit references, threat context, and related CVEs."""

    @property
    def name(self) -> str:
        """Return the agent display name."""
        return "CrossRefAgent"

    def run(self, input_data: object) -> CrossRefData:
        """
        Run the cross-reference stage.

        Args:
            input_data: StructuredSummary produced by SummarizerAgent.

        Returns:
            CrossRefData containing exploit and threat intelligence context.
        """
        summary = input_data if isinstance(input_data, StructuredSummary) else None
        if summary is None:
            return CrossRefData(cve_id=str(input_data), crossref_confidence=0.0)

        self._sources: list[WebSource] = []
        self._queries_used: list[str] = []
        messages = [{"role": "user", "content": build_crossref_user_message(summary)}]
        self.log(f"Cross-referencing {summary.cve_id}.")
        try:
            final_text, _ = self._run_tool_loop(messages)
            if final_text.strip():
                return CrossRefData.model_validate_json(self.extract_json(final_text))
        except Exception as exc:
            self.log(f"Claude cross-reference failed: {exc}. Using deterministic fallback.")

        return self._fallback_crossref(summary)

    def _dispatch_tool(self, tool_name: str, tool_input: dict) -> str:
        """
        Execute a web search or fetch tool call.

        Returns:
            JSON string containing tool results.
        """
        try:
            match tool_name:
                case "web_search":
                    query = str(tool_input.get("query", ""))
                    max_results = int(tool_input.get("max_results", 5))
                    self._queries_used.append(query)
                    sources = search(query, max_results=max_results)
                    self._sources.extend(sources)
                    return json.dumps([source.model_dump(mode="json") for source in sources])
                case "fetch_url":
                    source = fetch_url(str(tool_input.get("url", "")))
                    if source:
                        self._sources.append(source)
                    return json.dumps(source.model_dump(mode="json") if source else None)
                case _:
                    return json.dumps({"error": f"Unknown tool: {tool_name}"})
        except Exception as exc:
            return json.dumps({"error": str(exc)})

    def _run_tool_loop(self, messages: list[dict]) -> tuple[str, list[dict]]:
        """
        Run the tool-use loop until Claude returns final text.

        The loop has a max_iterations guard of 8.
        """
        return self.run_tool_loop(messages, TOOLS, CROSSREF_SYSTEM_PROMPT, self._dispatch_tool, max_iterations=8)

    def _fallback_crossref(self, summary: StructuredSummary) -> CrossRefData:
        """Build conservative CrossRefData from collected snippets."""
        text = " ".join(source.snippet for source in self._sources).lower()
        exploit_refs = [
            ExploitReference(source=source.title or "Web", url=source.url, description=source.snippet[:240])
            for source in self._sources
            if any(token in (source.url + " " + source.snippet).lower() for token in ["exploit", "poc", "metasploit"])
        ][:5]
        related = _related_cves_from_text(summary.cve_id, text)
        return CrossRefData(
            cve_id=summary.cve_id,
            exploit_references=exploit_refs,
            related_cves=related,
            threat_intel_snippets=[source.snippet[:300] for source in self._sources[:5]],
            actively_exploited_in_wild="cisa" in text or "known exploited" in text,
            ransomware_associated="ransomware" in text,
            nation_state_associated="nation-state" in text or "apt" in text,
            affected_sector_tags=_sector_tags(text),
            crossref_confidence=0.55 if self._sources else 0.2,
        )


def _related_cves_from_text(primary_cve: str, text: str) -> list[RelatedCVE]:
    """Extract related CVE IDs from collected text."""
    cves = sorted({item.upper() for item in re.findall(r"CVE-\d{4}-\d{4,}", text, flags=re.IGNORECASE)})
    related = []
    for cve_id in cves:
        if cve_id == primary_cve:
            continue
        related.append(
            RelatedCVE(
                cve_id=cve_id,
                relationship="mentioned with primary vulnerability",
                severity=Severity.UNKNOWN,
                brief_description="Mentioned in cross-reference sources.",
            )
        )
    return related[:5]


def _sector_tags(text: str) -> list[str]:
    """Infer broad affected sector tags from threat intelligence text."""
    tags = []
    for token in ["healthcare", "finance", "government", "education", "energy", "cloud"]:
        if token in text:
            tags.append(token)
    return tags
