"""SearchAgent implementation."""

import json

from agents.base import BaseAgent
from prompts.search_prompt import SEARCH_SYSTEM_PROMPT
from schema import NVDEntry, RawFindings, WebSource
from tools.fetcher import fetch_url
from tools.nvd import fetch_cve, normalize_cve_id
from tools.web_search import build_cve_queries, search

TOOLS = [
    {
        "name": "search_nvd",
        "description": "Query the National Vulnerability Database for a specific CVE ID.",
        "input_schema": {
            "type": "object",
            "properties": {"cve_id": {"type": "string", "description": "CVE identifier in the format CVE-YYYY-NNNNN"}},
            "required": ["cve_id"],
        },
    },
    {
        "name": "web_search",
        "description": "Search the web for information about a CVE or vulnerability.",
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


class SearchAgent(BaseAgent):
    """Gather raw intelligence about a CVE using Claude tool calls."""

    @property
    def name(self) -> str:
        """Return the agent display name."""
        return "SearchAgent"

    def run(self, input_data: object) -> RawFindings:
        """
        Run the search agent for a given query.

        Args:
            input_data: User query such as CVE-2021-44228 or log4shell.

        Returns:
            RawFindings containing NVD data and web sources.
        """
        query = str(input_data)
        self._nvd_entry: NVDEntry | None = None
        self._web_sources: list[WebSource] = []
        self._queries_used: list[str] = []
        self._errors: list[str] = []
        cve_id = normalize_cve_id(query)
        self.log(f"Gathering raw findings for {query}")

        messages = [
            {
                "role": "user",
                "content": (
                    f"Research this vulnerability query: {query}. "
                    "Use tools to collect NVD data, advisories, patches, and exploit context. "
                    "Return a short JSON summary when finished."
                ),
            }
        ]
        try:
            self._run_tool_loop(messages)
        except Exception as exc:
            self._errors.append(f"Claude tool loop failed: {exc}")

        if not self._nvd_entry and cve_id:
            self._nvd_entry = fetch_cve(cve_id)
        if not self._web_sources:
            for search_query in build_cve_queries(cve_id or query):
                self._queries_used.append(search_query)
                self._web_sources.extend(search(search_query, max_results=3))

        return RawFindings(
            query=query,
            nvd_entry=self._nvd_entry,
            web_sources=self._dedupe_sources(self._web_sources),
            search_queries_used=self._queries_used,
            search_errors=self._errors,
            total_sources=(1 if self._nvd_entry else 0) + len(self._dedupe_sources(self._web_sources)),
        )

    def _dispatch_tool(self, tool_name: str, tool_input: dict) -> str:
        """
        Execute a tool call requested by Claude and return JSON text.

        Args:
            tool_name: Name of the requested tool.
            tool_input: Tool arguments.

        Returns:
            JSON string containing the tool result or an error object.
        """
        try:
            match tool_name:
                case "search_nvd":
                    cve_id = normalize_cve_id(str(tool_input.get("cve_id", "")))
                    entry = fetch_cve(cve_id) if cve_id else None
                    self._nvd_entry = entry or self._nvd_entry
                    return json.dumps(entry.model_dump(mode="json") if entry else None)
                case "web_search":
                    query = str(tool_input.get("query", ""))
                    max_results = int(tool_input.get("max_results", 5))
                    self._queries_used.append(query)
                    sources = search(query, max_results=max_results)
                    self._web_sources.extend(sources)
                    return json.dumps([source.model_dump(mode="json") for source in sources])
                case "fetch_url":
                    source = fetch_url(str(tool_input.get("url", "")))
                    if source:
                        self._web_sources.append(source)
                    return json.dumps(source.model_dump(mode="json") if source else None)
                case _:
                    return json.dumps({"error": f"Unknown tool: {tool_name}"})
        except Exception as exc:
            self._errors.append(f"{tool_name} failed: {exc}")
            return json.dumps({"error": str(exc)})

    def _run_tool_loop(self, messages: list[dict]) -> tuple[str, list[dict]]:
        """
        Run the agentic tool-use loop until Claude stops calling tools.

        A max_iterations guard prevents infinite loops.
        """
        return self.run_tool_loop(messages, TOOLS, SEARCH_SYSTEM_PROMPT, self._dispatch_tool, max_iterations=8)

    def _dedupe_sources(self, sources: list[WebSource]) -> list[WebSource]:
        """Deduplicate web sources by URL while preserving order."""
        seen: set[str] = set()
        deduped: list[WebSource] = []
        for source in sources:
            if source.url in seen:
                continue
            seen.add(source.url)
            deduped.append(source)
        return deduped
