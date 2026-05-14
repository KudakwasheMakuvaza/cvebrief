"""Pipeline coordinator for cvebrief."""

import time

import anthropic
from rich.console import Console

from agents.brief_writer_agent import BriefWriterAgent
from agents.crossref_agent import CrossRefAgent
from agents.search_agent import SearchAgent
from agents.summarizer_agent import SummarizerAgent
from schema import CrossRefData, PipelineState
from tools.nvd import normalize_cve_id

stderr_console = Console(stderr=True)


class Orchestrator:
    """Coordinate the four-agent CVE research pipeline."""

    def __init__(
        self,
        api_key: str,
        model: str = "claude-sonnet-4-20250514",
        verbose: bool = False,
        skip: str | None = None,
    ):
        """
        Initialize the orchestrator.

        Args:
            api_key: Anthropic API key.
            model: Claude model to use for all agents.
            verbose: If True, print stage progress to stderr.
            skip: Optional stage to skip. Only crossref is supported.
        """
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model
        self.verbose = verbose
        self.skip = skip

    def run(self, query: str) -> PipelineState:
        """
        Run the complete research pipeline for a query.

        Args:
            query: CVE ID or vulnerability keyword.

        Returns:
            PipelineState containing all successful stage outputs.
        """
        state = PipelineState(query=query, normalized_cve_id=normalize_cve_id(query))
        started = time.perf_counter()
        self._log(state, "Pipeline started")

        search_agent = SearchAgent(self.client, self.model, self.verbose)
        state.raw_findings = search_agent.run(query)
        if state.raw_findings.nvd_entry:
            state.normalized_cve_id = state.raw_findings.nvd_entry.cve_id
        self._log(state, "SearchAgent completed")

        summarizer_agent = SummarizerAgent(self.client, self.model, self.verbose)
        state.structured_summary = summarizer_agent.run(state.raw_findings)
        self._log(state, "SummarizerAgent completed")

        if self.skip == "crossref":
            state.crossref_data = CrossRefData(cve_id=state.structured_summary.cve_id, crossref_confidence=0.0)
            self._log(state, "CrossRefAgent skipped")
        else:
            crossref_agent = CrossRefAgent(self.client, self.model, self.verbose)
            state.crossref_data = crossref_agent.run(state.structured_summary)
            self._log(state, "CrossRefAgent completed")

        brief_writer = BriefWriterAgent(self.client, self.model, self.verbose)
        state.final_brief = brief_writer.run((state.structured_summary, state.crossref_data))
        elapsed = time.perf_counter() - started
        self._log(state, f"BriefWriterAgent completed")
        self._log(state, f"Pipeline completed in {elapsed:.1f}s")
        return state

    def _log(self, state: PipelineState, message: str) -> None:
        """Append a message to pipeline state and optionally print it."""
        state.pipeline_log.append(message)
        if self.verbose:
            stderr_console.print(message)
