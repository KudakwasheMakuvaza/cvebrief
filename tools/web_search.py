"""DuckDuckGo search wrapper."""

from datetime import datetime, timezone

from duckduckgo_search import DDGS
from rich.console import Console

from schema import WebSource

stderr_console = Console(stderr=True)


def build_cve_queries(cve_id: str) -> list[str]:
    """
    Generate search queries optimized for CVE intelligence gathering.

    Returns four queries covering details, exploits, patches, and affected versions.
    """
    return [
        f"{cve_id} vulnerability details",
        f"{cve_id} exploit proof of concept",
        f"{cve_id} patch mitigation",
        f"{cve_id} affected versions",
    ]


def search(query: str, max_results: int = 5) -> list[WebSource]:
    """
    Run a DuckDuckGo text search and return structured results.

    Returns an empty list on error rather than raising.
    """
    try:
        results = DDGS().text(query, max_results=max_results)
        fetched_at = datetime.now(timezone.utc).isoformat()
        sources = []
        for result in results:
            snippet = (result.get("body") or result.get("snippet") or "")[:500]
            url = result.get("href") or result.get("url") or ""
            if not url:
                continue
            sources.append(
                WebSource(
                    url=url,
                    title=result.get("title"),
                    snippet=snippet,
                    fetched_at=fetched_at,
                )
            )
        return sources
    except Exception as exc:
        stderr_console.print(f"DuckDuckGo search failed for {query}: {exc}")
        return []
