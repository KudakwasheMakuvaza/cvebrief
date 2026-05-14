"""URL content fetcher for advisory pages."""

import re
from datetime import datetime, timezone

import httpx
from rich.console import Console

from schema import WebSource

stderr_console = Console(stderr=True)


def strip_html(html: str) -> str:
    """Remove HTML tags and collapse whitespace from a raw HTML string."""
    without_scripts = re.sub(r"<(script|style)[\s\S]*?</\1>", " ", html, flags=re.IGNORECASE)
    without_tags = re.sub(r"<[^>]+>", " ", without_scripts)
    without_entities = re.sub(r"&(?:nbsp|amp|lt|gt|quot|#39);", " ", without_tags)
    return re.sub(r"\s+", " ", without_entities).strip()


def fetch_url(url: str, timeout: int = 10) -> WebSource | None:
    """
    Fetch the text content of a URL.

    HTML tags are stripped and content is truncated to 4000 characters.
    """
    try:
        response = httpx.get(
            url,
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "cvebrief/1.0"},
        )
        if response.status_code != 200:
            stderr_console.print(f"Fetch failed for {url}: HTTP {response.status_code}")
            return None
        text = strip_html(response.text)[:4000]
        title = _extract_title(response.text)
        return WebSource(
            url=url,
            title=title,
            snippet=text,
            fetched_at=datetime.now(timezone.utc).isoformat(),
        )
    except httpx.HTTPError as exc:
        stderr_console.print(f"Fetch failed for {url}: {exc}")
        return None


def _extract_title(html: str) -> str | None:
    """Extract an HTML title if present."""
    match = re.search(r"<title[^>]*>([\s\S]*?)</title>", html, flags=re.IGNORECASE)
    if not match:
        return None
    return strip_html(match.group(1))[:200]
