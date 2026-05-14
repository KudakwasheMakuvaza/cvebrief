"""Tests for external data tools."""

import json
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

from schema import CVSSVersion, Severity
from tools.fetcher import fetch_url, strip_html
from tools.nvd import fetch_cve, normalize_cve_id, parse_nvd_response
from tools.web_search import build_cve_queries


def test_normalize_cve_id():
    """CVE identifiers are extracted and normalized."""
    assert normalize_cve_id("log4shell cve-2021-44228 details") == "CVE-2021-44228"
    assert normalize_cve_id("log4shell") is None


def test_parse_nvd_fixture():
    """The Log4Shell NVD fixture parses into an NVDEntry."""
    data = json.loads(Path("tests/fixtures/nvd_cve_2021_44228.json").read_text(encoding="utf-8"))
    entry = parse_nvd_response(data)
    assert entry is not None
    assert entry.cve_id == "CVE-2021-44228"
    assert entry.cvss_version == CVSSVersion.V31
    assert entry.severity == Severity.CRITICAL
    assert entry.cvss_score == 10.0
    assert "CWE-917" in entry.weaknesses


def test_build_cve_queries():
    """CVE search query generation returns four focused queries."""
    queries = build_cve_queries("CVE-2021-44228")
    assert len(queries) == 4
    assert "exploit proof of concept" in queries[1]


def test_strip_html():
    """HTML tags and whitespace are collapsed."""
    assert strip_html("<html><title>X</title><body>Hello <b>world</b></body></html>") == "X Hello world"


def test_fetch_url_success():
    """Fetched HTML content is returned as a WebSource."""
    response = Mock(status_code=200, text="<html><title>Advisory</title><body>Patch now</body></html>")
    with patch("tools.fetcher.httpx.get", return_value=response):
        source = fetch_url("https://example.com/advisory")
    assert source is not None
    assert source.title == "Advisory"
    assert "Patch now" in source.snippet


def test_fetch_cve_retries_rate_limit():
    """NVD fetch retries once for rate limit responses."""
    rate_limited = Mock(status_code=429)
    ok = Mock(status_code=200)
    ok.json.return_value = json.loads(Path("tests/fixtures/nvd_cve_2021_44228.json").read_text(encoding="utf-8"))
    with patch("tools.nvd.httpx.get", side_effect=[rate_limited, ok]) as mock_get, patch("tools.nvd.time.sleep"):
        entry = fetch_cve("CVE-2021-44228")
    assert entry is not None
    assert mock_get.call_count == 2


def test_fetch_cve_handles_http_error():
    """NVD fetch returns None after HTTP errors."""
    with patch("tools.nvd.httpx.get", side_effect=httpx.TimeoutException("timeout")), patch("tools.nvd.time.sleep"):
        assert fetch_cve("CVE-2021-44228") is None
