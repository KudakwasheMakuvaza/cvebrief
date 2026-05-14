"""NVD 2.0 API client and parser."""

import re
import time

import httpx
from rich.console import Console

from schema import CVSSVersion, NVDEntry, Severity

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

stderr_console = Console(stderr=True)


def normalize_cve_id(query: str) -> str | None:
    """
    Extract and normalize a CVE ID from an arbitrary query string.

    Uses a regex matching CVE-YYYY-NNNN or longer numeric suffixes.
    """
    match = re.search(r"CVE-\d{4}-\d{4,}", query, flags=re.IGNORECASE)
    if not match:
        return None
    return match.group(0).upper()


def fetch_cve(cve_id: str, timeout: int = 15) -> NVDEntry | None:
    """
    Fetch a CVE entry from the NVD API.

    Returns a parsed NVDEntry or None if the CVE is not found or the request fails.
    """
    params = {"cveId": cve_id}
    for attempt in range(2):
        try:
            response = httpx.get(NVD_BASE_URL, params=params, timeout=timeout)
            if response.status_code in {403, 429} and attempt == 0:
                stderr_console.print(f"NVD rate limit response {response.status_code}. Retrying once after 6 seconds.")
                time.sleep(6)
                continue
            if response.status_code != 200:
                stderr_console.print(f"NVD request failed for {cve_id}: HTTP {response.status_code}")
                return None
            return parse_nvd_response(response.json())
        except (httpx.HTTPError, ValueError) as exc:
            if attempt == 0:
                stderr_console.print(f"NVD request error for {cve_id}: {exc}. Retrying once after 6 seconds.")
                time.sleep(6)
                continue
            stderr_console.print(f"NVD request failed for {cve_id}: {exc}")
            return None
    return None


def parse_nvd_response(data: dict) -> NVDEntry | None:
    """
    Parse the raw NVD API JSON response into an NVDEntry.

    CVSS metrics may appear under v2, v30, v31, or v40 keys. This function tries
    v4 first, then v31, then v30, then v2.
    """
    vulnerabilities = data.get("vulnerabilities") or []
    if not vulnerabilities:
        return None

    cve = vulnerabilities[0].get("cve", {})
    metrics = cve.get("metrics", {})
    cvss_version, cvss_score, severity, vector = _parse_cvss(metrics)

    return NVDEntry(
        cve_id=cve.get("id", "UNKNOWN"),
        description=_english_description(cve.get("descriptions", [])),
        cvss_version=cvss_version,
        cvss_score=cvss_score,
        severity=severity,
        vector_string=vector,
        published_date=cve.get("published"),
        last_modified=cve.get("lastModified"),
        references=[item.get("url", "") for item in cve.get("references", []) if item.get("url")],
        cpe_affected=_extract_cpes(cve.get("configurations", [])),
        weaknesses=_extract_weaknesses(cve.get("weaknesses", [])),
    )


def _english_description(descriptions: list[dict]) -> str:
    """Return the English description from an NVD description list."""
    for item in descriptions:
        if item.get("lang") == "en":
            return item.get("value", "")
    return descriptions[0].get("value", "") if descriptions else ""


def _parse_cvss(metrics: dict) -> tuple[CVSSVersion, float | None, Severity, str | None]:
    """Extract the best available CVSS metric tuple from NVD metrics."""
    candidates = [
        ("cvssMetricV40", CVSSVersion.V4),
        ("cvssMetricV31", CVSSVersion.V31),
        ("cvssMetricV30", CVSSVersion.V3),
        ("cvssMetricV2", CVSSVersion.V2),
    ]
    for key, version in candidates:
        entries = metrics.get(key) or []
        if not entries:
            continue
        cvss_data = entries[0].get("cvssData", {})
        score = cvss_data.get("baseScore")
        severity_value = cvss_data.get("baseSeverity") or entries[0].get("baseSeverity") or "unknown"
        return version, score, _severity_from_string(severity_value), cvss_data.get("vectorString")
    return CVSSVersion.UNKNOWN, None, Severity.UNKNOWN, None


def _severity_from_string(value: str) -> Severity:
    """Normalize an arbitrary severity string to the Severity enum."""
    normalized = value.lower()
    for severity in Severity:
        if severity.value == normalized:
            return severity
    return Severity.UNKNOWN


def _extract_cpes(configurations: list[dict]) -> list[str]:
    """Extract vulnerable CPE match strings from NVD configurations."""
    cpes: list[str] = []
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if criteria and match.get("vulnerable", True):
                    cpes.append(criteria)
    return cpes


def _extract_weaknesses(weaknesses: list[dict]) -> list[str]:
    """Extract CWE identifiers from NVD weakness entries."""
    values: list[str] = []
    for weakness in weaknesses:
        for description in weakness.get("description", []):
            if description.get("lang") == "en" and description.get("value"):
                values.append(description["value"])
    return values
