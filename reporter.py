"""Terminal and file formatting for cvebrief results."""

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from schema import FinalBrief, PipelineState, PriorityLevel, Severity


def priority_color(priority: PriorityLevel) -> str:
    """
    Return a rich color string for each priority level.

    patch_now=bold red, patch_this_week=red, patch_this_month=yellow,
    monitor=cyan, informational=dim.
    """
    return {
        PriorityLevel.PATCH_NOW: "bold red",
        PriorityLevel.PATCH_THIS_WEEK: "red",
        PriorityLevel.PATCH_THIS_MONTH: "yellow",
        PriorityLevel.MONITOR: "cyan",
        PriorityLevel.INFORMATIONAL: "dim",
    }[priority]


def severity_badge(severity: Severity) -> str:
    """Return a colored severity badge string for rich output."""
    colors = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.NONE: "dim",
        Severity.UNKNOWN: "dim",
    }
    return f"[{colors[severity]}][{severity.value.upper()}][/]"


def print_stage_progress(stage_name: str, status: str) -> None:
    """Print a single pipeline stage progress line to stderr."""
    Console(stderr=True).print(f"{stage_name}: {status}")


def print_pipeline_result(state: PipelineState, no_color: bool = False) -> None:
    """
    Print the full pipeline result to stdout.

    The output includes pipeline log, brief header, summaries, actions, products,
    exploit context, related CVEs, detection guidance, and references.
    """
    console = Console(no_color=no_color)
    brief = state.final_brief
    if brief is None:
        console.print(Panel("Pipeline produced no final brief.", border_style="red"))
        return

    console.print(f"Pipeline completed: {len(state.pipeline_log)} stages")
    console.rule(f"{brief.cve_id} : {brief.title}")
    console.print(
        f"{severity_badge(brief.severity)} "
        f"[{priority_color(brief.priority)}][{brief.priority.value.upper().replace('_', ' ')}][/]"
    )
    console.print(
        f"CVSS {brief.cvss_score if brief.cvss_score is not None else 'unknown'} | "
        f"Patch Available: {brief.patch_available} | Exploit Available: {brief.exploit_available}"
    )
    console.print(Panel(brief.executive_summary, title="EXECUTIVE SUMMARY", border_style="cyan"))
    console.print(Panel(brief.technical_summary, title="TECHNICAL SUMMARY", border_style="cyan"))
    console.print(_actions_table(brief))
    console.print(Markdown("## Affected Products\n\n" + brief.affected_products_markdown))
    console.print(_threat_table(state))
    console.print(Markdown("## Related CVEs\n\n" + brief.related_cves_markdown))
    console.print(Panel(brief.detection_guidance, title="DETECTION GUIDANCE", border_style="yellow"))
    console.print(Markdown("## References\n\n" + brief.references_markdown))


def format_as_markdown(brief: FinalBrief) -> str:
    """
    Format a FinalBrief as a standalone markdown document.

    The result is suitable for a Confluence page or GitHub issue.
    """
    actions = "\n".join(f"{index}. {action}" for index, action in enumerate(brief.immediate_actions, start=1))
    return f"""# {brief.cve_id}: {brief.title}

**Severity:** {brief.severity.value} | **CVSS:** {brief.cvss_score} | **Priority:** {brief.priority.value}
**Generated:** {brief.generated_at} | **Model:** {brief.model_used}

## Executive Summary

{brief.executive_summary}

## Technical Summary

{brief.technical_summary}

## Immediate Actions

{actions}

## Affected Products

{brief.affected_products_markdown}

## Exploit and Threat Context

Exploit available: {brief.exploit_available}
Patch available: {brief.patch_available}

## Related CVEs

{brief.related_cves_markdown}

## Detection Guidance

{brief.detection_guidance}

## References

{brief.references_markdown}
"""


def _actions_table(brief: FinalBrief) -> Table:
    """Build a rich table for immediate actions."""
    table = Table(title="IMMEDIATE ACTIONS")
    table.add_column("#", justify="right")
    table.add_column("Action")
    for index, action in enumerate(brief.immediate_actions, start=1):
        table.add_row(str(index), action)
    return table


def _threat_table(state: PipelineState) -> Table:
    """Build a rich table for exploit and threat context."""
    crossref = state.crossref_data
    table = Table(title="EXPLOITS AND THREAT CONTEXT")
    table.add_column("Signal")
    table.add_column("Value")
    if crossref is None:
        table.add_row("Cross-reference data", "not available")
        return table
    table.add_row("Exploit references", str(len(crossref.exploit_references)))
    table.add_row("Actively exploited", str(crossref.actively_exploited_in_wild))
    table.add_row("Ransomware linked", str(crossref.ransomware_associated))
    table.add_row("Nation-state linked", str(crossref.nation_state_associated))
    table.add_row("Affected sectors", ", ".join(crossref.affected_sector_tags) or "unknown")
    return table
