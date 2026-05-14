#!/usr/bin/env python3
"""
cvebrief - AI-powered CVE intelligence pipeline.

Usage:
    python research.py "CVE-2021-44228"
    python research.py "log4shell"
    python research.py "CVE-2024-1234" --output brief.md
    python research.py "CVE-2024-1234" --format json
    python research.py "CVE-2024-1234" --skip crossref
    python research.py "CVE-2024-1234" --verbose
"""

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console

from orchestrator import Orchestrator
from reporter import format_as_markdown, print_pipeline_result

DEFAULT_MODEL = "claude-sonnet-4-20250514"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments for cvebrief."""
    parser = argparse.ArgumentParser(description="Run a multi-agent CVE research pipeline.")
    parser.add_argument("query", help="CVE ID or vulnerability keyword")
    parser.add_argument("--output", help="Save brief to this file path")
    parser.add_argument("--format", choices=["terminal", "markdown", "json"], default="terminal", help="Output format")
    parser.add_argument("--skip", choices=["crossref"], help="Skip an optional stage")
    parser.add_argument("--verbose", action="store_true", help="Show per-agent progress to stderr")
    parser.add_argument("--model", default=os.getenv("CVEBRIEF_DEFAULT_MODEL", DEFAULT_MODEL), help="Claude model override")
    parser.add_argument("--no-color", action="store_true", help="Disable rich color output")
    return parser.parse_args(argv)


def require_api_key() -> str:
    """Return the Anthropic API key or raise a clear configuration error."""
    api_key = os.getenv("ANTHROPIC_API_KEY")
    if not api_key:
        raise EnvironmentError("ANTHROPIC_API_KEY is not set. Copy .env.example to .env and add your key.")
    return api_key


def write_output(path: str, output_format: str, state: object) -> None:
    """Write the final brief to disk in markdown or JSON format."""
    brief = state.final_brief
    if brief is None:
        raise ValueError("Cannot write output because no final brief was produced.")

    output_path = Path(path)
    if output_path.parent != Path("."):
        output_path.parent.mkdir(parents=True, exist_ok=True)

    if output_format == "json":
        output_path.write_text(json.dumps(brief.model_dump(mode="json"), indent=2), encoding="utf-8")
    else:
        output_path.write_text(format_as_markdown(brief), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Run the cvebrief command-line application."""
    load_dotenv()
    console = Console(stderr=True)
    args = parse_args(argv)

    try:
        api_key = require_api_key()
        orchestrator = Orchestrator(api_key=api_key, model=args.model, verbose=args.verbose, skip=args.skip)
        state = orchestrator.run(args.query)
        if state.final_brief is None:
            return 1

        if args.format == "json" and not args.output:
            Console(no_color=args.no_color).print_json(data=state.final_brief.model_dump(mode="json"))
        elif args.format == "markdown" and not args.output:
            Console(no_color=args.no_color).print(format_as_markdown(state.final_brief))
        else:
            print_pipeline_result(state, no_color=args.no_color)

        if args.output:
            write_output(args.output, args.format, state)
        return 0
    except Exception as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
