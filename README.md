# cvebrief

A multi-agent AI pipeline that researches CVEs and produces structured intelligence briefs.
Give it a CVE ID or a vulnerability keyword and it coordinates four specialized agents to
search, summarize, cross-reference, and write a final brief.

Built on the Anthropic Claude API with direct tool use. No LangChain, LangGraph, CrewAI,
or AutoGen. Every agent coordination decision is explicit Python.

---

## What it does

```bash
python research.py "CVE-2021-44228"
```

1. SearchAgent queries the NVD API and searches the web for advisories, patches, and exploits
2. SummarizerAgent extracts structured fields: CVSS score, affected products, patch status
3. CrossRefAgent searches for exploit code, CISA KEV status, ransomware links, and related CVEs
4. BriefWriterAgent synthesizes everything into a structured brief with priority rating

Total runtime: 15-30 seconds depending on query complexity and API response times.

---

## Installation

### Prerequisites

- Python 3.11 or higher
- An Anthropic API key (get one at console.anthropic.com)
- No other paid API keys required

### Setup

```bash
git clone https://github.com/yourname/cvebrief
cd cvebrief
pip install -r requirements.txt
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY
```

### Run

```bash
# By CVE ID
python research.py "CVE-2021-44228"

# By keyword (pipeline will attempt to find the CVE ID)
python research.py "log4shell"

# Save markdown brief to file
python research.py "CVE-2024-1234" --output brief.md

# Save raw JSON
python research.py "CVE-2024-1234" --format json --output report.json

# Skip cross-reference stage (faster, less threat context)
python research.py "CVE-2024-1234" --skip crossref

# Verbose: see what each agent is doing
python research.py "CVE-2024-1234" --verbose
```

---

## How it works

### The agent pipeline

```
Query: "CVE-2021-44228"
         |
         v
    Orchestrator
    normalizes query, initializes pipeline state
         |
         v
    SearchAgent         (uses tools: search_nvd, web_search, fetch_url)
    gathers raw data    -> RawFindings
         |
         v
    SummarizerAgent     (no tools, pure reasoning)
    extracts fields     -> StructuredSummary
         |
         v
    CrossRefAgent       (uses tools: web_search, fetch_url)
    finds exploits      -> CrossRefData
         |
         v
    BriefWriterAgent    (no tools, pure synthesis)
    writes brief        -> FinalBrief
         |
         v
    Terminal / File
```

### Why four agents instead of one

A single Claude call with one big prompt asking for all of this would produce worse results.
Here is why:

**Task specialization improves accuracy.** The SummarizerAgent's only job is to extract
structured fields from raw text. It has a focused system prompt, a narrow output schema,
and no distraction from the search task. A monolithic agent doing search and summarization
simultaneously produces less reliable structured output.

**Tool use works better with focused agents.** The SearchAgent knows it is in data-gathering
mode. It runs more searches and fetches more URLs than it would if it also had to summarize.
The CrossRefAgent knows to look specifically for threat intel that the search phase might have
missed.

**Typed handoffs catch errors early.** Every agent output is validated by Pydantic before
the next agent receives it. If the SummarizerAgent produces a confidence score above 1.0
or an invalid severity string, the error surfaces at the boundary, not inside the BriefWriter's
prompt as corrupted data.

**It is easier to improve.** If the briefs are good but the cross-referencing is weak,
you replace or retune CrossRefAgent's system prompt without touching anything else.

### Tool use: how the agentic loop works

The SearchAgent and CrossRefAgent use Claude's tool use API. The loop works as follows:

1. Send a message to Claude with the available tools listed.
2. Claude responds with one or more tool_use blocks (tool calls).
3. Execute each tool call in Python (real NVD API call, real DuckDuckGo search).
4. Send the results back to Claude as tool_result blocks.
5. Claude decides whether to call more tools or produce a final response.
6. Repeat until Claude produces a text response with no tool calls.

This is different from LangChain's agent executor or ReAct loops. The loop is 30 lines
of explicit Python code in agents/base.py. You can read it, debug it, and modify it
without understanding a framework.

### Why no framework

This project uses the Anthropic Python SDK directly. No LangChain, LangGraph, CrewAI,
LlamaIndex, or AutoGen.

This is intentional. The goal is to demonstrate understanding of the underlying patterns:
message construction, tool dispatch, agentic loops, typed inter-agent communication.
Framework wrappers abstract these details. When an interviewer asks "how does the tool
use loop work?", the answer should be a description of what the code does, not a reference
to a framework class.

---

## Output format

### Terminal (default)

Rich-formatted output with color-coded severity, numbered action lists, and tables.

### Markdown (--format markdown)

A standalone markdown document suitable for a Confluence page or GitHub issue.

### JSON (--format json)

The raw FinalBrief JSON matching the schema in schema.py.

---

## Configuration

| Variable | Default | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | required | Your Anthropic API key |
| `CVEBRIEF_DEFAULT_MODEL` | `claude-sonnet-4-20250514` | Model for all agents |

---

## Output schema (abbreviated)

```json
{
  "cve_id": "CVE-2021-44228",
  "title": "Log4Shell: Remote Code Execution in Apache Log4j",
  "priority": "patch_now",
  "priority_rationale": "CVSS 10.0, network exploitable, no authentication required, actively exploited in the wild.",
  "executive_summary": "...",
  "technical_summary": "...",
  "immediate_actions": [
    "Upgrade Apache Log4j to 2.16.0 or later",
    "Set log4j2.formatMsgNoLookups=true as a temporary mitigation",
    "Block outbound LDAP connections at the firewall"
  ],
  "detection_guidance": "Search HTTP access logs and application logs for ${jndi: strings...",
  "exploit_available": true,
  "patch_available": true,
  "cvss_score": 10.0,
  "severity": "critical"
}
```

---

## Running tests

```bash
pytest tests/
```

No real API calls are made during tests. All Claude and HTTP interactions are mocked.
The fixtures directory contains a real NVD API response for CVE-2021-44228 (Log4Shell)
for use in integration-style tests without network calls.

---

## Project structure

```
cvebrief/
|-- research.py               CLI entry point
|-- orchestrator.py           Pipeline coordinator
|-- agents/
|   |-- base.py               BaseAgent with tool loop helper
|   |-- search_agent.py       SearchAgent with NVD and web tools
|   |-- summarizer_agent.py   SummarizerAgent, no tools
|   |-- crossref_agent.py     CrossRefAgent with web tools
|   `-- brief_writer_agent.py BriefWriterAgent, no tools
|-- tools/
|   |-- nvd.py                NVD REST API client
|   |-- web_search.py         DuckDuckGo search wrapper
|   `-- fetcher.py            URL content fetcher
|-- prompts/                  System prompts for each agent
|-- schema.py                 Pydantic models for inter-agent messages
|-- reporter.py               Rich terminal and markdown formatter
`-- tests/
    |-- fixtures/             Mocked API responses
    |-- test_orchestrator.py
    |-- test_agents.py
    `-- test_tools.py
```