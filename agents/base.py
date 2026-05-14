"""Base class and shared helpers for pipeline agents."""

import json
import re
from abc import ABC, abstractmethod
from collections.abc import Callable

import anthropic
from pydantic import BaseModel
from rich.console import Console

stderr_console = Console(stderr=True)


class BaseAgent(ABC):
    """
    Abstract base class for all pipeline agents.

    Agents receive typed input, use an Anthropic client, and return typed output.
    """

    def __init__(self, client: anthropic.Anthropic, model: str, verbose: bool = False):
        """
        Initialize a pipeline agent.

        Args:
            client: Initialized Anthropic client shared across all agents.
            model: Claude model string to use for this agent.
            verbose: If True, print agent progress to stderr.
        """
        self.client = client
        self.model = model
        self.verbose = verbose

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable agent name for logging."""

    @abstractmethod
    def run(self, input_data: object) -> BaseModel:
        """
        Execute the agent.

        Args:
            input_data: Typed input model or string query for this agent.

        Returns:
            Typed output model. On failure, returns a model with safe defaults.
        """

    def log(self, message: str) -> None:
        """Print a progress message to stderr if verbose is True."""
        if self.verbose:
            stderr_console.print(f"  [{self.name}] {message}")

    def extract_json(self, text: str) -> str:
        """Strip markdown code fences from a Claude response before JSON parsing."""
        match = re.search(r"```(?:json)?\s*([\s\S]+?)```", text)
        if match:
            return match.group(1).strip()
        return text.strip()

    def response_text(self, response: object) -> str:
        """Extract text blocks from an Anthropic messages response."""
        parts: list[str] = []
        for block in getattr(response, "content", []):
            if getattr(block, "type", None) == "text" or hasattr(block, "text"):
                text = getattr(block, "text", "")
                if text:
                    parts.append(text)
        return "\n".join(parts)

    def parse_json_response(self, response: object) -> dict:
        """Extract and parse a JSON object from a Claude response."""
        return json.loads(self.extract_json(self.response_text(response)))

    def run_tool_loop(
        self,
        messages: list[dict],
        tools: list[dict],
        system_prompt: str,
        dispatcher: Callable[[str, dict], str],
        max_iterations: int = 8,
    ) -> tuple[str, list[dict]]:
        """
        Run a Claude tool-use loop with a maximum iteration guard.

        Tool result blocks use the exact tool_use_id returned by Claude.
        """
        final_text = ""
        for _ in range(max_iterations):
            response = self.client.messages.create(
                model=self.model,
                system=system_prompt,
                messages=messages,
                tools=tools,
                max_tokens=2048,
                temperature=0,
            )
            assistant_blocks = list(getattr(response, "content", []))
            messages.append({"role": "assistant", "content": [self._content_block_to_dict(block) for block in assistant_blocks]})
            tool_uses = [block for block in assistant_blocks if getattr(block, "type", None) == "tool_use"]
            text = self.response_text(response)
            if text:
                final_text = text
            if not tool_uses:
                return final_text, messages

            result_blocks = []
            for block in tool_uses:
                tool_name = getattr(block, "name", "")
                tool_input = getattr(block, "input", {}) or {}
                tool_id = getattr(block, "id", "")
                result_blocks.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_id,
                        "content": dispatcher(tool_name, tool_input),
                    }
                )
            messages.append({"role": "user", "content": result_blocks})

        self.log("Tool loop reached max_iterations guard.")
        return final_text, messages

    def _content_block_to_dict(self, block: object) -> dict:
        """Convert an Anthropic content block into message-compatible dict form."""
        block_type = getattr(block, "type", "")
        if block_type == "tool_use":
            return {
                "type": "tool_use",
                "id": getattr(block, "id", ""),
                "name": getattr(block, "name", ""),
                "input": getattr(block, "input", {}) or {},
            }
        if block_type == "text" or hasattr(block, "text"):
            return {"type": "text", "text": getattr(block, "text", "")}
        return {"type": block_type or "text", "text": str(block)}
