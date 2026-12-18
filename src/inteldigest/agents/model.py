"""The model boundary: every call to Claude goes through ClaudeModel.

FakeModel has the same two methods and returns deterministic output built from
its input (the rule-based extractor and the code-built body), so tests and
--dry-run need no network and no key.

Each method returns a CallResult: the validated output, or None plus the reason
(declined, cut off, failed validation). Problems become issues, not crashes.
API errors (bad key, network down, ...) raise ModelCallError and stop the run.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import anthropic
from pydantic import ValidationError

from inteldigest.agents import prompts
from inteldigest.agents.config import (
    EFFORT, FALLBACK_BETA, FALLBACK_MODELS, MAX_TOKENS, estimate_cost,
)
from inteldigest.agents.digest import render_digest_body
from inteldigest.agents.rules import rule_based_extract
from inteldigest.agents.schemas import DigestDraft, ExtractionOutput, Issue


class ModelCallError(Exception):
    """The API call failed (bad key, unknown model, network, ...). The run stops."""


class CostLimitError(Exception):
    """The next call could push the estimated cost past --max-cost."""


@dataclass
class CallResult:
    """What one model call produced."""

    output: Any = None  # the validated pydantic object, or None
    declined: bool = False  # True when the final answer was a refusal
    problem: str = ""  # why output is None, in plain English


@dataclass
class CallRecord:
    """One model call, for the audit log. Never holds a prompt or the key."""

    node: str
    model: str
    served_by: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    stop_reason: str
    request_id: str
    note: str = ""
    time: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))


class ClaudeModel:
    """Calls Claude through the official SDK, with structured outputs and a cost guard.

    `models` names the model per job, e.g. {"extract": "claude-haiku-5-5", "writer": "claude-opus-5-5"}.
    """

    def __init__(self, client, models: dict[str, str], max_cost: float):
        self.client = client  # an anthropic.Anthropic, or a stub in tests
        self.models = models
        self.model = f"extract={models['extract']}, writer={models['writer']}"
        self.max_cost = max_cost
        self.calls: list[CallRecord] = []

    @property
    def spent(self) -> float:
        return sum(call.cost_usd for call in self.calls)

    # --- the two jobs ---------------------------------------------------------
    def extract(self, stories: list[dict]) -> CallResult:
        return self._call("extract", prompts.EXTRACT_SYSTEM,
                          prompts.extract_message(stories), ExtractionOutput)

    def write_digest(self, context: dict, issues: list[Issue], previous_draft: str) -> CallResult:
        return self._call("writer", prompts.WRITER_SYSTEM,
                          prompts.writer_message(context, issues, previous_draft), DigestDraft)

    # --- one request ----------------------------------------------------------
    def _worst_case_cost(self, node: str, system: str, user: str) -> float:
        """Upper estimate for the next call: ~3 characters per input token, full max_tokens out."""
        input_guess = (len(system) + len(user)) // 3
        return estimate_cost(self.models[node], input_guess, MAX_TOKENS[node])

    def _call(self, node: str, system: str, user: str, output_type) -> CallResult:
        model = self.models[node]
        worst = self._worst_case_cost(node, system, user)
        if self.spent + worst > self.max_cost:
            raise CostLimitError(
                f"stopped before the {node} call: spent ${self.spent:.4f}, the call could cost up "
                f"to ${worst:.4f}, limit ${self.max_cost:.2f}"
            )
        # The refusal fallback is only sent to the models that offer it.
        fallback = ({"betas": [FALLBACK_BETA], "fallbacks": "default"}
                    if model in FALLBACK_MODELS else {})
        try:
            response = self.client.beta.messages.parse(
                model=model,
                max_tokens=MAX_TOKENS[node],
                system=system,
                messages=[{"role": "user", "content": user}],
                thinking={"type": "adaptive"},
                output_config={"effort": EFFORT[node]},
                output_format=output_type,
                **fallback,
            )
        except ValidationError:
            # The answer came back but did not fit the schema (or was cut off).
            # Usage is lost with the exception, so book the worst case as spent.
            self.calls.append(CallRecord(node, model, "unknown", 0, 0, round(worst, 6),
                                         "invalid_output", "", note="cost is the worst-case estimate"))
            return CallResult(problem=f"{node} output failed validation")
        except anthropic.AuthenticationError as error:
            raise ModelCallError("the API key was rejected (401)") from error
        except anthropic.PermissionDeniedError as error:
            raise ModelCallError("the API key may not use this model (403)") from error
        except anthropic.NotFoundError as error:
            raise ModelCallError(f"model {model!r} not found (404)") from error
        except anthropic.BadRequestError as error:
            raise ModelCallError(f"bad request (400): {error.message}") from error
        except anthropic.RateLimitError as error:
            raise ModelCallError("rate limited (429) after the SDK's retries; try later") from error
        except anthropic.APIStatusError as error:
            raise ModelCallError(f"API error {error.status_code} after the SDK's retries") from error
        except anthropic.APITimeoutError as error:
            raise ModelCallError("the request timed out") from error
        except anthropic.APIConnectionError as error:
            raise ModelCallError("could not reach the API (network)") from error

        return self._read(node, model, response)

    def _read(self, node: str, model: str, response) -> CallResult:
        """Record the call, then check stop_reason before touching the content."""
        usage = response.usage
        served_by = response.model or model
        record = CallRecord(
            node=node, model=model, served_by=served_by,
            input_tokens=usage.input_tokens or 0, output_tokens=usage.output_tokens or 0,
            cost_usd=round(estimate_cost(served_by, usage.input_tokens or 0, usage.output_tokens or 0), 6),
            stop_reason=str(response.stop_reason),
            request_id=getattr(response, "_request_id", None) or "",
        )
        self.calls.append(record)

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None) if details else None
            record.note = f"refusal (category: {category})"
            return CallResult(declined=True, problem=f"{node}: model declined (category: {category})")
        if response.stop_reason == "max_tokens":
            return CallResult(problem=f"{node}: answer cut off at max_tokens")
        if response.parsed_output is None:
            return CallResult(problem=f"{node}: no structured output in the answer")
        if served_by != model:
            record.note = f"served by fallback model {served_by}"
        return CallResult(output=response.parsed_output)


class FakeModel:
    """Same methods as ClaudeModel, no network: the rule-based extractor and the plain body."""

    model = "fake"

    def __init__(self, watch_products: list[tuple[str, str]] | None = None):
        self.watch_products = watch_products or []  # (vendor, product) pairs from the watchlist
        self.calls: list[CallRecord] = []

    @property
    def spent(self) -> float:
        return 0.0

    def _record(self, node: str) -> None:
        self.calls.append(CallRecord(node, "fake", "fake", 0, 0, 0.0, "end_turn", "dry-run"))

    def extract(self, stories: list[dict]) -> CallResult:
        self._record("extract")
        facts = [rule_based_extract(story, self.watch_products) for story in stories]
        return CallResult(output=ExtractionOutput(stories=facts, data_warnings=[]))

    def write_digest(self, context: dict, issues: list[Issue], previous_draft: str) -> CallResult:
        self._record("writer")
        return CallResult(output=DigestDraft(markdown=render_digest_body(context), data_warnings=[]))
