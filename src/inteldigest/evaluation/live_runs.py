"""Part 6: full digest runs with the real model (only with --live), plus the shared budget.

Each run is the normal `digest` workflow on the offline snapshot and the sample
watchlist, until it pauses for review. Per run we record the extraction batches,
tokens, cost, the fields grounding removed, the first draft's verifier issues by
kind, revisions, the final status, seconds and which models served the calls.
Then the averages.
"""

import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from inteldigest.agents.graph import run_digest
from inteldigest.agents.model import ClaudeModel, ModelCallError
from inteldigest.collect import DEFAULT_SNAPSHOT, load_snapshot
from inteldigest.evaluation.injection import SAMPLE_WATCHLIST, usage

AVERAGED = ("extraction_batches", "input_tokens", "output_tokens", "cost_usd", "fields_removed",
            "revisions", "seconds")


@dataclass
class Budget:
    """One spending limit shared by every live part of the evaluation (--max-cost)."""

    limit: float
    spent: float = 0.0

    @property
    def remaining(self) -> float:
        return max(0.0, self.limit - self.spent)


def summarize_run(state: dict, model, seconds: float) -> dict:
    """The numbers we keep from one finished digest run."""
    first = state["rounds"][0]["issues"] if state["rounds"] else []
    return {
        "extraction_batches": sum(c.node == "extract" for c in model.calls),
        **usage(model),
        "fields_removed": len(state["ground_issues"]),
        "first_draft_issues": dict(Counter(i["kind"] for i in first)),
        "revisions": state["revisions"],
        "status": state["status"],
        "seconds": round(seconds, 1),
        "served_by": sorted({c.served_by for c in model.calls}),
        "halt_reason": state.get("halt_reason", ""),
    }


def _average(runs: list[dict], key: str) -> float:
    return round(sum(r[key] for r in runs) / len(runs), 3) if runs else 0.0


def run_digests(client, models: dict, runs: int, budget: Budget, workdir: Path) -> dict:
    """Up to `runs` full digest runs. Stops cleanly when the budget or the cost guard says so."""
    window = load_snapshot(DEFAULT_SNAPSHOT)["window"]
    done, stopped = [], ""
    for number in range(1, runs + 1):
        if budget.remaining <= 0:
            stopped = f"budget used up before run {number}"
            break
        model = ClaudeModel(client, models, budget.remaining)
        start = time.perf_counter()
        try:
            state = run_digest(model, SAMPLE_WATCHLIST, workdir / f"run_{number}", window, offline=True)
        except ModelCallError as error:
            budget.spent += model.spent
            stopped = f"API error in run {number}: {error}"
            break
        budget.spent += model.spent
        done.append(summarize_run(state, model, time.perf_counter() - start))
        if "stopped before" in state.get("halt_reason", ""):
            stopped = f"cost guard in run {number}: {state['halt_reason']}"
            break
    first_draft = Counter()
    for r in done:
        first_draft.update(r["first_draft_issues"])
    return {
        "models": models, "runs_planned": runs, "runs_finished": len(done), "stopped": stopped,
        "averages": {key: _average(done, key) for key in AVERAGED},
        "first_draft_issues_total": dict(first_draft),
        "statuses": dict(Counter(r["status"] for r in done)),
        "runs": done,
    }
