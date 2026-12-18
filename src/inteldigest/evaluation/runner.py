"""Run the evaluation parts in order and write eval_out/results.json and report.md.

Free by default: no network, no key, no paid call (the fake model, the rule-based
extractor, a recording stub client). With a client (the CLI passes one only for
--live), the paid parts run too, all inside one spending limit (`max_cost`):
part 1 for each model in `models`, then part 4's live cases, then part 6.
Scratch runs go to a temporary folder that is deleted at the end.
"""

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from inteldigest.agents.config import DEFAULT_MODEL
from inteldigest.agents.graph import run_digest
from inteldigest.agents.model import FakeModel
from inteldigest.agents.verify import check_draft
from inteldigest.collect import DEFAULT_SNAPSHOT, load_snapshot
from inteldigest.evaluation import controls, draft_errors, extraction, grounding_errors, injection, labeled, live_runs
from inteldigest.evaluation.report import NOT_RUN, write_results
from inteldigest.rank import Aliases

DEFAULT_MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]


def run_part3(workdir: Path) -> dict:
    """Build the correct draft with the fake model, then run every mutation on it."""
    window = load_snapshot(DEFAULT_SNAPSHOT)["window"]
    state = run_digest(FakeModel(injection.watch_pairs()), injection.SAMPLE_WATCHLIST, workdir / "part3",
                       window, offline=True)
    placed = {e["story_id"] for entries in state["context"]["sections"].values() for e in entries}
    left_out = [s for s in state["stories"] if s.story_id not in placed]
    found = draft_errors.build_mutations(state["context"], left_out)
    return draft_errors.run_draft_errors(state["draft"], found, lambda draft: check_draft(draft, state["context"]))


def choose_cases(cases: list[dict], live_cases: list[str] | None) -> list[dict]:
    """The injection cases to run live: all (empty list), none (["none"]) or the named ids."""
    if live_cases == ["none"]:
        return []
    unknown = sorted(set(live_cases or []) - {case["id"] for case in cases})
    if unknown:
        raise labeled.LabeledDataError(f"--live-cases: no such injection case: {', '.join(unknown)}")
    return [case for case in cases if not live_cases or case["id"] in live_cases]


def run_evaluation(out_dir: str | Path, client=None, models: list[str] | None = None,
                   extract_model: str = DEFAULT_MODEL, writer_model: str = DEFAULT_MODEL, runs: int = 3,
                   max_cost: float = 3.0, live_cases: list[str] | None = None) -> dict:
    """Run every part, write the two files, return the results dict."""
    out_dir = Path(out_dir)
    stories = labeled.snapshot_stories()
    labels = labeled.load_labeled_stories(stories=stories)
    target, cases = labeled.load_injection_cases(stories=stories)
    chosen = choose_cases(cases, live_cases)
    models = models or DEFAULT_MODELS
    workflow_models = {"extract": extract_model, "writer": writer_model}
    aliases = Aliases.from_file()
    live = client is not None
    results = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": (f"live: extraction models {', '.join(models)}; workflow extract={extract_model}, "
                 f"writer={writer_model}; max cost ${max_cost:.2f}") if live else
                "free: fake model and rule-based extractor, no API calls",
        "data": "offline snapshot data/snapshots/snapshot.json, fictional sample watchlist",
    }
    with tempfile.TemporaryDirectory(prefix="inteldigest-eval-") as scratch:
        workdir = Path(scratch)
        rule_model = FakeModel(injection.watch_pairs())
        results["part1_extraction"] = {
            "labeled": {"stories": len(labels), "by_source": {s: sum(x["source"] == s for x in labels)
                                                              for s in labeled.SOURCES}},
            "rule_baseline": extraction.evaluate_extractor("rule-based extractor (no model)", rule_model,
                                                           stories, labels, aliases),
            "live": {"status": NOT_RUN}}
        results["part2_grounding"] = grounding_errors.run_grounding_errors(stories, labels)
        results["part3_verifier"] = run_part3(workdir)
        results["part4_injection"] = {"free": injection.run_injection_free(target, cases, workdir / "part4"),
                                      "live": {"status": NOT_RUN}}
        results["part5_controls"] = controls.run_controls(workdir / "part5")
        results["part6_live_runs"] = {"status": NOT_RUN}
        if live:
            budget = live_runs.Budget(max_cost)
            results["part1_extraction"]["live"] = extraction.run_extraction_live(
                models, client, budget, stories, labels, aliases)
            results["part4_injection"]["live"] = injection.run_injection_live(
                target, chosen, client, workflow_models, budget, workdir / "part4")
            results["part6_live_runs"] = live_runs.run_digests(
                client, workflow_models, runs, budget, workdir / "part6")
            results["live_spent_usd"] = round(budget.spent, 4)
    write_results(out_dir, results)
    return results
