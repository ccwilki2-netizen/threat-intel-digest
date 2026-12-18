"""Command line: python -m inteldigest collect|digest|review|finalize|audit|eval ...

`collect` runs the three collectors (or reads the snapshot) and prints counts;
`--save-snapshot` writes data/snapshots/snapshot.json. `digest` runs the workflow
(`--dry-run` uses the fake model: no API calls, no key) and pauses for the
analyst. `review` records the analyst's decisions, `finalize` resumes the paused
run to write the final digest, and `audit` verifies the tamper-evident audit log.
`eval` measures extraction and the safeguards (free; `--live` adds the paid parts).

Exit codes: 0 = success, 1 = the run failed, 2 = wrong command-line arguments.
"""

import argparse
import json
import sys
from datetime import date, datetime, timedelta, timezone

from inteldigest.agents.config import DEFAULT_CLIENT, DEFAULT_MAX_COST, DEFAULT_MODEL
from inteldigest.collect import (
    DEFAULT_SNAPSHOT, SnapshotError, collect_live, collect_offline, count_by_source,
    load_snapshot, save_snapshot,
)
from inteldigest.feeds.http import FeedError
from inteldigest.models import build_stories


def add_window_options(command) -> None:
    command.add_argument("--start", default=None, help="first day, YYYY-MM-DD (UTC)")
    command.add_argument("--end", default=None, help="last day, YYYY-MM-DD (UTC)")
    command.add_argument("--offline", action="store_true", help="read the snapshot, no network")
    command.add_argument("--snapshot", default=str(DEFAULT_SNAPSHOT), help="snapshot file")
    command.add_argument("--cache", default="cache", help="cache folder for live runs")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="inteldigest", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    collect_cmd = commands.add_parser("collect", help="gather the advisories of a window (no model)")
    add_window_options(collect_cmd)
    collect_cmd.add_argument("--refresh", action="store_true", help="ignore the cache, download again")
    collect_cmd.add_argument("--save-snapshot", action="store_true",
                             help="write the (trimmed) live result to the snapshot file")

    digest_cmd = commands.add_parser("digest", help="draft and check the digest, then pause for review")
    add_window_options(digest_cmd)
    digest_cmd.add_argument("--watchlist", required=True, help="path to the watchlist CSV")
    digest_cmd.add_argument("--client", default=DEFAULT_CLIENT, help="client name for the title")
    digest_cmd.add_argument("--out", default="out", help="folder for digest.md, review.json, audit_log.jsonl")
    digest_cmd.add_argument("--dry-run", action="store_true", help="use the fake model: no API calls, no key")
    digest_cmd.add_argument("--extract-model", default=DEFAULT_MODEL, help="model id for extraction")
    digest_cmd.add_argument("--writer-model", default=DEFAULT_MODEL, help="model id for the writer")
    digest_cmd.add_argument("--max-cost", type=float, default=DEFAULT_MAX_COST,
                            help="stop before a model call that could take the estimated cost past this (dollars)")

    review_cmd = commands.add_parser("review", help="the analyst keeps or drops each story")
    review_cmd.add_argument("--out", default="out", help="folder with review.json")
    review_cmd.add_argument("--analyst", required=True, help="the analyst's name (recorded with every decision)")
    review_cmd.add_argument("--decisions", default=None, help="apply a JSON file of decisions instead of asking")

    finalize_cmd = commands.add_parser("finalize", help="resume the paused run and write final_digest.md")
    finalize_cmd.add_argument("--out", default="out", help="folder with review.json and checkpoint.sqlite")

    audit_cmd = commands.add_parser("audit", help="verify the audit log hash chain and the final digest")
    audit_cmd.add_argument("--out", default="out", help="folder with audit_log.jsonl")

    eval_cmd = commands.add_parser("eval", help="measure extraction and the safeguards; "
                                                 "writes results.json and report.md")
    eval_cmd.add_argument("--out", default="eval_out", help="folder for results.json and report.md")
    eval_cmd.add_argument("--live", action="store_true",
                          help="also run the paid parts with the real model (needs a key, costs money)")
    eval_cmd.add_argument("--models", default="",
                          help="models to compare for extraction with --live, e.g. claude-haiku-5-5,claude-opus-5-5 "
                               "(default: haiku, sonnet and opus 5.5)")
    eval_cmd.add_argument("--runs", type=int, default=3, help="live digest runs (only with --live)")
    eval_cmd.add_argument("--max-cost", type=float, default=3.00,
                          help="spending limit for all live parts together (dollars)")
    eval_cmd.add_argument("--live-cases", default="",
                          help="injection case ids to run live, e.g. I01,I05 (default: all; 'none' for none)")
    eval_cmd.add_argument("--extract-model", default=DEFAULT_MODEL, help="extraction model of the live workflow runs")
    eval_cmd.add_argument("--writer-model", default=DEFAULT_MODEL, help="writer model of the live workflow runs")
    return parser


def choose_window(args) -> dict:
    """--start/--end; if missing: the snapshot's window offline, the last 7 days live."""
    if args.start and args.end:
        start, end = args.start, args.end
    elif args.offline:
        window = load_snapshot(args.snapshot)["window"]
        start, end = args.start or window["start"], args.end or window["end"]
    else:
        today = datetime.now(timezone.utc).date()
        start, end = args.start or (today - timedelta(days=7)).isoformat(), args.end or today.isoformat()
    for value in (start, end):
        date.fromisoformat(value)  # raises ValueError on a bad date
    if start > end:
        raise ValueError("--start is after --end")
    return {"start": start, "end": end}


def run_collect_command(args) -> int:
    """The `collect` command: counts per source and the number of stories."""
    window = choose_window(args)
    if args.offline:
        items, status = collect_offline(args.snapshot, window["start"], window["end"])
    else:
        items, status = collect_live(window["start"], window["end"], args.cache, args.refresh)
        if args.save_snapshot:
            items = save_snapshot(args.snapshot, window["start"], window["end"], items, status)
            print(f"Wrote {args.snapshot}")
    counts = count_by_source(items)
    print(f"Window {window['start']} to {window['end']}")
    for source, count in counts.items():
        print(f"  {source}: {count} items ({status.get(source, 'not collected')})")
    print(f"Stories: {len(build_stories(items))}")
    return 0


def run_digest_command(args) -> int:
    """The `digest` command: build the model (real or fake), run the graph, print a summary."""
    import anthropic

    from inteldigest.agents.credentials import CredentialsError, load_api_key
    from inteldigest.agents.graph import run_digest
    from inteldigest.agents.model import ClaudeModel, FakeModel, ModelCallError
    from inteldigest.rank import load_watchlist

    try:
        window = choose_window(args)
        watchlist = load_watchlist(args.watchlist)
        if args.dry_run:
            model = FakeModel([(row.vendor, row.product) for row in watchlist])
        else:
            client = anthropic.Anthropic(api_key=load_api_key())
            model = ClaudeModel(client, {"extract": args.extract_model, "writer": args.writer_model},
                                args.max_cost)
        state = run_digest(model, args.watchlist, args.out, window, offline=args.offline,
                           snapshot_path=args.snapshot, cache_dir=args.cache, client=args.client)
    except (CredentialsError, ModelCallError, FeedError, SnapshotError, FileNotFoundError,
            ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    sections = state["info"]["section_counts"]
    cost = sum(c.cost_usd for c in model.calls)
    print("\n".join([
        f"Threat intel digest ({'dry run, fake model' if args.dry_run else model.model})",
        f"Window:          {window['start']} to {window['end']}, {len(state['stories'])} stories",
        f"Sections:        act_now {sections['act_now']}, watch {sections['watch']}, "
        f"fyi {sections['fyi']}, left out {state['left_out']}",
        f"Grounding:       {len(state['ground_issues'])} fields removed or replaced",
        f"Revisions:       {state['revisions']}",
        f"Status:          {state['status']}",
        f"Model calls:     {len(model.calls)}, estimated cost ${cost:.4f}",
        f"Wrote {args.out}/digest.md, review.json and audit_log.jsonl",
        f"Next: python -m inteldigest review --out {args.out} --analyst \"<your name>\"",
    ]))
    return 0


def run_review_command(args) -> int:
    """The `review` command: a decisions file, or the walk-through in the terminal."""
    from inteldigest.review import (
        ReviewError, apply_decisions_file, interactive_review, load_review, missing_items,
    )

    try:
        review = load_review(args.out)
        if review.get("status") == "finalized":
            raise ReviewError("this review is already finalized")
        if args.decisions:
            with open(args.decisions, encoding="utf-8") as handle:
                count = apply_decisions_file(args.out, review, json.load(handle), args.analyst)
            print(f"Applied {count} decisions from {args.decisions}")
        else:
            interactive_review(args.out, review, args.analyst)
    except (ReviewError, FileNotFoundError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    missing = missing_items(review)
    if missing:
        print(f"Still open ({len(missing)}):\n- " + "\n- ".join(missing))
    else:
        print(f"Review complete. Next: python -m inteldigest finalize --out {args.out}")
    return 0


def run_finalize_command(args) -> int:
    """The `finalize` command: refuse with reasons, or resume the graph and write the final digest."""
    from inteldigest.agents.graph import finalize_review
    from inteldigest.review import ReviewError

    try:
        state = finalize_review(args.out)
    except ReviewError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    dropped = sum(s["decision"] == "drop" for s in state["review"]["stories"])
    print(f"Final digest approved by {state['review']['analyst']} on {state['approved_at']}: "
          f"{len(state['review']['stories']) - dropped} kept, {dropped} dropped.")
    print(f"Wrote {args.out}/final_digest.md and added the finalized event to audit_log.jsonl")
    return 0


def run_audit_command(args) -> int:
    """The `audit` command: OK (exit 0) or the first broken line (exit 1)."""
    from inteldigest.audit import verify_log

    ok, message = verify_log(args.out)
    print(message if ok else f"BROKEN: {message}")
    return 0 if ok else 1


def split_list(text: str) -> list[str]:
    """'a, b,,c' -> ['a', 'b', 'c']."""
    return [part.strip() for part in text.split(",") if part.strip()]


def run_eval_command(args) -> int:
    """The `eval` command: the free parts always; the paid parts only with --live and a key."""
    import anthropic

    from inteldigest.agents.credentials import CredentialsError, load_api_key
    from inteldigest.evaluation.labeled import LabeledDataError
    from inteldigest.evaluation.report import terminal_table
    from inteldigest.evaluation.runner import run_evaluation

    if args.runs < 0 or args.max_cost < 0:
        print("Error: --runs and --max-cost must not be negative", file=sys.stderr)
        return 2
    client = None
    if args.live:
        try:
            client = anthropic.Anthropic(api_key=load_api_key())
        except CredentialsError as error:
            print(f"Error: --live needs an API key: {error}", file=sys.stderr)
            return 1
    try:
        results = run_evaluation(args.out, client=client, models=split_list(args.models),
                                 extract_model=args.extract_model, writer_model=args.writer_model,
                                 runs=args.runs, max_cost=args.max_cost, live_cases=split_list(args.live_cases))
    except (LabeledDataError, SnapshotError, FileNotFoundError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    print(terminal_table(results))
    out = args.out.rstrip("/") or "."
    print(f"Wrote {out}/results.json and {out}/report.md")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "collect":
        try:
            return run_collect_command(args)
        except (SnapshotError, ValueError) as error:
            print(f"Error: {error}", file=sys.stderr)
            return 1
    handlers = {"digest": run_digest_command, "review": run_review_command,
                "finalize": run_finalize_command, "audit": run_audit_command, "eval": run_eval_command}
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
