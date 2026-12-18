"""The analyst's review: out/review.json, the decisions in it, and the terminal walk-through.

Flow:
1. `digest` pauses the graph in the human_review node and writes review.json from
   the interrupt value: one item per story in the digest, with empty decision fields.
2. `review` fills the decision fields (one answer at a time, saved after each one)
   and writes one `analyst_decision` line to the audit log per answer.
3. `finalize` checks that nothing is missing and that review.json still matches the
   decisions in the audit log, then resumes the graph with the decisions.

Every act_now story and every story that needs review must get an explicit
decision: keep or drop (a drop needs a reason). Other stories are kept unless
dropped. The analyst cannot change a section, a CVE id or a link: those are
taken from the graph state, never from review.json.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from inteldigest import audit

REVIEW_NAME = "review.json"
WAITING = "waiting for analyst review"
DECISIONS = ("keep", "drop")
ANSWER_FIELDS = ("story_id", "decision", "reason", "decided_by", "decided_at")


class ReviewError(Exception):
    """A decision that cannot be accepted (bad value, reason missing, unknown story...)."""


def build_request(entries: list[dict], notes: dict[str, list[str]], open_issues: list[dict]) -> dict:
    """The stories the analyst sees, built by code from the graph state.

    `entries` are the writer-context entries with their "section"; `notes` maps a story
    id to the grounding problems found for it; `open_issues` are shown for information.
    """
    stories = []
    for e in entries:
        needs_review = bool(notes.get(e["story_id"]))
        stories.append({
            "story_id": e["story_id"], "title": e["title"], "section": e["section"],
            "urls": e["urls"], "cve_ids": e["cve_ids"], "summary": e["summary"],
            "needs_review": needs_review, "review_notes": notes.get(e["story_id"], []),
            "must_decide": e["section"] == "act_now" or needs_review,
            "decision": "", "reason": "", "decided_by": "", "decided_at": "",
        })
    return {"stories": stories, "open_issues": open_issues}


def merge_answer(request: dict, answer: dict) -> dict:
    """Combine the code-built request with the analyst's answer (the resume value).

    Only the analyst-owned fields are taken from the answer. Raises ReviewError if
    the answer is incomplete.
    """
    given = {d["story_id"]: d for d in answer.get("stories", [])}
    merged = {"analyst": answer.get("analyst", ""), "open_issues": request["open_issues"], "stories": [
        dict(item, **{k: given.get(item["story_id"], {}).get(k, "") for k in ANSWER_FIELDS[1:]})
        for item in request["stories"]]}
    missing = missing_items(merged)
    if missing:
        raise ReviewError("the review is not complete: " + "; ".join(missing))
    return merged


def write_review(out_dir: str | Path, review: dict) -> None:
    path = Path(out_dir) / REVIEW_NAME
    path.write_text(json.dumps(review, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_review(out_dir: str | Path) -> dict:
    path = Path(out_dir) / REVIEW_NAME
    if not path.exists():
        raise ReviewError(f"no {REVIEW_NAME} in {out_dir}: run the digest command first")
    return json.loads(path.read_text(encoding="utf-8"))


def missing_items(review: dict) -> list[str]:
    """Everything that still blocks finalizing, in plain English. Empty = complete."""
    missing = []
    if not str(review.get("analyst", "")).strip():
        missing.append("no analyst name (use --analyst)")
    for item in review["stories"]:
        if item["decision"] == "drop" and not item["reason"].strip():
            missing.append(f"{item['story_id']}: dropped without a reason")
        elif item["must_decide"] and item["decision"] not in DECISIONS:
            why = "act_now" if item["section"] == "act_now" else "needs review"
            missing.append(f"{item['story_id']} ({why}): no keep/drop decision")
    return missing


def decision_details(run_id: str, item: dict) -> dict:
    """What the audit log keeps about one decision (never a prompt, never a key)."""
    return {"run_id": run_id, "story_id": item["story_id"], "section": item["section"],
            "decision": item["decision"], "reason": item["reason"]}


def _clean_name(analyst: str) -> str:
    name = " ".join(str(analyst).split())
    if not name:
        raise ReviewError("an analyst name is required")
    return name


def _check(item: dict, decision: str, reason: str) -> None:
    if decision not in DECISIONS:
        raise ReviewError(f"{item['story_id']}: decision must be one of {', '.join(DECISIONS)}")
    if decision == "drop" and not reason.strip():
        raise ReviewError(f"{item['story_id']}: a drop needs a reason")


def decide(out_dir, review: dict, item: dict, analyst: str, decision: str, reason: str = "") -> None:
    """Keep or drop one story; stamp it, save review.json, add it to the audit log."""
    analyst = _clean_name(analyst)
    _check(item, decision, reason)
    item.update(decision=decision, reason=reason.strip(), decided_by=analyst,
                decided_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    review["analyst"] = analyst
    write_review(out_dir, review)
    audit.append_event(out_dir, "analyst_decision", f"analyst:{analyst}",
                       decision_details(review["run_id"], item))


def apply_decisions_file(out_dir, review: dict, decisions: dict, analyst: str) -> int:
    """Apply {"stories": [{"story_id", "decision", "reason"}]} without prompting.

    Every entry is checked before anything is written, so a bad file changes nothing.
    Returns how many decisions were applied.
    """
    _clean_name(analyst)
    stories = {s["story_id"]: s for s in review["stories"]}
    planned = []
    for d in decisions.get("stories", []):
        if d.get("story_id") not in stories:
            raise ReviewError(f"{d.get('story_id')} is not in {REVIEW_NAME}")
        _check(stories[d["story_id"]], d.get("decision", ""), d.get("reason", ""))
        planned.append((stories[d["story_id"]], d))
    for item, d in planned:
        decide(out_dir, review, item, analyst, d["decision"], d.get("reason", ""))
    return len(planned)


def interactive_review(out_dir, review: dict, analyst: str, ask=input) -> None:
    """Walk through every undecided story: required ones first, then the rest.

    Each answer is saved straight away, so the walk-through can be stopped (Ctrl-D,
    Ctrl-C) and continued later. Enter on an optional story keeps it without a record.
    """
    _clean_name(analyst)
    todo = [s for s in review["stories"] if not s["decision"]]
    todo.sort(key=lambda s: not s["must_decide"])
    try:
        for number, item in enumerate(todo, start=1):
            required = "decision required" if item["must_decide"] else "optional"
            print(f"\n[{number}/{len(todo)}] {item['title']} ({item['story_id']})")
            print(f"  Section {item['section']} ({required}); CVE ids: {', '.join(item['cve_ids']) or 'none'}")
            print(f"  Summary: {item['summary']}")
            for note in item["review_notes"]:
                print(f"  Review note: {note}")
            _review_one(out_dir, review, item, analyst, ask)
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. Your answers so far are saved; run review again to continue.")


def _review_one(out_dir, review: dict, item: dict, analyst: str, ask) -> None:
    while True:
        choice = ask("  [k]eep, [d]rop, [s]kip: ").strip().lower()
        if choice == "s" or (choice == "" and not item["must_decide"]):
            return
        if choice == "k":
            decide(out_dir, review, item, analyst, "keep")
            return
        if choice == "d":
            reason = ask("  Reason (e.g. not relevant to this client / duplicate): ").strip()
            while not reason:
                reason = ask("  A reason is required: ").strip()
            decide(out_dir, review, item, analyst, "drop", reason)
            return
        print("  Please type k, d or s.")


def check_against_log(out_dir, review: dict) -> list[str]:
    """Every decision in review.json must equal the last one the audit log holds for it.

    This catches decisions typed into review.json by hand instead of through `review`.
    """
    latest = {}
    for entry in audit.read_entries(out_dir):
        details = entry.get("details", {})
        if entry.get("event") == "analyst_decision" and details.get("run_id") == review["run_id"]:
            latest[details["story_id"]] = (entry["actor"], details)
    problems = []
    for item in review["stories"]:
        if not item["decision"] and item["story_id"] not in latest:
            continue  # an optional story nobody decided on
        expected = (f"analyst:{item['decided_by']}", decision_details(review["run_id"], item))
        if latest.get(item["story_id"]) != expected:
            problems.append(f"{item['story_id']}: review.json does not match the audit log "
                            "(was it edited by hand? use the review command)")
    return problems


def resume_value(review: dict) -> dict:
    """The analyst's answer, as passed to Command(resume=...): analyst-owned fields only."""
    return {"analyst": review["analyst"],
            "stories": [{k: s[k] for k in ANSWER_FIELDS} for s in review["stories"]]}
