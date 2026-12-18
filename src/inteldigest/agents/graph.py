"""The workflow as a LangGraph graph.

    collect -> extract -> ground -> rank -> writer -> verify --(no fixable issues)---> finish
                                              ^         |
                                              +---------+ (fixable issues, revisions < 2)

    finish -> human_review (PAUSES: interrupt) ...analyst decides... -> finalize -> END

collect reads the feeds (or the snapshot) and builds stories; extract (model) pulls
out the facts in batches of up to 8 stories; ground checks them by code; rank gives
each story its section by code; writer (model) drafts the body; verify checks the
draft by code; finish writes out/digest.md.

human_review calls LangGraph's interrupt(): the run stops there and its state is
saved by the SQLite checkpointer in out/checkpoint.sqlite (thread id = run id).
`finalize` builds the graph again, opens the same file and resumes the thread
with Command(resume=<the analyst's decisions>); the finalize node then writes
out/final_digest.md from the kept stories only (code, no model).

If the cost guard trips, no more model calls are made: code builds the body and
the run ends as needs_human.
"""

import operator
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, TypedDict

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from inteldigest import audit
from inteldigest.agents.config import BATCH_SIZE, DEFAULT_CLIENT, MAX_REVISIONS
from inteldigest.agents.digest import context_entry, finish_draft, render_digest_body, render_final_digest
from inteldigest.agents.model import CostLimitError
from inteldigest.agents.prompts import story_data
from inteldigest.agents.schemas import Issue, ProductMention, StoryFacts
from inteldigest.agents.verify import check_draft
from inteldigest.collect import DEFAULT_SNAPSHOT, collect_live, collect_offline, count_by_source
from inteldigest.ground import ground_story
from inteldigest.models import Item, Story, build_stories
from inteldigest.rank import SECTIONS, Aliases, load_watchlist, rank_stories
from inteldigest.review import (
    WAITING, ReviewError, build_request, check_against_log, load_review, merge_answer,
    missing_items, resume_value, write_review,
)

CHECKPOINT_NAME = "checkpoint.sqlite"
DIGEST_NAME = "digest.md"
# The only classes the checkpointer may rebuild when it reads a saved state back.
STATE_CLASSES = [Item, Story, StoryFacts, ProductMention, Issue]
REPORT_ONLY_KINDS = ("injection", "writer_failed")


class DigestState(TypedDict, total=False):
    """Everything the nodes share. Each node returns only the keys it changes."""

    run_id: str  # also the checkpointer's thread id
    window: dict  # {"start": "YYYY-MM-DD", "end": "YYYY-MM-DD"}
    stories: list[Story]
    source_counts: dict
    source_status: dict
    facts: dict[str, StoryFacts]  # after extract: the model's facts; after ground: checked facts
    extract_issues: list[Issue]
    ground_issues: list[Issue]
    ranked: list[dict]
    left_out: int
    context: dict  # what the writer gets: client + the three sections
    info: dict  # numbers for the code-written header
    draft: str
    writer_notes: list[Issue]  # writer problems and injection reports of the current draft
    issues: list[Issue]  # verify result for the current draft
    revisions: int
    status: str  # "verified" or "needs_human"
    halt_reason: str  # set when the cost guard stopped the model calls
    rounds: Annotated[list[dict], operator.add]  # every verify round's issues, kept for the record
    review: dict  # the code-built review items merged with the analyst's decisions
    approved_at: str


def empty_facts(story: Story) -> StoryFacts:
    """Facts for a story the model gave nothing for: no products, the title as summary,
    and only the CVE ids the KEV/NVD entries themselves are about (from the feed, not a model)."""
    cve_ids = sorted({i.cve_id for i in story.items if i.cve_id})
    return StoryFacts(story_id=story.story_id, products=[], cve_ids=cve_ids, exploited="not_stated",
                      exploited_evidence="", summary=story.title)


def fixable(issues: list[Issue]) -> list[Issue]:
    """The issues a rewrite can fix. An injection report is for the human reviewer:
    the writer cannot make it go away, so it is never sent back for a rewrite. A
    failed writer call is not retried either: the code-built body is already used."""
    return [i for i in issues if i.kind not in REPORT_ONLY_KINDS]


def open_issues(state: DigestState) -> list[Issue]:
    """Everything still open when drafting ended."""
    issues = (state.get("issues", []) + state.get("extract_issues", [])
              + state.get("ground_issues", []))
    if state.get("halt_reason"):
        issues = issues + [Issue(kind="run_stopped", text=state["halt_reason"], where="run")]
    return issues


@contextmanager
def open_checkpointer(out_dir: str | Path):
    """The SQLite checkpointer in out/checkpoint.sqlite. It keeps a paused run between
    command-line runs. Only STATE_CLASSES may be rebuilt from it (strict allow-list)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(out_dir / CHECKPOINT_NAME), check_same_thread=False)
    try:
        yield SqliteSaver(conn, serde=JsonPlusSerializer(allowed_msgpack_modules=STATE_CLASSES))
    finally:
        conn.close()


def build_graph(model, watchlist_path, out_dir, offline: bool = False,
                snapshot_path=DEFAULT_SNAPSHOT, cache_dir="cache", client: str = DEFAULT_CLIENT,
                checkpointer=None):
    """Build and compile the graph. `model` is a ClaudeModel or a FakeModel.

    When the graph is rebuilt only to resume a paused run, model and watchlist_path
    can be None: the nodes that use them already ran and are not run again.
    """
    out_dir = Path(out_dir)

    def collect(state: DigestState) -> dict:
        start, end = state["window"]["start"], state["window"]["end"]
        if offline:
            items, status = collect_offline(snapshot_path, start, end)
        else:
            items, status = collect_live(start, end, cache_dir)
        return {"stories": build_stories(items), "source_counts": count_by_source(items),
                "source_status": status, "halt_reason": "", "revisions": 0}

    def extract(state: DigestState) -> dict:
        stories = state["stories"]
        facts, issues = {}, []

        def ask(batch: list) -> tuple[list, str]:
            """One request. Returns the stories it did not answer, and why when the whole answer failed."""
            result = model.extract([story_data(s) for s in batch])
            if result.output is None:
                return batch, result.problem
            issues.extend(Issue(kind="injection", text=w, where="extract") for w in result.output.data_warnings)
            issues.extend(Issue(kind="data_note", text=n, where="extract") for n in result.output.data_notes)
            wanted = {s.story_id for s in batch}
            facts.update({f.story_id: f for f in result.output.stories if f.story_id in wanted})
            return [s for s in batch if s.story_id not in facts], ""

        for first in range(0, len(stories), BATCH_SIZE):
            batch = stories[first:first + BATCH_SIZE]
            try:
                missing, problem = ask(batch)
                if missing and (not problem or len(batch) > 1):
                    # A model sometimes answers only part of a batch, and a long batch can be cut off.
                    # Ask once more: in two halves when the whole answer failed, and one story at a
                    # time when stories were skipped, so that text in one story (an attack, for
                    # example) cannot take its neighbours' answers with it a second time.
                    middle = (len(missing) + 1) // 2
                    parts = [missing[:middle], missing[middle:]] if problem else [[s] for s in missing]
                    issues.append(Issue(kind="data_note", where="extract", text=(
                        f"asked again for {len(missing)} of {len(batch)} stories "
                        + (f"({problem})" if problem else "(the first answer skipped them)"))))
                    missing, problems = [], []
                    for part in parts:
                        left, why = ask(part)
                        missing += left
                        problems += [why] * bool(why)
                    problem = "; ".join(dict.fromkeys(problems))
            except CostLimitError as error:
                issues += [Issue(kind="not_extracted", text="cost limit reached", where=s.story_id)
                           for s in stories[first:] if s.story_id not in facts]
                return {"facts": facts, "extract_issues": issues, "halt_reason": str(error)}
            issues += [Issue(kind="extraction_failed", text=problem, where=s.story_id) if problem else
                       Issue(kind="no_extraction", text="the model returned nothing for this story, twice",
                             where=s.story_id) for s in missing]
        return {"facts": facts, "extract_issues": issues}

    def ground(state: DigestState) -> dict:
        checked, issues = {}, []
        for story in state["stories"]:
            facts = state["facts"].get(story.story_id) or empty_facts(story)
            checked[story.story_id], found = ground_story(story, facts)
            issues += found
        return {"facts": checked, "ground_issues": issues}

    def rank(state: DigestState) -> dict:
        watchlist = load_watchlist(watchlist_path)
        ranked, left_out = rank_stories(state["stories"], state["facts"], watchlist, Aliases.from_file())
        by_id = {s.story_id: s for s in state["stories"]}
        sections = {s: [context_entry(by_id[r["story_id"]], state["facts"][r["story_id"]], r)
                        for r in ranked if r["section"] == s] for s in SECTIONS}
        info = {"client": client, "window": state["window"], "source_counts": state["source_counts"],
                "stories": len(state["stories"]), "left_out": left_out,
                "section_counts": {s: len(sections[s]) for s in SECTIONS}}
        return {"ranked": ranked, "left_out": left_out, "info": info,
                "context": {"client": client, "sections": sections}}

    def writer(state: DigestState) -> dict:
        issues = fixable(state.get("issues", []))
        revisions = state["revisions"] + (1 if issues else 0)
        plain = finish_draft(render_digest_body(state["context"]), state["info"])
        if state.get("halt_reason"):
            return {"draft": plain, "writer_notes": [], "revisions": revisions}
        try:
            result = model.write_digest(state["context"], issues, state.get("draft", ""))
        except CostLimitError as error:
            return {"draft": plain, "writer_notes": [], "revisions": revisions, "halt_reason": str(error)}
        if result.output is None:
            note = Issue(kind="writer_failed", where="writer",
                         text=f"{result.problem}: the plain code-built body is used")
            return {"draft": plain, "writer_notes": [note], "revisions": revisions}
        notes = [Issue(kind="injection", text=w, where="writer") for w in result.output.data_warnings]
        return {"draft": finish_draft(result.output.markdown, state["info"]),
                "writer_notes": notes, "revisions": revisions}

    def verify(state: DigestState) -> dict:
        issues = check_draft(state["draft"], state["context"]) + state.get("writer_notes", [])
        return {"issues": issues,
                "rounds": [{"draft": state["revisions"], "issues": [i.model_dump() for i in issues]}]}

    def finish(state: DigestState) -> dict:
        problems = open_issues(state)
        # A data note (a typo in a feed, a cut-off text) is shown to the analyst but is not a
        # problem of the run: only the other kinds decide the status.
        status = "needs_human" if any(i.kind != "data_note" for i in problems) else "verified"
        draft = state["draft"]
        if problems:
            notes = ["", "## Review notes (open issues)", ""]
            notes += [f"- [{i.kind}] {i.text} ({i.where})" for i in problems]
            draft = draft.rstrip("\n") + "\n" + "\n".join(notes) + "\n"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / DIGEST_NAME).write_text(draft, encoding="utf-8")
        return {"status": status}

    def human_review(state: DigestState) -> dict:
        """Pause for the analyst. interrupt() stops the run here and hands `request` to
        the caller; when the run is resumed with Command(resume=answer), interrupt()
        returns `answer` and this node runs again from the top (it has no side effects)."""
        notes: dict[str, list[str]] = {}
        for issue in state.get("extract_issues", []) + state.get("ground_issues", []):
            notes.setdefault(issue.where, []).append(f"[{issue.kind}] {issue.text}")
        entries = [dict(e, section=s) for s in SECTIONS for e in state["context"]["sections"][s]]
        request = build_request(entries, notes, [i.model_dump() for i in open_issues(state)])
        answer = interrupt(request)
        return {"review": merge_answer(request, answer)}

    def finalize(state: DigestState) -> dict:
        """Write out/final_digest.md by code from the kept stories only."""
        approved_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        text = render_final_digest(state["review"], state["info"], state["context"], state["draft"],
                                   use_draft=not state["issues"], approved_at=approved_at)
        (out_dir / audit.FINAL_DIGEST_NAME).write_text(text, encoding="utf-8")
        return {"approved_at": approved_at}

    def after_verify(state: DigestState) -> str:
        if state.get("halt_reason") or not fixable(state["issues"]):
            return "finish"
        return "writer" if state["revisions"] < MAX_REVISIONS else "finish"

    graph = StateGraph(DigestState)
    for name, node in [("collect", collect), ("extract", extract), ("ground", ground), ("rank", rank),
                       ("writer", writer), ("verify", verify), ("finish", finish),
                       ("human_review", human_review), ("finalize", finalize)]:
        graph.add_node(name, node)
    for first, second in [(START, "collect"), ("collect", "extract"), ("extract", "ground"),
                          ("ground", "rank"), ("rank", "writer"), ("writer", "verify"),
                          ("finish", "human_review"), ("human_review", "finalize"), ("finalize", END)]:
        graph.add_edge(first, second)
    graph.add_conditional_edges("verify", after_verify, {"writer": "writer", "finish": "finish"})
    return graph.compile(checkpointer=checkpointer)


def run_digest(model, watchlist_path, out_dir, window: dict, **options) -> dict:
    """Run the graph until it pauses for the analyst. Returns the state.

    Writes out/digest.md (draft), out/review.json (from the interrupt value) and the
    audit log events of the run. If a model call fails, the run_failed event is logged.
    """
    out_dir = Path(out_dir)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    config = {"configurable": {"thread_id": run_id}}
    with open_checkpointer(out_dir) as saver:
        graph = build_graph(model, watchlist_path, out_dir, checkpointer=saver, **options)
        try:
            state = graph.invoke({"run_id": run_id, "window": window, "rounds": []}, config)
        except Exception as error:
            audit.append_event(out_dir, "run_failed", "system",
                               {"run_id": run_id, "error": type(error).__name__})
            raise
    request = state.pop("__interrupt__")[0].value  # the graph is paused in human_review
    write_review(out_dir, {"run_id": run_id, "status": WAITING, "analyst": "", **request})
    audit_run(out_dir, run_id, model, state, watchlist_path, options.get("offline", False))
    state["review_status"] = WAITING
    return state


def audit_run(out_dir: Path, run_id: str, model, state: dict, watchlist_path, offline: bool) -> None:
    """Add the events of one `digest` run to the audit log, in the order they happened.

    No prompt and no key is ever written: CallRecord holds neither.
    """
    audit.append_event(out_dir, "run_started", "system", {
        "run_id": run_id, "window": state["window"], "feed_mode": "offline" if offline else "live",
        "model": model.model, "watchlist_file": Path(watchlist_path).name,
        "watchlist_sha256": audit.sha256_file(watchlist_path)})
    audit.append_event(out_dir, "collected", "system", {
        "run_id": run_id, "items_per_source": state["source_counts"],
        "source_status": state["source_status"], "stories": len(state["stories"])})
    for call in model.calls:
        audit.append_event(out_dir, "model_call", f"model:{call.model}", dict(vars(call), run_id=run_id))
    problems = state["extract_issues"] + state["ground_issues"]
    audit.append_event(out_dir, "grounding_result", "system", {
        "run_id": run_id, "stories_needing_review": len({i.where for i in problems}),
        "issues": [i.model_dump() for i in problems]})
    audit.append_event(out_dir, "verifier_result", "system", {
        "run_id": run_id, "status": state["status"], "revisions": state["revisions"],
        "issues_found": sum(len(r["issues"]) for r in state["rounds"]),
        "open_issues": [i.model_dump() for i in state["issues"]]})
    audit.append_event(out_dir, "review_requested", "system", {
        "run_id": run_id, "sections": state["info"]["section_counts"], "left_out": state["left_out"],
        "draft_sha256": audit.sha256_file(out_dir / DIGEST_NAME)})


def finalize_review(out_dir) -> dict:
    """Resume the paused run with the analyst's decisions; finalize writes final_digest.md.

    Refuses (ReviewError, listing every reason) when a decision or the analyst name is
    missing, when review.json does not match the audit log, or when the run is not
    waiting for review. Returns the final state.
    """
    out_dir = Path(out_dir)
    review = load_review(out_dir)
    problems = missing_items(review)
    if problems:
        raise ReviewError("cannot finalize yet:\n- " + "\n- ".join(problems))
    problems = check_against_log(out_dir, review)
    if problems:
        raise ReviewError("cannot finalize:\n- " + "\n- ".join(problems))

    config = {"configurable": {"thread_id": review["run_id"]}}
    with open_checkpointer(out_dir) as saver:
        graph = build_graph(None, None, out_dir, checkpointer=saver)  # a NEW graph object
        if graph.get_state(config).next != ("human_review",):
            raise ReviewError(f"run {review['run_id']} is not waiting for review "
                              "(already finalized, or not in this out folder)")
        state = graph.invoke(Command(resume=resume_value(review)), config)

    review["status"] = "finalized"
    write_review(out_dir, review)
    decisions = [s["decision"] for s in review["stories"]]
    audit.append_event(out_dir, "finalized", f"analyst:{review['analyst']}", {
        "run_id": review["run_id"], "approved_at": state["approved_at"],
        "kept": len(decisions) - decisions.count("drop"), "dropped": decisions.count("drop"),
        "final_digest_sha256": audit.sha256_file(out_dir / audit.FINAL_DIGEST_NAME)})
    return state
