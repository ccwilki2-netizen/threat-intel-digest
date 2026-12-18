"""The pause for human review, the final digest and the tamper-evident audit log."""

import json

import pytest
from conftest import WATCHLIST, WINDOW, fake_model

from inteldigest import audit
from inteldigest.__main__ import main
from inteldigest.agents.config import NOT_FINAL_LINE
from inteldigest.agents.graph import finalize_review, run_digest
from inteldigest.review import (
    ReviewError, apply_decisions_file, interactive_review, load_review, missing_items,
)

ACT_NOW, WATCH, FYI = "CVE-2099-0001", "CVE-2099-0002", "RSS:cisa:advisory-0003"


@pytest.fixture
def paused(tmp_path, snapshot):
    """A dry run that has stopped at the human_review pause."""
    state = run_digest(fake_model(), WATCHLIST, tmp_path, WINDOW, offline=True, snapshot_path=snapshot)
    return tmp_path, state


def decide(out, *stories):
    review = load_review(out)
    apply_decisions_file(out, review, {"stories": list(stories)}, "Test Analyst")
    return review


def test_digest_stops_at_review_with_every_story(paused):
    out, state = paused
    assert state["review_status"] == "waiting for analyst review"
    assert not (out / "final_digest.md").exists()
    review = load_review(out)
    assert review["analyst"] == "" and [s["story_id"] for s in review["stories"]] == [ACT_NOW, WATCH, FYI]
    must = {s["story_id"]: s["must_decide"] for s in review["stories"]}
    assert must == {ACT_NOW: True, WATCH: False, FYI: False}
    assert missing_items(review) == ["no analyst name (use --analyst)",
                                     f"{ACT_NOW} (act_now): no keep/drop decision"]


def test_finalize_refuses_with_a_list_of_what_is_missing(paused):
    out, _ = paused
    with pytest.raises(ReviewError, match="act_now"):
        finalize_review(out)
    assert main(["finalize", "--out", str(out)]) == 1


def test_a_drop_needs_a_reason_and_a_bad_file_changes_nothing(paused):
    out, _ = paused
    review = load_review(out)
    bad = {"stories": [{"story_id": ACT_NOW, "decision": "keep"},
                       {"story_id": FYI, "decision": "drop", "reason": " "}]}
    with pytest.raises(ReviewError, match="needs a reason"):
        apply_decisions_file(out, review, bad, "Test Analyst")
    with pytest.raises(ReviewError, match="not in review.json"):
        apply_decisions_file(out, review, {"stories": [{"story_id": "nope", "decision": "keep"}]}, "A")
    assert load_review(out)["stories"][0]["decision"] == ""


def test_kept_and_dropped_stories_in_the_final_digest(paused):
    out, _ = paused
    decide(out, {"story_id": ACT_NOW, "decision": "keep"},
           {"story_id": FYI, "decision": "drop", "reason": "duplicate of a vendor notice"})
    state = finalize_review(out)
    final = (out / "final_digest.md").read_text()
    assert f"Approved by Test Analyst on {state['approved_at']}." in final
    assert NOT_FINAL_LINE not in final and "Final: approved by Test Analyst." in final
    body, dropped = final.split("## Dropped by the analyst")
    assert "cisa.gov" not in body and "Initech Releases Payroll Update" not in body
    assert "Initech Releases Payroll Update" in dropped and "duplicate of a vendor notice" in dropped
    assert WATCH in body  # not decided: kept by default
    assert "Act now 1, Watch 1, FYI 0" in final
    with pytest.raises(ReviewError, match="not waiting"):
        finalize_review(out)


def test_the_analyst_cannot_change_a_section_cve_or_link(paused):
    out, _ = paused
    review = decide(out, {"story_id": ACT_NOW, "decision": "keep"})
    review["stories"][1].update(section="act_now", cve_ids=["CVE-2099-7777"],
                                urls=["https://evil.example/"])
    (out / "review.json").write_text(json.dumps(review))
    finalize_review(out)
    final = (out / "final_digest.md").read_text()
    assert "CVE-2099-7777" not in final and "evil.example" not in final
    assert final.index(WATCH) > final.index("## Watch")


def test_a_decision_typed_into_review_json_by_hand_is_refused(paused):
    out, _ = paused
    review = load_review(out)
    review["analyst"] = "Someone"
    review["stories"][0].update(decision="keep", decided_by="Someone", decided_at="x")
    (out / "review.json").write_text(json.dumps(review))
    with pytest.raises(ReviewError, match="does not match the audit log"):
        finalize_review(out)


def test_scripted_terminal_walk_through(paused, capsys):
    out, _ = paused
    answers = iter(["x", "k", "d", "", "not relevant to this client", ""])
    review = load_review(out)
    interactive_review(out, review, "Terminal Analyst", ask=lambda prompt: next(answers))
    decisions = {s["story_id"]: (s["decision"], s["reason"]) for s in load_review(out)["stories"]}
    assert decisions == {ACT_NOW: ("keep", ""), WATCH: ("drop", "not relevant to this client"),
                         FYI: ("", "")}
    assert "Please type k, d or s." in capsys.readouterr().out
    finalize_review(out)
    assert "Approved by Terminal Analyst" in (out / "final_digest.md").read_text()


def test_audit_log_has_every_event_and_detects_tampering(paused):
    out, _ = paused
    decide(out, {"story_id": ACT_NOW, "decision": "keep"})
    finalize_review(out)
    events = [e["event"] for e in audit.read_entries(out)]
    assert events == ["run_started", "collected", "model_call", "model_call", "grounding_result",
                      "verifier_result", "review_requested", "analyst_decision", "finalized"]
    collected = audit.read_entries(out)[1]["details"]
    assert collected["items_per_source"] == {"kev": 1, "rss": 1, "nvd": 3}
    assert main(["audit", "--out", str(out)]) == 0

    final = out / "final_digest.md"
    final.write_text(final.read_text() + "\nedited\n")
    ok, message = audit.verify_log(out)
    assert not ok and "changed after finalizing" in message

    log = out / "audit_log.jsonl"
    lines = log.read_text().splitlines()
    lines[2] = lines[2].replace('"node":"extract"', '"node":"writer"')
    assert '"node":"writer"' in lines[2]  # line 3 (the extract call) now claims to be the writer
    log.write_text("\n".join(lines) + "\n")
    ok, message = audit.verify_log(out)
    assert not ok and message.startswith("line 3")


def test_dry_run_commands_end_to_end(tmp_path, snapshot, capsys):
    out = tmp_path / "out"
    assert main(["digest", "--offline", "--dry-run", "--snapshot", str(snapshot),
                 "--watchlist", str(WATCHLIST), "--out", str(out)]) == 0
    assert "act_now 1, watch 1, fyi 1, left out 1" in capsys.readouterr().out
    decisions = tmp_path / "decisions.json"
    decisions.write_text(json.dumps({"stories": [{"story_id": ACT_NOW, "decision": "keep"}]}))
    assert main(["review", "--out", str(out), "--analyst", "Sample Analyst",
                 "--decisions", str(decisions)]) == 0
    assert main(["finalize", "--out", str(out)]) == 0
    assert main(["audit", "--out", str(out)]) == 0
    assert "Review complete" in capsys.readouterr().out
    assert main(["review", "--out", str(out), "--analyst", "X", "--decisions", str(decisions)]) == 1
