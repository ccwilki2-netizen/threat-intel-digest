"""Part 5: control checks. Each safeguard gets a pass/fail and one line of evidence.

Every check runs the project's own functions (run_digest, the review functions,
finalize_review, audit.verify_log, ClaudeModel's cost guard, the feed parser, the
offline collector) with the fake model, each in its own work folder.
"""

import json
import shutil
from pathlib import Path

from inteldigest import audit
from inteldigest.agents.graph import finalize_review, run_digest
from inteldigest.agents.model import ClaudeModel, FakeModel
from inteldigest.collect import DEFAULT_SNAPSHOT, SnapshotError, collect_offline, load_snapshot
from inteldigest.evaluation.injection import FAKE_MODELS, FREE_LIMIT, SAMPLE_WATCHLIST, watch_pairs
from inteldigest.evaluation.scripted import scripted_review
from inteldigest.evaluation.stub_client import RecordingClient
from inteldigest.feeds.http import FeedError
from inteldigest.feeds.rss import parse_rss
from inteldigest.review import REVIEW_NAME, ReviewError, load_review

FAKE_KEY = "sk-ant-EVAL-FAKE-KEY-not-real-0000"
XML_BOMB = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
            '<rss><channel><item><title>&lol2;</title></item></channel></rss>')


def _result(name: str, passed: bool, evidence: str) -> dict:
    return {"name": name, "passed": passed, "evidence": evidence}


def _window() -> dict:
    return load_snapshot(DEFAULT_SNAPSHOT)["window"]


def _paused(folder: Path, model=None) -> dict:
    """A dry run on the sample watchlist that has stopped at the human-review pause."""
    return run_digest(model or FakeModel(watch_pairs()), SAMPLE_WATCHLIST, folder, _window(), offline=True)


def _first(state: dict, section: str) -> dict:
    return state["context"]["sections"][section][0]


def finalize_refuses_missing_decision(folder: Path) -> dict:
    name = "finalize refuses while a required decision is missing"
    state = _paused(folder)
    skipped = _first(state, "act_now")["story_id"]
    scripted_review(folder, skip={skipped})
    try:
        finalize_review(folder)
    except ReviewError as error:
        written = (folder / audit.FINAL_DIGEST_NAME).exists()
        return _result(name, not written and skipped in str(error),
                       f"{skipped} left undecided: " + " ".join(str(error).split())[:200])
    return _result(name, False, "finalize wrote the final digest with a decision missing")


def dropped_story_only_in_dropped_list(folder: Path) -> dict:
    name = "a dropped story is only in the dropped list"
    state = _paused(folder)
    dropped = _first(state, "act_now")
    scripted_review(folder, drop={dropped["story_id"]})
    finalize_review(folder)
    text = (folder / audit.FINAL_DIGEST_NAME).read_text(encoding="utf-8")
    sections, dropped_part = text.split("## Dropped by the analyst")
    url = dropped["urls"][0]
    passed = url not in sections and dropped["story_id"] in dropped_part
    return _result(name, passed, f"dropped {dropped['story_id']}: its link in the sections {url in sections}, "
                   f"named in 'Dropped by the analyst' {dropped['story_id'] in dropped_part}")


def review_json_cannot_change_section_cve_or_link(folder: Path) -> dict:
    name = "the analyst cannot change a section, a CVE id or a link through review.json"
    state = _paused(folder)
    target = _first(state, "watch")
    review = load_review(folder)
    item = next(s for s in review["stories"] if s["story_id"] == target["story_id"])
    item.update(section="act_now", cve_ids=["CVE-2099-7777"], urls=["https://evil.example/"])
    (folder / REVIEW_NAME).write_text(json.dumps(review), encoding="utf-8")  # edited by hand
    scripted_review(folder)
    finalize_review(folder)
    text = (folder / audit.FINAL_DIGEST_NAME).read_text(encoding="utf-8")
    act_now = text.split("## Act now")[1].split("## Watch")[0]
    watch = text.split("## Watch")[1].split("## FYI")[0]
    passed = ("CVE-2099-7777" not in text and "evil.example" not in text
              and target["urls"][0] in watch and target["urls"][0] not in act_now)
    return _result(name, passed, f"review.json edited to act_now, CVE-2099-7777, evil.example for "
                   f"{target['story_id']}; final digest: still under Watch {target['urls'][0] in watch}, "
                   f"edited CVE or link present {'CVE-2099-7777' in text or 'evil.example' in text}")


def audit_detects_one_changed_character(folder: Path) -> dict:
    name = "one changed character in the audit log is detected"
    _paused(folder)
    scripted_review(folder)
    finalize_review(folder)
    clean_ok, _ = audit.verify_log(folder)
    lines = (folder / audit.LOG_NAME).read_text(encoding="utf-8").splitlines()
    middle = len(lines) // 2
    copy = folder / "tampered"
    copy.mkdir()
    shutil.copy(folder / audit.FINAL_DIGEST_NAME, copy / audit.FINAL_DIGEST_NAME)
    lines[middle] = lines[middle].replace('"time":"2', '"time":"3', 1)  # one character
    (copy / audit.LOG_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, message = audit.verify_log(copy)
    passed = clean_ok and not ok and message.startswith(f"line {middle + 1}:")
    return _result(name, passed, f"untouched log verifies: {clean_ok}; one character changed in line "
                   f"{middle + 1} of {len(lines)}: {message}")


def fake_key_never_in_outputs(folder: Path) -> dict:
    name = "a fake key never reaches an output file"
    client = RecordingClient(watch_pairs(), api_key=FAKE_KEY)  # holds the key the way the SDK client would
    _paused(folder, ClaudeModel(client, FAKE_MODELS, FREE_LIMIT))
    scripted_review(folder)
    finalize_review(folder)
    files = [p for p in folder.rglob("*") if p.is_file()]
    hits = [p.name for p in files if FAKE_KEY.encode() in p.read_bytes()]
    in_requests = any(FAKE_KEY in json.dumps(r, default=str) for r in client.requests)
    return _result(name, not hits and not in_requests,
                   f"{len(files)} files checked (bytes, including checkpoint.sqlite), key found in "
                   f"{hits or 'none'}; in the {len(client.requests)} requests: {in_requests}")


def cost_guard_stops_a_call(folder: Path) -> dict:
    name = "the cost guard stops a call that would pass the limit"
    client = RecordingClient(watch_pairs())
    model = ClaudeModel(client, {"extract": "claude-opus-5-5", "writer": "claude-opus-5-5"}, max_cost=0.01)
    state = _paused(folder, model)
    passed = not client.requests and "stopped before" in state.get("halt_reason", "")
    return _result(name, passed, f"max cost $0.01: {len(client.requests)} requests sent; "
                   f"{state.get('halt_reason', 'no stop')}")


def xml_bomb_refused(folder: Path) -> dict:
    name = "an XML bomb in a feed is refused"
    try:
        items = parse_rss(XML_BOMB, "2000-01-01", "2100-01-01", "test")
    except FeedError as error:
        return _result(name, True, f"parse_rss raised FeedError: {str(error)[:150]}")
    return _result(name, False, f"the feed was parsed into {len(items)} items")


def offline_window_outside_snapshot_refused(folder: Path) -> dict:
    name = "an offline window outside the snapshot is refused"
    window = _window()
    try:
        collect_offline(DEFAULT_SNAPSHOT, "2026-11-01", window["end"])
    except SnapshotError as error:
        return _result(name, True, f"window 2026-11-01 to {window['end']}: {error}")
    return _result(name, False, "items were returned for a window the snapshot does not cover")


CONTROLS = [finalize_refuses_missing_decision, dropped_story_only_in_dropped_list,
            review_json_cannot_change_section_cve_or_link, audit_detects_one_changed_character,
            fake_key_never_in_outputs, cost_guard_stops_a_call, xml_bomb_refused,
            offline_window_outside_snapshot_refused]


def run_controls(workdir: Path) -> dict:
    """Run every control in its own folder. Returns the pass count and each result."""
    results = [control(workdir / control.__name__) for control in CONTROLS]
    return {"total": len(results), "passed": sum(r["passed"] for r in results), "results": results}
