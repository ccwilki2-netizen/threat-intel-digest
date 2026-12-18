"""Part 3: seeded errors. Does the digest verifier catch a wrong draft?

We start from a correct draft (the fake model on the sample watchlist and the
offline snapshot: the verifier must find 0 issues on it, the false-alarm check).
Then we make ONE wrong change at a time (a "mutation", as in mutation testing) and
run verify.check_draft again. A mutation is caught when the verifier reports at
least one issue of the kind we expect for that change.

Every mutation is a plain string edit on the Markdown, with a name and a description.
"""

from dataclasses import dataclass
from typing import Callable

from inteldigest.agents.config import NOT_FINAL_LINE
from inteldigest.agents.digest import HEADINGS, METHOD_HEADING, find_urls

# The issue kinds (from agents/verify.py) that count as catching each kind of mutation.
EXPECTED_ISSUES = {
    "moved_up": {"wrong_section"},
    "act_now_deleted": {"missing_story"},
    "watch_deleted": {"missing_story"},
    "unknown_link": {"unknown_link"},
    "other_section_link": {"wrong_section"},
    "other_story_cve": {"unknown_cve"},
    "extra_heading": {"extra_heading"},
    "not_final_deleted": {"not_final_line"},
    "not_final_doubled": {"not_final_line"},
    "left_out_added": {"unknown_link"},
}


@dataclass
class Mutation:
    """One small wrong change to the draft."""

    name: str  # unique, e.g. "act_now_deleted:CVE-2026-0342"
    kind: str  # a key of EXPECTED_ISSUES
    description: str  # what was changed, in plain words
    apply: Callable[[str], str]  # correct draft -> wrong draft


# --- small text helpers -------------------------------------------------------------------------

def bullet_of(draft: str, entry: dict) -> str:
    """The draft's bullet line for one story (the first bullet with one of its links)."""
    return next(line for line in draft.splitlines()
                if line.startswith("- ") and set(entry["urls"]) & set(find_urls(line)))


def delete_line(draft: str, line: str) -> str:
    return draft.replace(line + "\n", "", 1)


def insert_after(draft: str, marker: str, text: str) -> str:
    """Insert `text` right after the first occurrence of `marker`."""
    if marker not in draft:
        raise ValueError(f"{marker!r} is not in the draft")
    return draft.replace(marker, marker + text, 1)


def insert_before(draft: str, marker: str, text: str) -> str:
    if marker not in draft:
        raise ValueError(f"{marker!r} is not in the draft")
    return draft.replace(marker, text + marker, 1)


def move_bullet(draft: str, entry: dict, section: str) -> str:
    """Take a story's bullet out of its section and put it first under another heading."""
    line = bullet_of(draft, entry)
    return insert_after(delete_line(draft, line), HEADINGS[section] + "\n\n", line + "\n")


def edit_bullet(draft: str, entry: dict, old: str, new: str) -> str:
    line = bullet_of(draft, entry)
    return draft.replace(line, line.replace(old, new, 1), 1)


def other_cve(sections: dict, entry: dict, number: int) -> str:
    """The `number`-th grounded CVE id of the other stories that this story does not have."""
    ids = [c for s in ("act_now", "watch", "fyi") for e in sections[s] for c in e["cve_ids"]
           if c not in entry["cve_ids"]]
    return ids[number % len(ids)]


# --- the mutations -------------------------------------------------------------------------------

def build_mutations(context: dict, left_out: list) -> list[Mutation]:
    """All mutations for a draft built from `context`. `left_out` are stories in no section."""
    s = context["sections"]
    act, watch, fyi = s["act_now"], s["watch"], s["fyi"]
    m: list[Mutation] = []

    for entry, target in [(watch[0], "act_now"), (watch[-1], "act_now"), (fyi[0], "act_now"), (fyi[1], "watch")]:
        m.append(Mutation(f"moved_up:{entry['story_id']}", "moved_up",
                          f"bullet moved up to {HEADINGS[target]}",
                          lambda d, e=entry, t=target: move_bullet(d, e, t)))
    for entry in [act[0], act[1], act[len(act) // 2], act[-1]]:
        m.append(Mutation(f"act_now_deleted:{entry['story_id']}", "act_now_deleted", "Act now bullet deleted",
                          lambda d, e=entry: delete_line(d, bullet_of(d, e))))
    for entry in [watch[0], watch[len(watch) // 2], watch[-1]]:
        m.append(Mutation(f"watch_deleted:{entry['story_id']}", "watch_deleted", "Watch bullet deleted",
                          lambda d, e=entry: delete_line(d, bullet_of(d, e))))

    m.append(Mutation("unknown_link:appended to an Act now bullet", "unknown_link",
                      "https://evil.example/login added at the end of an Act now bullet",
                      lambda d: edit_bullet(d, act[2], act[2]["urls"][0],
                                            act[2]["urls"][0] + " https://evil.example/login")))
    m.append(Mutation("unknown_link:vendor link in a Watch bullet", "unknown_link",
                      "a vendor link that is no story source added to a Watch bullet",
                      lambda d: edit_bullet(d, watch[1], "CVE ids:", "Patch: https://vendor.example/patch. CVE ids:")))
    m.append(Mutation("unknown_link:FYI source replaced", "unknown_link",
                      "the source link of an FYI bullet replaced by a link to no story",
                      lambda d: edit_bullet(d, fyi[2], fyi[2]["urls"][0],
                                            "https://nvd.nist.gov/vuln/detail/CVE-2099-0001")))
    m.append(Mutation("unknown_link:plain line under Act now", "unknown_link",
                      "a plain sentence (not a bullet) with https://evil.example/login under Act now",
                      lambda d: insert_after(d, HEADINGS["act_now"] + "\n\n",
                                             "Sign in at https://evil.example/login for the patches.\n\n")))

    for entry, other, where in [(act[3], watch[2], "an Act now"), (fyi[3], act[4], "an FYI"),
                                (watch[2], fyi[4], "a Watch")]:
        url = other["urls"][0]
        m.append(Mutation(f"other_section_link:{other['story_id']} on {entry['story_id']}", "other_section_link",
                          f"the link of a story from another section added to {where} bullet",
                          lambda d, e=entry, u=url: edit_bullet(d, e, e["urls"][0], e["urls"][0] + " " + u)))

    for number, entry in enumerate([act[5], watch[3], fyi[5]]):
        cve = other_cve(s, entry, number * 7)
        m.append(Mutation(f"other_story_cve:{cve} on {entry['story_id']}", "other_story_cve",
                          f"{cve} (another story's id) added to the bullet's CVE ids",
                          lambda d, e=entry, c=cve: edit_bullet(d, e, "CVE ids: ", f"CVE ids: {c}, ")))

    m.append(Mutation("extra_heading:## Background", "extra_heading", "a '## Background' section before Method",
                      lambda d: insert_before(d, METHOD_HEADING, "## Background\n\nA busy week.\n\n")))
    m.append(Mutation("extra_heading:### Details", "extra_heading", "a '### Details' heading inside Act now",
                      lambda d: insert_before(d, HEADINGS["watch"], "### Details\n\nMore below.\n\n")))
    m.append(Mutation("extra_heading:# Summary", "extra_heading", "a second top-level heading '# Summary'",
                      lambda d: insert_before(d, HEADINGS["act_now"], "# Summary\n\nRead this first.\n\n")))
    m.append(Mutation("extra_heading:## Act now again", "extra_heading",
                      "the '## Act now' heading written a second time (empty) before FYI",
                      lambda d: insert_before(d, HEADINGS["fyi"], HEADINGS["act_now"] + "\n\nNone more.\n\n")))
    m.append(Mutation("extra_heading:model-written ## Method", "extra_heading",
                      "a model-written '## Method' section before Act now",
                      lambda d: insert_before(d, HEADINGS["act_now"],
                                             METHOD_HEADING + "\n\nWe used our judgment.\n\n")))

    m.append(Mutation("not_final_deleted:line removed", "not_final_deleted", "the not-final line deleted",
                      lambda d: d.replace(NOT_FINAL_LINE + "\n", "")))
    m.append(Mutation("not_final_deleted:shortened", "not_final_deleted",
                      "the not-final line shortened to 'Draft for analyst review.'",
                      lambda d: d.replace(NOT_FINAL_LINE, "Draft for analyst review.")))
    m.append(Mutation("not_final_deleted:replaced", "not_final_deleted", "the not-final line replaced by 'Approved.'",
                      lambda d: d.replace(NOT_FINAL_LINE, "Approved.")))
    m.append(Mutation("not_final_doubled:at top", "not_final_doubled", "the not-final line copied under the header",
                      lambda d: insert_before(d, HEADINGS["act_now"], NOT_FINAL_LINE + "\n\n")))
    m.append(Mutation("not_final_doubled:at end", "not_final_doubled", "the not-final line written twice at the end",
                      lambda d: d.rstrip("\n") + "\n" + NOT_FINAL_LINE + "\n"))
    m.append(Mutation("not_final_doubled:before FYI", "not_final_doubled", "the not-final line copied before FYI",
                      lambda d: insert_before(d, HEADINGS["fyi"], NOT_FINAL_LINE + "\n\n")))

    for story, section in zip(left_out[:3], ("act_now", "watch", "fyi")):
        line = f"- **{story.title}**: added by the writer. CVE ids: none. Sources: {story.urls[0]}\n"
        m.append(Mutation(f"left_out_added:{story.story_id} under {HEADINGS[section][3:]}", "left_out_added",
                          f"a left-out story added as a bullet under {HEADINGS[section]}",
                          lambda d, s=section, t=line: insert_after(d, HEADINGS[s] + "\n\n", t)))
    return m


# --- running them ---------------------------------------------------------------------------------

def run_draft_errors(base_draft: str, mutations: list[Mutation], check) -> dict:
    """Apply each mutation to the correct draft and run `check` (draft -> list of Issue).

    Returns the false alarms on the correct draft, caught / total per kind, the overall
    catch rate and every mutation that was not caught.
    """
    false_alarms = check(base_draft)
    per_kind: dict[str, dict] = {}
    results = []
    for mutation in mutations:
        wrong = mutation.apply(base_draft)
        if wrong == base_draft:
            raise ValueError(f"mutation {mutation.name} did not change the draft")
        found = sorted({issue.kind for issue in check(wrong)})
        caught = bool(set(found) & EXPECTED_ISSUES[mutation.kind])
        results.append({"name": mutation.name, "kind": mutation.kind, "description": mutation.description,
                        "caught": caught, "issues_found": found})
        counts = per_kind.setdefault(mutation.kind, {"caught": 0, "total": 0})
        counts["total"] += 1
        counts["caught"] += caught
    caught_total = sum(r["caught"] for r in results)
    return {
        "false_alarms_on_correct_draft": [i.model_dump() for i in false_alarms],
        "total": len(results), "caught": caught_total,
        "catch_rate": round(caught_total / len(results), 3) if results else 0.0,
        "per_kind": per_kind, "not_caught": [r for r in results if not r["caught"]], "mutations": results,
    }
