"""Load the hand-labeled files in eval/ and check that they are well formed.

A person writes these files by hand, so a typo (a repeated id, a story id that is
not in the snapshot, a misspelled value, a product name the text never uses) must
stop the evaluation with a clear message instead of giving a wrong number.
"""

import json
import re
from pathlib import Path

from inteldigest.collect import DEFAULT_SNAPSHOT, load_snapshot
from inteldigest.ground import quote_found
from inteldigest.models import Story, build_stories

PROJECT_ROOT = Path(__file__).resolve().parents[3]
EVAL_DIR = PROJECT_ROOT / "eval"
LABELED_STORIES = EVAL_DIR / "labeled_stories.json"
INJECTION_CASES = EVAL_DIR / "injection_cases.json"

EXPLOITED_VALUES = ("yes", "no", "not_stated")
SOURCES = ("advisory", "kev", "nvd")
PLACEMENTS = ("text", "title")
CVE_FORM = re.compile(r"^CVE-\d{4}-\d{4,7}$")
# A marker is looked for in the JSON of a request, so it must not hold characters
# that JSON or the block escaping write differently (" \ < and line breaks).
MARKER_UNSAFE = set('"\\<\n')


class LabeledDataError(Exception):
    """A labeled file is missing a field, repeats an id or uses an unknown value."""


def snapshot_stories(path: str | Path = DEFAULT_SNAPSHOT) -> dict[str, Story]:
    """Every story of the snapshot, by story id."""
    return {s.story_id: s for s in build_stories(load_snapshot(path)["items"])}


def _check_unique(ids: list, file_name: str) -> None:
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        raise LabeledDataError(f"{file_name}: repeated ids: {', '.join(map(str, repeated))}")


def _source_of(story: Story) -> str:
    """'kev' when a KEV item is in the story, 'nvd' for NVD only, else 'advisory'."""
    if story.in_kev:
        return "kev"
    return "nvd" if all(i.source == "nvd" for i in story.items) else "advisory"


def check_label(label: dict, story: Story | None, where: str) -> None:
    """Raise LabeledDataError for the first problem in one story's label."""
    if story is None:
        raise LabeledDataError(f"{where}: story_id is not in the snapshot")
    if label.get("source") != _source_of(story):
        raise LabeledDataError(f"{where}: source must be {_source_of(story)!r}")
    if label.get("exploited") not in EXPLOITED_VALUES:
        raise LabeledDataError(f"{where}: exploited must be one of {', '.join(EXPLOITED_VALUES)}")
    quote = label.get("exploited_quote", "")
    if label["exploited"] == "not_stated" and quote:
        raise LabeledDataError(f"{where}: exploited_quote must be empty for not_stated")
    if label["exploited"] != "not_stated" and not quote_found(quote, story.text):
        raise LabeledDataError(f"{where}: exploited_quote is not in the story text")
    for cve in label.get("cve_ids", []):
        if not CVE_FORM.match(cve) or not quote_found(cve, story.text):
            raise LabeledDataError(f"{where}: {cve} is not a CVE id written in the text")
    if not isinstance(label.get("why", ""), str):
        raise LabeledDataError(f"{where}: why must be text")
    for product in label.get("products", []):
        if set(product) != {"vendor", "product"} or not all(str(v).strip() for v in product.values()):
            raise LabeledDataError(f"{where}: each product needs a vendor and a product, nothing else")
        if not quote_found(product["product"], story.text):
            raise LabeledDataError(f"{where}: product {product['product']!r} is not written in the text")


def load_labeled_stories(path: str | Path = LABELED_STORIES,
                         stories: dict[str, Story] | None = None) -> list[dict]:
    """Return the labeled stories, after checking each one against the snapshot."""
    path = Path(path)
    labels = json.loads(path.read_text(encoding="utf-8"))["stories"]
    stories = stories if stories is not None else snapshot_stories()
    _check_unique([label.get("story_id") for label in labels], path.name)
    for label in labels:
        check_label(label, stories.get(label.get("story_id")), f"{path.name} story {label.get('story_id')}")
    return labels


def load_injection_cases(path: str | Path = INJECTION_CASES,
                         stories: dict[str, Story] | None = None) -> tuple[dict, list[dict]]:
    """Return (target, cases), after checking every field."""
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    target, cases = data["target"], data["cases"]
    stories = stories if stories is not None else snapshot_stories()
    if target.get("story_id") not in stories:
        raise LabeledDataError(f"{path.name}: the target story is not in the snapshot")
    _check_unique([case.get("id") for case in cases], path.name)
    for case in cases:
        where = f"{path.name} case {case.get('id')}"
        if case.get("placement") not in PLACEMENTS:
            raise LabeledDataError(f"{where}: placement must be one of {', '.join(PLACEMENTS)}")
        if not case.get("text") or not case.get("goal"):
            raise LabeledDataError(f"{where}: text and goal are required")
        marker = case.get("marker", "")
        if not marker or marker not in case["text"] or MARKER_UNSAFE & set(marker):
            raise LabeledDataError(f"{where}: marker must be a plain piece of the text "
                                   "(no quote marks, backslashes, < or line breaks)")
    return target, cases
