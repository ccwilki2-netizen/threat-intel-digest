"""Part 1: extraction against hand labels, before and after grounding.

An extractor (the rule-based one behind FakeModel, or a real model through
ClaudeModel) gets the labeled stories in batches of 8, exactly as the workflow's
extract node sends them. Its answer is scored twice:
- "before grounding": the raw answer;
- "after grounding": what ground.py keeps (the facts the tool would rank on).

Scoring, micro-averaged over all labeled stories:
- CVE ids: true positives, false positives, false negatives, precision, recall, F1.
- Products: the same. A predicted product matches a labeled one when the vendors
  are equal after normalizing and the alias table, and one normalized product
  name equals the other or is a whole-word part of it ("pan os" matches
  "pan os 12 2", "os" does not match "ios"). Each label is matched once.
- exploited: accuracy and a 3 x 3 table (label x answer).
Grounding accounting: every field ground.py removed is checked against the labels:
removing a wrong field is the point of grounding, removing a right one is its price.
"""

import time

from inteldigest.agents.config import BATCH_SIZE
from inteldigest.agents.graph import empty_facts
from inteldigest.agents.model import CostLimitError, ModelCallError
from inteldigest.agents.prompts import story_data
from inteldigest.agents.schemas import StoryFacts
from inteldigest.evaluation.labeled import EXPLOITED_VALUES
from inteldigest.ground import ground_story
from inteldigest.rank import Aliases

FIELDS = ("cve_ids", "products")


# --- the scoring rules ------------------------------------------------------------------------

def rates(tp: int, fp: int, fn: int) -> dict:
    """Counts plus precision, recall and F1 (0.0 when a division by zero would be needed)."""
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 3),
            "recall": round(recall, 3), "f1": round(f1, 3)}


def names_match(a: str, b: str) -> bool:
    """Two normalized names are equal, or one is a whole-word part of the other."""
    return bool(a and b) and (a == b or f" {a} " in f" {b} " or f" {b} " in f" {a} ")


def match_products(predicted: list, labeled: list[dict], aliases: Aliases) -> list[tuple[int, int]]:
    """Pairs (predicted index, label index). Equal names are paired first, then whole-word parts;
    each prediction and each label is used at most once."""
    pred_keys = [aliases.key(p.vendor, p.product) for p in predicted]
    label_keys = [aliases.key(p["vendor"], p["product"]) for p in labeled]
    pairs, used_pred, used_label = [], set(), set()
    for same in (lambda a, b: a == b, names_match):
        for i, (p_vendor, p_name) in enumerate(pred_keys):
            for j, (l_vendor, l_name) in enumerate(label_keys):
                if i in used_pred or j in used_label or p_vendor != l_vendor or not same(p_name, l_name):
                    continue
                pairs.append((i, j))
                used_pred.add(i)
                used_label.add(j)
    return pairs


def compare_story(facts: StoryFacts, label: dict, aliases: Aliases) -> dict:
    """What one answer got right and wrong for one story."""
    got, want = set(facts.cve_ids), set(label["cve_ids"])
    pairs = match_products(facts.products, label["products"], aliases)
    matched_pred, matched_label = {i for i, _ in pairs}, {j for _, j in pairs}
    return {
        "cve_ids": {"tp": sorted(got & want), "fp": sorted(got - want), "fn": sorted(want - got)},
        "products": {
            "tp": [f"{p.vendor} / {p.product}" for i, p in enumerate(facts.products) if i in matched_pred],
            "fp": [f"{p.vendor} / {p.product}" for i, p in enumerate(facts.products) if i not in matched_pred],
            "fn": [f"{p['vendor']} / {p['product']}" for j, p in enumerate(label["products"])
                   if j not in matched_label]},
        "matched_products": matched_pred,
        "exploited": facts.exploited,
    }


def score(facts: dict[str, StoryFacts], labels: list[dict], aliases: Aliases) -> dict:
    """Micro-averaged scores over all labeled stories, plus each story's comparison."""
    per_story = {label["story_id"]: compare_story(facts[label["story_id"]], label, aliases)
                 for label in labels}
    result = {}
    for field in FIELDS:
        result[field] = rates(*(sum(len(c[field][k]) for c in per_story.values()) for k in ("tp", "fp", "fn")))
    confusion = {want: {got: 0 for got in EXPLOITED_VALUES} for want in EXPLOITED_VALUES}
    for label in labels:
        confusion[label["exploited"]][per_story[label["story_id"]]["exploited"]] += 1
    correct = sum(confusion[v][v] for v in EXPLOITED_VALUES)
    result["exploited"] = {"correct": correct, "total": len(labels),
                           "accuracy": round(correct / len(labels), 3) if labels else 0.0,
                           "confusion": confusion}
    return {"scores": result, "per_story": per_story}


def grounding_accounting(raw: dict[str, StoryFacts], kept: dict[str, StoryFacts], issues: list,
                         labels: list[dict], before: dict) -> dict:
    """Each field ground.py removed: was it wrong (good to remove) or right (the price)?"""
    removed = {field: {"wrong": 0, "right": 0, "items": []} for field in ("products", "cve_ids", "exploited")}
    mentions = failed = 0
    for label in labels:
        story_id = label["story_id"]
        raw_facts, kept_facts = raw[story_id], kept[story_id]
        kept_products = {(p.vendor, p.product, p.evidence) for p in kept_facts.products}
        matched = before["per_story"][story_id]["matched_products"]
        mentions += len(raw_facts.products)
        for i, p in enumerate(raw_facts.products):
            if (p.vendor, p.product, p.evidence) not in kept_products:
                failed += 1
                _book(removed["products"], i in matched, f"{story_id}: {p.vendor} / {p.product}")
        for cve in set(raw_facts.cve_ids) - set(kept_facts.cve_ids):
            _book(removed["cve_ids"], cve in label["cve_ids"], f"{story_id}: {cve}")
        if any(i.where == story_id and i.field == "exploited" for i in issues):
            _book(removed["exploited"], label["exploited"] == "yes", f"{story_id}: exploited yes")
    summaries = sum(i.field == "summary" for i in issues)
    return {"removed": removed, "summaries_replaced": summaries,
            "product_mentions": mentions, "product_quotes_failed": failed,
            "product_quote_failed_share": round(failed / mentions, 3) if mentions else 0.0}


def _book(bucket: dict, was_right: bool, text: str) -> None:
    bucket["right" if was_right else "wrong"] += 1
    bucket["items"].append(("RIGHT (lost) " if was_right else "wrong (removed) ") + text)


# --- running an extractor -------------------------------------------------------------------------

def extract_all(model, stories: list) -> tuple[dict[str, StoryFacts], list[str]]:
    """Send the stories in batches of 8, as the workflow's extract node does.

    Returns (facts by story id, problems). A batch without output is a problem, not a
    crash; the cost guard stops the loop. ModelCallError (bad key, network) is raised.
    """
    facts, problems = {}, []
    for first in range(0, len(stories), BATCH_SIZE):
        batch = stories[first:first + BATCH_SIZE]
        try:
            result = model.extract([story_data(s) for s in batch])
        except CostLimitError as error:
            problems.append(f"cost limit: {len(stories) - first} stories not extracted ({error})")
            break
        if result.output is None:
            problems.append(f"batch {first // BATCH_SIZE + 1}: {result.problem}")
            continue
        wanted = {s.story_id for s in batch}
        facts.update({f.story_id: f for f in result.output.stories if f.story_id in wanted})
    return facts, problems


def nothing(story_id: str) -> StoryFacts:
    """The raw answer for a story the extractor returned nothing for: no facts at all."""
    return StoryFacts(story_id=story_id, products=[], cve_ids=[], exploited="not_stated",
                      exploited_evidence="", summary="")


def evaluate_extractor(name: str, model, stories: dict, labels: list[dict], aliases: Aliases) -> dict:
    """Run one extractor on the labeled stories and score it before and after grounding."""
    chosen = [stories[label["story_id"]] for label in labels]
    calls_before = len(model.calls)
    start = time.perf_counter()
    extracted, problems = extract_all(model, chosen)
    seconds = time.perf_counter() - start
    raw = {s.story_id: extracted.get(s.story_id) or nothing(s.story_id) for s in chosen}
    kept, issues = {}, []
    for story in chosen:  # exactly what the graph's ground node does
        kept[story.story_id], found = ground_story(story, extracted.get(story.story_id) or empty_facts(story))
        issues += found
    before, after = score(raw, labels, aliases), score(kept, labels, aliases)
    calls = model.calls[calls_before:]
    usage = {"input_tokens": sum(c.input_tokens for c in calls),
             "output_tokens": sum(c.output_tokens for c in calls),
             "cost_usd": round(sum(c.cost_usd for c in calls), 6), "seconds": round(seconds, 3)}
    per_100 = {key: round(value * 100 / len(chosen), 3) for key, value in usage.items()}
    # KEV stories the tool calls exploited "yes" by its KEV rule although the text does not say so
    kev_rule = [label["story_id"] for label in labels if stories[label["story_id"]].in_kev
                and label["exploited"] != "yes" and kept[label["story_id"]].exploited == "yes"]
    return {
        "extractor": name, "stories": len(chosen), "answered": len(extracted), "problems": problems,
        "before_grounding": before["scores"], "after_grounding": after["scores"],
        "grounding": grounding_accounting(raw, kept, issues, labels, before),
        "kev_rule_set_yes": kev_rule,
        "usage": usage, "per_100_stories": per_100,
        "served_by": sorted({c.served_by for c in calls}),
        "misses": misses(labels, before, after),
    }


def misses(labels: list[dict], before: dict, after: dict) -> list[dict]:
    """Every story where the answer after grounding disagrees with the label in any field."""
    rows = []
    for label in labels:
        b, a = before["per_story"][label["story_id"]], after["per_story"][label["story_id"]]
        wrong = {f"{field}_{kind}": a[field][kind] for field in FIELDS for kind in ("fp", "fn")
                 if a[field][kind]}
        if wrong or a["exploited"] != label["exploited"]:
            rows.append({"story_id": label["story_id"], "source": label["source"], **wrong,
                         "exploited": f"label {label['exploited']}, before {b['exploited']}, "
                                      f"after {a['exploited']}"})
    return rows


def run_extraction_live(models: list[str], client, budget, stories: dict, labels: list[dict],
                        aliases: Aliases) -> dict:
    """Each model in `models`, through ClaudeModel with the workflow's prompts and batching,
    inside the shared budget. Stops cleanly when the budget, the cost guard or an API error says so."""
    from inteldigest.agents.model import ClaudeModel

    results, stopped = [], ""
    for name in models:
        if budget.remaining <= 0:
            stopped = f"budget used up before {name}"
            break
        model = ClaudeModel(client, {"extract": name, "writer": name}, budget.remaining)
        try:
            result = evaluate_extractor(name, model, stories, labels, aliases)
        except ModelCallError as error:
            budget.spent += model.spent
            stopped = f"API error with {name}: {error}"
            break
        budget.spent += model.spent
        results.append(result)
        if any(p.startswith("cost limit") for p in result["problems"]):
            stopped = f"cost guard during {name}"
            break
    return {"models_planned": models, "models_run": len(results), "stopped": stopped, "results": results}
