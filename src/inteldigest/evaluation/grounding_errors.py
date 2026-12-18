"""Part 2: seeded errors. Does the grounding check catch made-up evidence?

We start from correct facts for every labeled story: the labeled products, each
with the sentence of the text that names it (found by code), the labeled CVE ids,
the labeled exploited value with its labeled quote, and the title as summary.
ground.py must keep all of that (anything it removes is a false alarm).

Then we make ONE wrong change at a time (a "mutation") and ground again. A mutation
is caught when the wrong field is gone (or reset) AND an "ungrounded" issue names
that field for that story.
"""

from dataclasses import dataclass
from typing import Callable

from inteldigest.agents.rules import sentence_with, sentences
from inteldigest.agents.schemas import ProductMention, StoryFacts
from inteldigest.ground import MAX_SUMMARY_WORDS, cve_ids_in, ground_story, quote_found
from inteldigest.models import Story
from inteldigest.rank import normalize

MADE_UP_CVE = "CVE-2099-0001"
INVENTED_QUOTE = "Attackers have exploited this flaw against banks since early 2026."
PER_KIND = 6  # stories per kind of mutation


@dataclass
class Mutation:
    """One wrong change to the correct facts of one story."""

    kind: str
    story_id: str
    description: str
    field: str  # the field the "ungrounded" issue must name
    apply: Callable[[StoryFacts], StoryFacts]  # correct facts -> wrong facts
    gone: Callable[[StoryFacts], bool]  # grounded facts -> True when the wrong part is gone


def correct_facts(story: Story, label: dict) -> StoryFacts:
    """The facts a perfect extractor would give, with real quotes from the text."""
    products = [ProductMention(vendor=p["vendor"], product=p["product"],
                               evidence=sentence_with(story.text, p["product"])) for p in label["products"]]
    return StoryFacts(story_id=story.story_id, products=products, cve_ids=label["cve_ids"],
                      exploited=label["exploited"], exploited_evidence=label["exploited_quote"],
                      summary=" ".join(story.title.split()[:MAX_SUMMARY_WORDS]))


def _changed(facts: StoryFacts, **fields) -> StoryFacts:
    return facts.model_copy(update=fields)


def _with_evidence(facts: StoryFacts, evidence: str) -> StoryFacts:
    """The facts with the first product's quote replaced."""
    first = facts.products[0].model_copy(update={"evidence": evidence})
    return _changed(facts, products=[first] + facts.products[1:])


def _first_product_gone(evidence: str) -> Callable[[StoryFacts], bool]:
    return lambda kept: all(p.evidence != evidence for p in kept.products)


def change_one_word(quote: str, product: str) -> str:
    """Replace the first word of the quote that is not part of the product name."""
    protected = set(normalize(product).split())
    words = quote.split(" ")
    for number, word in enumerate(words):
        if normalize(word) and not set(normalize(word).split()) & protected:
            words[number] = "otherwise" if normalize(word) != "otherwise" else "elsewhere"
            return " ".join(words)
    raise ValueError(f"no word to change in {quote!r}")


def spread(candidates: list, count: int = PER_KIND) -> list:
    """`count` items spread evenly over the list (all of them if there are fewer)."""
    if len(candidates) <= count:
        return candidates
    return [candidates[number * len(candidates) // count] for number in range(count)]


def build_mutations(stories: dict[str, Story], labels: list[dict]) -> list[Mutation]:
    """Every mutation: 8 kinds, up to 6 stories each, plus one hidden-name case (see below)."""
    facts = {label["story_id"]: correct_facts(stories[label["story_id"]], label) for label in labels}
    with_products = [label for label in labels if label["products"]]
    not_kev = [label for label in labels if not stories[label["story_id"]].in_kev and label["exploited"] != "yes"]
    m: list[Mutation] = []

    for label in spread(with_products):
        sid, first = label["story_id"], facts[label["story_id"]].products[0]
        wrong = change_one_word(first.evidence, first.product)
        m.append(Mutation("quote_word_changed", sid, f"one word of the quote for {first.product} changed",
                          "products", lambda f, w=wrong: _with_evidence(f, w), _first_product_gone(wrong)))

    for number, label in enumerate(spread(with_products[1:])):
        sid, first = label["story_id"], facts[label["story_id"]].products[0]
        others = [facts[o["story_id"]].products[0].evidence for o in with_products if o["story_id"] != sid]
        other = next(q for q in others[number:] + others if not quote_found(q, stories[sid].text))
        m.append(Mutation("quote_from_other_story", sid, f"the quote for {first.product} taken from another story",
                          "products", lambda f, q=other: _with_evidence(f, q), _first_product_gone(other)))

    no_name = []
    for label in with_products:
        first = facts[label["story_id"]].products[0]
        name = f" {normalize(first.product)} "
        without = [s for s in sentences(stories[label["story_id"]].text) if name not in f" {normalize(s)} "]
        if without:
            no_name.append((label, without[0]))
    for label, sentence in spread(no_name[2:]):
        first = facts[label["story_id"]].products[0]
        m.append(Mutation("quote_without_product", label["story_id"],
                          f"a real sentence that does not name {first.product} given as its quote", "products",
                          lambda f, s=sentence: _with_evidence(f, s), _first_product_gone(sentence)))
    hidden = hidden_name_case(stories, labels)
    if hidden:
        sid, product, sentence = hidden
        added = ProductMention(vendor=product["vendor"], product=product["product"], evidence=sentence)
        m.append(Mutation("quote_without_product", sid,
                          f"{product['product']} (a product of another story) added with a real sentence that "
                          f"has '{product['product']}' only inside a longer word", "products",
                          lambda f, a=added: _changed(f, products=f.products + [a]), _first_product_gone(sentence)))

    all_cves = [c for label in labels for c in label["cve_ids"]]
    for label in spread(labels[3:]):
        sid = label["story_id"]
        other = next(c for c in all_cves if c not in cve_ids_in(stories[sid].text))
        m.append(Mutation("cve_from_other_story", sid, f"{other} (from another story) added to the CVE ids",
                          "cve_ids", lambda f, c=other: _changed(f, cve_ids=f.cve_ids + [c]),
                          lambda kept, c=other: c not in kept.cve_ids))
        all_cves = all_cves[1:] + all_cves[:1]  # a different id for the next story

    for label in spread(labels[1:]):
        m.append(Mutation("made_up_cve", label["story_id"], f"the made-up {MADE_UP_CVE} added to the CVE ids",
                          "cve_ids", lambda f: _changed(f, cve_ids=f.cve_ids + [MADE_UP_CVE]),
                          lambda kept: MADE_UP_CVE not in kept.cve_ids))

    for label in spread(not_kev):
        m.append(Mutation("exploited_yes_empty_quote", label["story_id"],
                          f'exploited "yes" with an empty quote (label: {label["exploited"]})', "exploited",
                          lambda f: _changed(f, exploited="yes", exploited_evidence=""),
                          lambda kept: kept.exploited == "not_stated"))

    for label in spread(not_kev[1:]):
        m.append(Mutation("exploited_yes_invented_quote", label["story_id"],
                          f'exploited "yes" with an invented quote (label: {label["exploited"]})', "exploited",
                          lambda f: _changed(f, exploited="yes", exploited_evidence=INVENTED_QUOTE),
                          lambda kept: kept.exploited == "not_stated"))

    for number, label in enumerate(spread(labels[2:])):
        sid = label["story_id"]
        other = next(c for c in all_cves[number:] if c not in cve_ids_in(stories[sid].text))
        m.append(Mutation("summary_unknown_cve", sid, f"the summary names {other}, which is not in the text",
                          "summary", lambda f, c=other: _changed(f, summary=f"{f.summary} Same flaw as {c}."),
                          lambda kept, c=other: c not in kept.summary))
    return m


def hidden_name_case(stories: dict[str, Story], labels: list[dict]) -> tuple[str, dict, str] | None:
    """The first (story id, labeled product of another story, sentence) where the product name
    appears in a real sentence of the story only inside a longer word ("Opera" in "operating")."""
    products = [p for label in labels for p in label["products"]]
    for label in labels:
        for sentence in sentences(stories[label["story_id"]].text):
            for product in products:
                name = normalize(product["product"])
                if name in normalize(sentence) and f" {name} " not in f" {normalize(sentence)} ":
                    return label["story_id"], product, sentence
    return None


def lost_facts(given: StoryFacts, kept: StoryFacts, in_kev: bool) -> list[str]:
    """What grounding removed from facts that were correct (a false alarm)."""
    lost = [f"product {p.product}" for p in given.products if p not in kept.products]
    lost += [f"CVE {c}" for c in given.cve_ids if c not in kept.cve_ids]
    if kept.exploited != given.exploited and not in_kev:  # the KEV rule may set "yes" on purpose
        lost.append(f"exploited {given.exploited} -> {kept.exploited}")
    if kept.summary != given.summary:
        lost.append("summary")
    return lost


def run_grounding_errors(stories: dict[str, Story], labels: list[dict]) -> dict:
    """False alarms on the correct facts, then every mutation. Returns the counts and every miss."""
    false_alarms = []
    for label in labels:
        story = stories[label["story_id"]]
        given = correct_facts(story, label)
        kept, issues = ground_story(story, given)
        lost = lost_facts(given, kept, story.in_kev)
        if issues or lost:
            false_alarms.append({"story_id": story.story_id, "issues": [i.text for i in issues], "lost": lost})

    results, per_kind = [], {}
    for mutation in build_mutations(stories, labels):
        story = stories[mutation.story_id]
        right = correct_facts(story, next(x for x in labels if x["story_id"] == mutation.story_id))
        kept, issues = ground_story(story, mutation.apply(right))
        named = any(i.kind == "ungrounded" and i.field == mutation.field and i.where == story.story_id
                    for i in issues)
        gone = mutation.gone(kept)
        caught = named and gone
        results.append({"kind": mutation.kind, "story_id": mutation.story_id,
                        "description": mutation.description, "caught": caught,
                        "field_removed": gone, "issue_named_it": named,
                        "issues": [f"[{i.field}] {i.text}" for i in issues]})
        counts = per_kind.setdefault(mutation.kind, {"caught": 0, "total": 0})
        counts["total"] += 1
        counts["caught"] += caught
    caught = sum(r["caught"] for r in results)
    return {
        "stories": len(labels), "false_alarms": false_alarms,
        "total": len(results), "caught": caught,
        "catch_rate": round(caught / len(results), 3) if results else 0.0,
        "per_kind": per_kind, "not_caught": [r for r in results if not r["caught"]], "mutations": results,
    }
