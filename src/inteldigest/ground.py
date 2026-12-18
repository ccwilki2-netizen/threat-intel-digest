"""Grounding: check the extracted facts against the story text, field by field, in code.

Text is compared after lower-casing, collapsing whitespace and writing curly
quotes and long dashes as plain ones (see `squash`): a quote must match word for
word, but not typographic mark for typographic mark.
- A product is kept only if its evidence quote appears in the story text AND the
  product name appears inside that quote.
- A CVE id is kept only if it appears in the story text.
- exploited "yes" needs a quote that appears in the text, else it becomes
  "not_stated". A story from the CISA KEV catalog is exploited "yes" whatever
  the model said, because being in KEV means exactly that.
- A summary that names a CVE id that is not in the text is replaced by the title.
Everything removed or replaced becomes an Issue (kind "ungrounded"), and the
story then needs an analyst's review.
"""

import re

from inteldigest.agents.schemas import Issue, ProductMention, StoryFacts
from inteldigest.models import Story

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
MAX_SUMMARY_WORDS = 40


PLAIN_MARKS = str.maketrans({"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
                             "\u2013": "-", "\u2014": "-", "\u00a0": " "})


def squash(text: str) -> str:
    """Lower case, plain quotes and dashes, one space between words."""
    return " ".join(text.lower().translate(PLAIN_MARKS).split())


def quote_found(quote: str, text: str) -> bool:
    """True if `quote` (not empty) appears in `text`, comparing squashed forms."""
    return bool(squash(quote)) and squash(quote) in squash(text)


def names_product(product: str, quote: str) -> bool:
    """True when the product name is in the quote as whole words.

    "Opera" is not named by a quote about an "operating system" (the evaluation's
    seeded errors found that a plain text search said it was).
    """
    name = re.escape(squash(product))
    return bool(name) and re.search(rf"(?<![a-z0-9]){name}(?![a-z0-9])", squash(quote)) is not None


def cve_ids_in(text: str) -> set[str]:
    """Every CVE id written in the text, in upper case."""
    return {match.upper() for match in CVE_RE.findall(text)}


def _issue(story_id: str, field: str, text: str) -> Issue:
    return Issue(kind="ungrounded", text=text, where=story_id, field=field)


def ground_products(story: Story, products: list[ProductMention]) -> tuple[list[ProductMention], list[Issue]]:
    """Keep the products whose quote is in the text and names the product."""
    kept, issues = [], []
    for p in products:
        if not quote_found(p.evidence, story.text):
            issues.append(_issue(story.story_id, "products",
                                 f"removed {p.vendor} {p.product}: the quote is not in the text"))
        elif not names_product(p.product, p.evidence):
            issues.append(_issue(story.story_id, "products",
                                 f"removed {p.vendor} {p.product}: the quote does not name the product"))
        else:
            kept.append(p)
    return kept, issues


def ground_story(story: Story, facts: StoryFacts) -> tuple[StoryFacts, list[Issue]]:
    """Return the checked facts for one story and the issues for what was removed."""
    products, issues = ground_products(story, facts.products)

    in_text = cve_ids_in(story.text)
    cve_ids = []
    for cve in dict.fromkeys(c.upper() for c in facts.cve_ids):  # keep order, drop repeats
        if cve in in_text:
            cve_ids.append(cve)
        else:
            issues.append(_issue(story.story_id, "cve_ids", f"removed {cve}: not in the text"))

    exploited, evidence = facts.exploited, facts.exploited_evidence
    if exploited == "yes" and not quote_found(evidence, story.text):
        issues.append(_issue(story.story_id, "exploited",
                             'exploited "yes" without a quote from the text: now "not_stated"'))
        exploited, evidence = "not_stated", ""
    if story.in_kev:
        exploited = "yes"  # listed in CISA KEV = known to be exploited (rule set by code)

    summary = " ".join(facts.summary.split()[:MAX_SUMMARY_WORDS])
    unknown = sorted(cve_ids_in(summary) - in_text)
    if unknown:
        issues.append(_issue(story.story_id, "summary",
                             f"summary named {', '.join(unknown)}, not in the text: replaced by the title"))
        summary = story.title

    checked = StoryFacts(story_id=story.story_id, products=products, cve_ids=cve_ids,
                         exploited=exploited, exploited_evidence=evidence, summary=summary)
    return checked, issues
