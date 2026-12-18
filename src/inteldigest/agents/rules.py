"""A rule-based extractor: the facts of one story without any model.

FakeModel uses it for tests and --dry-run, and it is the no-model baseline that
a real model's extraction can be compared with. The rules are simple on purpose:
- CVE ids: every match of the CVE regex in the text;
- products: a watchlist product whose vendor and product names both appear in
  the text as whole words, and, for a short list of well-known vendors, the capitalized words
  (at most two) right after the vendor's name;
- exploited "yes" when the text says so in a plain phrase such as "exploited in
  the wild"; otherwise "not_stated";
- summary: the first sentence that is not the title, cut to 40 words.
Every quote is a whole sentence copied from the text, so it always passes grounding.
"""

import re

from inteldigest.agents.schemas import ProductMention, StoryFacts
from inteldigest.ground import MAX_SUMMARY_WORDS, cve_ids_in, names_product
from inteldigest.rank import normalize

KNOWN_VENDORS = ("Microsoft", "Cisco", "Fortinet", "Apple", "Google", "Oracle", "Adobe", "VMware",
                 "Apache", "F5", "Ivanti", "Citrix", "SAP", "Palo Alto Networks", "IBM",
                 "Atlassian", "Juniper", "SonicWall", "Zyxel", "D-Link", "Tenda", "Linux")
EXPLOITED_PHRASES = ("exploited in the wild", "actively exploited", "known to be exploited",
                     "under active exploitation", "has been exploited")


def sentences(text: str) -> list[str]:
    """Split text into sentences at ". ", "! ", "? " and line breaks."""
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


def sentence_with(text: str, words: str) -> str:
    """The first sentence that contains `words` (any case), or ""."""
    for sentence in sentences(text):
        if words.lower() in sentence.lower():
            return sentence
    return ""


def find_products(text: str, watch_products: list[tuple[str, str]]) -> list[ProductMention]:
    """Watchlist products named in the text, then products after well-known vendor names."""
    found: dict[tuple[str, str], ProductMention] = {}
    for vendor, product in watch_products:
        # whole words only: "Database Server" is not named by "Database Serverless"
        if names_product(vendor, text) and names_product(product, text):
            found[(normalize(vendor), normalize(product))] = ProductMention(
                vendor=vendor, product=product, evidence=sentence_with(text, product))
    vendors_seen = {key[0] for key in found}
    for vendor in KNOWN_VENDORS:
        if normalize(vendor) in vendors_seen:
            continue  # the watchlist pass already found this vendor's product
        for match in re.finditer(re.escape(vendor) + r" ((?:[A-Z0-9][\w\-]*(?:\.\w+)*(?: |$)){1,2})", text):
            product = match.group(1).strip()
            key = (normalize(vendor), normalize(product))
            if key not in found:
                found[key] = ProductMention(vendor=vendor, product=product,
                                            evidence=sentence_with(text, f"{vendor} {product}"))
    return list(found.values())


def rule_based_extract(story: dict, watch_products: list[tuple[str, str]]) -> StoryFacts:
    """The facts of one story (a dict from prompts.story_data) by the rules above."""
    text = story["text"]
    evidence = ""
    for phrase in EXPLOITED_PHRASES:
        evidence = evidence or sentence_with(text, phrase)
    body = [s for s in sentences(text) if s != story["title"]] or [story["title"]]
    return StoryFacts(
        story_id=story["story_id"],
        products=find_products(text, watch_products),
        cve_ids=sorted(cve_ids_in(text)),
        exploited="yes" if evidence else "not_stated",
        exploited_evidence=evidence,
        summary=" ".join(body[0].split()[:MAX_SUMMARY_WORDS]),
    )
