"""Rank for the client: watchlist matching and sections, by code only.

A product mention matches a watchlist row when the vendor names and the product
names are the same after normalizing them (lower case, punctuation removed) and
applying the alias table in data/aliases.json.

Sections:
- act_now: on the watchlist AND exploited "yes";
- watch:   on the watchlist, not known to be exploited;
- fyi:     exploited "yes", not on the watchlist;
- anything else is left out of the digest and only counted.
Order inside a section: higher watchlist criticality, then higher CVSS, then newer.
"""

import csv
import json
import re
from datetime import date
from pathlib import Path

from pydantic import BaseModel, Field

from inteldigest.agents.schemas import StoryFacts
from inteldigest.ground import names_product
from inteldigest.models import Story

DEFAULT_ALIASES = Path(__file__).resolve().parents[2] / "data" / "aliases.json"
SECTIONS = ("act_now", "watch", "fyi")


class WatchRow(BaseModel):
    """One technology the client runs (one row of the watchlist CSV)."""

    vendor: str
    product: str
    owner_team: str
    criticality: int = Field(ge=1, le=5)  # 1 = minor, 5 = business-critical


def load_watchlist(path: str | Path) -> list[WatchRow]:
    """Read the watchlist CSV (columns vendor, product, owner_team, criticality)."""
    with open(path, newline="", encoding="utf-8") as handle:
        return [WatchRow(**row) for row in csv.DictReader(handle)]


def normalize(name: str) -> str:
    """'Microsoft Exchange-Server ' -> 'microsoft exchange server'."""
    name = re.sub(r"[^a-z0-9]+", " ", name.lower())
    return " ".join(name.split())


class Aliases:
    """Looks up the one standard name for vendors and products."""

    def __init__(self, vendors: dict[str, str] | None = None, products: dict[str, str] | None = None):
        self.vendors = vendors or {}
        self.products = products or {}

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_ALIASES) -> "Aliases":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data.get("vendors", {}), data.get("products", {}))

    def key(self, vendor: str, product: str) -> tuple[str, str]:
        """The (vendor, product) pair in standard form, used to compare names."""
        vendor_key, product_key = normalize(vendor), normalize(product)
        return self.vendors.get(vendor_key, vendor_key), self.products.get(product_key, product_key)


def named_in_text(row: WatchRow, text: str) -> bool:
    """True when the story text names the row's vendor and product as whole words."""
    return names_product(row.vendor, text) and names_product(row.product, text)


def match_watchlist(facts: StoryFacts, watchlist: list[WatchRow], aliases: Aliases,
                    story_text: str = "") -> WatchRow | None:
    """The matching watchlist row with the highest criticality, or None.

    A row matches when the model listed its product (after normalize + alias), OR when the
    story text itself names the row's vendor and product as whole words. The second rule is
    plain code: the first live runs showed the same story landing in two different sections
    because the model listed ".NET Framework" in one run and not in the other. A watchlist
    product that is written in the advisory must not depend on that.
    """
    mentioned = {aliases.key(p.vendor, p.product) for p in facts.products}
    rows = [row for row in watchlist
            if aliases.key(row.vendor, row.product) in mentioned or named_in_text(row, story_text)]
    return max(rows, key=lambda row: row.criticality) if rows else None


def section_for(on_watchlist: bool, exploited: str) -> str | None:
    """The four section outcomes. None means: left out of the digest."""
    if on_watchlist:
        return "act_now" if exploited == "yes" else "watch"
    return "fyi" if exploited == "yes" else None


def rank_stories(stories: list[Story], facts: dict[str, StoryFacts], watchlist: list[WatchRow],
                 aliases: Aliases) -> tuple[list[dict], int]:
    """Give each story its section and order them. Returns (ranked entries, number left out)."""
    ranked, left_out = [], 0
    for story in stories:
        row = match_watchlist(facts[story.story_id], watchlist, aliases, story.text)
        section = section_for(row is not None, facts[story.story_id].exploited)
        if section is None:
            left_out += 1
            continue
        ranked.append({
            "story_id": story.story_id, "section": section,
            "watch_product": f"{row.vendor} {row.product}" if row else "",
            "owner_team": row.owner_team if row else "",
            "criticality": row.criticality if row else 0,
            "cvss": story.cvss, "published": story.published,
        })
    ranked.sort(key=lambda r: (SECTIONS.index(r["section"]), -r["criticality"], -(r["cvss"] or 0),
                               -date.fromisoformat(r["published"]).toordinal(), r["story_id"]))
    return ranked, left_out
