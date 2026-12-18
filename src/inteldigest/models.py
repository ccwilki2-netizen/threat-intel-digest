"""The two data shapes everything else uses: Item (one feed entry) and Story.

A story is what the digest talks about: usually one item, but a CISA KEV entry
and an NVD entry about the same single CVE id become one story with both sources.
"""

from typing import Literal

from pydantic import BaseModel

MAX_TEXT = 4000
CUT_MARK = "[cut]"


class Item(BaseModel):
    """One entry from one feed. `text` is untrusted data from the feed."""

    item_id: str  # e.g. "KEV:CVE-2026-1234", "NVD:CVE-2026-1234", "RSS:<feed>:<guid>"
    source: Literal["kev", "rss", "nvd"]
    title: str
    url: str
    published: str  # YYYY-MM-DD (UTC)
    text: str
    cve_id: str | None = None  # KEV and NVD items are about exactly one CVE
    cvss: float | None = None  # NVD base score, a number from the feed
    text_cut: bool = False  # True when the text was cut at MAX_TEXT characters


def cut_text(text: str) -> tuple[str, bool]:
    """Cut text longer than MAX_TEXT characters and mark the end with "[cut]"."""
    if len(text) <= MAX_TEXT:
        return text, False
    return text[: MAX_TEXT - len(CUT_MARK)] + CUT_MARK, True


class Story(BaseModel):
    """One thing the digest may mention, built from one or two items."""

    story_id: str
    title: str
    items: list[Item]
    urls: list[str]
    published: str  # the earliest item date
    cvss: float | None = None
    in_kev: bool = False

    @property
    def text(self) -> str:
        """All item texts together: the only text evidence may be quoted from."""
        return "\n\n".join(item.text for item in self.items)


def build_stories(items: list[Item]) -> list[Story]:
    """Group items into stories: KEV and NVD items with the same CVE id join; all else stays alone."""
    groups: dict[str, list[Item]] = {}
    for item in items:
        key = item.cve_id if item.source in ("kev", "nvd") and item.cve_id else item.item_id
        groups.setdefault(key, []).append(item)

    stories = []
    for key, group in groups.items():
        group.sort(key=lambda i: ["kev", "nvd", "rss"].index(i.source))  # KEV title first
        urls = list(dict.fromkeys(i.url for i in group))  # keep order, drop repeats
        scores = [i.cvss for i in group if i.cvss is not None]
        stories.append(Story(
            story_id=key, title=group[0].title, items=group, urls=urls,
            published=min(i.published for i in group),
            cvss=max(scores) if scores else None,
            in_kev=any(i.source == "kev" for i in group),
        ))
    stories.sort(key=lambda s: s.story_id)
    return stories
