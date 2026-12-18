"""Collect: run the three collectors (live) or read the saved snapshot (offline).

No model is involved. A source that cannot be reached is noted and skipped;
the others still run. The snapshot is one JSON file with the window, the status
of each source and the items, trimmed so the repository stays small.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from inteldigest.feeds.cache import DiskCache
from inteldigest.feeds.http import FeedError
from inteldigest.feeds.kev import fetch_kev_raw, parse_kev
from inteldigest.feeds.nvd import fetch_nvd_raw, parse_nvd
from inteldigest.feeds.rss import ADVISORY_FEEDS, fetch_rss_raw, parse_rss
from inteldigest.models import Item

DEFAULT_SNAPSHOT = Path(__file__).resolve().parents[2] / "data" / "snapshots" / "snapshot.json"
SOURCES = ("kev", "rss", "nvd")
SNAPSHOT_LIMITS = {"kev": None, "rss": 40, "nvd": 60}  # None = keep every entry


class SnapshotError(Exception):
    """The offline snapshot is missing or does not cover the asked window."""


def collect_advisories(cache: DiskCache, start: str, end: str) -> list[Item]:
    """Every advisory feed that answers. Raises FeedError only when none of them did."""
    items, failed = [], []
    for feed in ADVISORY_FEEDS:
        try:
            items += parse_rss(fetch_rss_raw(cache, feed), start, end, feed)
        except FeedError as error:
            failed.append(f"{feed} ({error})")
    if len(failed) == len(ADVISORY_FEEDS):
        raise FeedError("no advisory feed could be read: " + "; ".join(failed))
    return items


def collect_live(start: str, end: str, cache_dir: str | Path = "cache",
                 refresh: bool = False) -> tuple[list[Item], dict]:
    """Download (or read from cache) all the feeds. Returns (items, status per source)."""
    cache = DiskCache(cache_dir, refresh)
    jobs = {
        "kev": lambda: parse_kev(fetch_kev_raw(cache), start, end),
        "rss": lambda: collect_advisories(cache, start, end),
        "nvd": lambda: parse_nvd(fetch_nvd_raw(start, end, cache), start, end),
    }
    items: list[Item] = []
    status = {}
    for source, job in jobs.items():
        try:
            found = job()
        except FeedError as error:
            status[source] = f"unreachable: {error}"
            continue
        status[source] = "ok"
        items += found
    return items, status


def trim_for_snapshot(items: list[Item]) -> list[Item]:
    """Keep every KEV item, the 40 newest RSS items and the 60 newest NVD items."""
    kept = []
    for source in SOURCES:
        mine = sorted((i for i in items if i.source == source),
                      key=lambda i: (i.published, i.item_id), reverse=True)
        limit = SNAPSHOT_LIMITS[source]
        kept += mine if limit is None else mine[:limit]
    return kept


def save_snapshot(path: str | Path, start: str, end: str, items: list[Item], status: dict) -> list[Item]:
    """Write the trimmed snapshot file and return the items that were kept."""
    kept = trim_for_snapshot(items)
    data = {
        "window": {"start": start, "end": end},
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": status,
        "items": [i.model_dump() for i in kept],
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return kept


def load_snapshot(path: str | Path) -> dict:
    """Read the snapshot file: {"window", "collected_at", "sources", "items": [Item, ...]}."""
    path = Path(path)
    if not path.exists():
        raise SnapshotError(f"no snapshot at {path}: run `collect --save-snapshot` first")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["items"] = [Item(**item) for item in data["items"]]
    return data


def collect_offline(path: str | Path, start: str, end: str) -> tuple[list[Item], dict]:
    """Items from the snapshot that fall in the window. The window must be inside the snapshot's."""
    data = load_snapshot(path)
    window = data["window"]
    if start < window["start"] or end > window["end"]:
        raise SnapshotError(f"the snapshot covers {window['start']} to {window['end']}, "
                            f"not {start} to {end}")
    items = [i for i in data["items"] if start <= i.published <= end]
    return items, data["sources"]


def count_by_source(items: list[Item]) -> dict:
    """{"kev": n, "rss": n, "nvd": n}."""
    return {source: sum(i.source == source for i in items) for source in SOURCES}
