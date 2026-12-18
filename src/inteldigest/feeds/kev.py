"""CISA Known Exploited Vulnerabilities (KEV) catalog.

KEV lists vulnerabilities that attackers are actually using. It is one JSON file
with a "vulnerabilities" list. Text inside it is treated as plain data.
"""

from inteldigest.feeds.cache import KEV_MAX_AGE, DiskCache
from inteldigest.feeds.http import get_json
from inteldigest.models import Item, cut_text

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_PAGE = "https://nvd.nist.gov/vuln/detail/"


def fetch_kev_raw(cache: DiskCache) -> dict:
    """Return the raw KEV catalog, from the cache if it is under 24 hours old."""
    raw = cache.get("kev", KEV_MAX_AGE)
    if raw is None:
        raw = get_json(KEV_URL)
        cache.put("kev", raw)
    return raw


def kev_text(entry: dict) -> str:
    """Name + short description + required action + notes, one per line."""
    parts = [entry.get("vulnerabilityName", ""), entry.get("shortDescription", ""),
             entry.get("requiredAction", ""), entry.get("notes", "")]
    return "\n".join(part.strip() for part in parts if part and part.strip())


def parse_kev(raw: dict, start: str, end: str) -> list[Item]:
    """One Item per KEV entry whose dateAdded is between start and end (YYYY-MM-DD, inclusive)."""
    items = []
    for entry in raw.get("vulnerabilities", []):
        added = entry.get("dateAdded", "")
        if not start <= added <= end:
            continue
        text, cut = cut_text(kev_text(entry))
        cve_id = entry["cveID"]
        items.append(Item(
            item_id=f"KEV:{cve_id}", source="kev", title=entry.get("vulnerabilityName") or cve_id,
            url=NVD_PAGE + cve_id, published=added, text=text, cve_id=cve_id, text_cut=cut,
        ))
    return items
