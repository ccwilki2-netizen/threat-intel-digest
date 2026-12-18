"""NIST National Vulnerability Database (NVD), CVE API 2.0.

We ask for the CVEs published in the window with a CRITICAL CVSS v3 severity.
Without an API key NVD allows about 5 requests per 30 seconds, so we wait 6.5
seconds between requests (one request holds up to 2,000 CVEs, so a week or two
usually needs one). The answer is cached for 24 hours.
"""

import time

from inteldigest.feeds.cache import NVD_MAX_AGE, DiskCache
from inteldigest.feeds.http import get_json
from inteldigest.models import Item, cut_text

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE = "https://nvd.nist.gov/vuln/detail/"
DELAY_BETWEEN_CALLS = 6.5  # seconds
PAGE_SIZE = 2000

# Which CVSS version to read the base score from, best first.
CVSS_PREFERENCE = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]


def fetch_nvd_raw(start: str, end: str, cache: DiskCache, sleep=time.sleep) -> list[dict]:
    """All CRITICAL CVEs published from start to end (dates), page by page. Cached."""
    key = f"nvd_{start}_{end}"
    cached = cache.get(key, NVD_MAX_AGE)
    if cached is not None:
        return cached
    params = {"pubStartDate": f"{start}T00:00:00.000", "pubEndDate": f"{end}T23:59:59.999",
              "cvssV3Severity": "CRITICAL", "resultsPerPage": PAGE_SIZE, "startIndex": 0}
    found: list[dict] = []
    while True:
        page = get_json(NVD_URL, params=dict(params))
        found += page.get("vulnerabilities", [])
        params["startIndex"] += PAGE_SIZE
        if params["startIndex"] >= page.get("totalResults", 0):
            break
        sleep(DELAY_BETWEEN_CALLS)  # be polite to NVD
    cache.put(key, found)
    return found


def base_score(metrics: dict) -> float | None:
    """The CVSS base score: NVD's own ("Primary") score of the preferred version if it has one."""
    for key in CVSS_PREFERENCE:
        scores = metrics.get(key) or []
        if scores:
            primary = [m for m in scores if m.get("type") == "Primary"]
            return float((primary or scores)[0]["cvssData"]["baseScore"])
    return None


def parse_nvd(vulnerabilities: list[dict], start: str, end: str) -> list[Item]:
    """One Item per CVE published between start and end.

    text = "<CVE id>: <English description>". The description alone often does not
    name its own CVE id, and grounding only keeps CVE ids written in the text.
    """
    items = []
    for entry in vulnerabilities:
        cve = entry["cve"]
        published = cve.get("published", "")[:10]
        if not start <= published <= end:
            continue
        english = [d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"]
        description = " ".join((english[0] if english else "").split())
        text, cut = cut_text(f"{cve['id']}: {description}")  # the id itself, so it can be grounded
        first_sentence = description.split(". ")[0]
        title = cve["id"] + ": " + (first_sentence[:90] + "..." if len(first_sentence) > 90
                                    else first_sentence)
        items.append(Item(
            item_id=f"NVD:{cve['id']}", source="nvd", title=title, url=NVD_PAGE + cve["id"],
            published=published, text=text, cve_id=cve["id"],
            cvss=base_score(cve.get("metrics", {})), text_cut=cut,
        ))
    return items
