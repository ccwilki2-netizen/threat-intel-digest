"""Collectors, the disk cache, the snapshot and story building. No network."""

import json
from datetime import timedelta

import pytest
from conftest import FIXTURES, WINDOW, fixture_items

from inteldigest import collect
from inteldigest.collect import SnapshotError, collect_offline, save_snapshot, trim_for_snapshot
from inteldigest.feeds import nvd
from inteldigest.feeds.cache import DiskCache
from inteldigest.feeds.http import FeedError
from inteldigest.feeds.kev import parse_kev
from inteldigest.feeds.rss import parse_rss, strip_html
from inteldigest.models import MAX_TEXT, Item, build_stories

START, END = WINDOW["start"], WINDOW["end"]


def kev_raw():
    return json.loads((FIXTURES / "kev.json").read_text())


# --- KEV --------------------------------------------------------------------------------

def test_kev_keeps_only_entries_added_in_the_window():
    items = parse_kev(kev_raw(), START, END)
    assert [i.item_id for i in items] == ["KEV:CVE-2099-0001"]
    item = items[0]
    assert item.url == "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"
    assert item.published == "2099-01-05" and item.cve_id == "CVE-2099-0001"
    assert item.text.splitlines()[0] == "Acme Widget Server Authentication Bypass Vulnerability"
    assert "Apply mitigations" in item.text and "example.com/acme-advisory" in item.text


def test_long_text_is_cut_at_4000_characters_and_the_cut_is_recorded():
    raw = kev_raw()
    raw["vulnerabilities"][0]["shortDescription"] = "x" * 5000
    item = parse_kev(raw, START, END)[0]
    assert len(item.text) == MAX_TEXT and item.text.endswith("[cut]") and item.text_cut
    assert not parse_kev(kev_raw(), START, END)[0].text_cut


# --- NVD --------------------------------------------------------------------------------

def test_nvd_items_use_the_english_description_and_the_primary_score():
    raw = json.loads((FIXTURES / "nvd.json").read_text())["vulnerabilities"]
    items = {i.cve_id: i for i in nvd.parse_nvd(raw, START, END)}
    assert set(items) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004"}
    first = items["CVE-2099-0001"]
    assert first.cvss == 9.8  # the Primary score, not the Secondary 9.1
    assert first.text.startswith("CVE-2099-0001: Authentication bypass in Acme Widget Server")
    assert "Omitir" not in first.text
    assert items["CVE-2099-0004"].cvss == 9.0  # only a v4.0 score: still read
    assert nvd.parse_nvd(raw, "2099-01-05", "2099-01-06")[0].cve_id == "CVE-2099-0002"


def test_nvd_pages_are_fetched_politely_and_cached(monkeypatch, tmp_path):
    calls, sleeps = [], []

    def fake_get_json(url, params):
        calls.append(params["startIndex"])
        return {"totalResults": 2001, "vulnerabilities": [{"page": params["startIndex"]}]}
    monkeypatch.setattr(nvd, "get_json", fake_get_json)
    cache = DiskCache(tmp_path)
    found = nvd.fetch_nvd_raw(START, END, cache, sleep=sleeps.append)
    assert calls == [0, 2000] and sleeps == [nvd.DELAY_BETWEEN_CALLS] and len(found) == 2
    assert nvd.fetch_nvd_raw(START, END, cache, sleep=sleeps.append) == found
    assert calls == [0, 2000]  # second time from the cache


# --- RSS --------------------------------------------------------------------------------

def test_rss_items_in_the_window_with_html_stripped():
    items = parse_rss((FIXTURES / "rss.xml").read_text(), START, END)
    assert len(items) == 1
    item = items[0]
    assert item.item_id == "RSS:cisa:advisory-0003" and item.published == "2099-01-08"
    assert item.url == "https://www.cisa.gov/news-events/alerts/2099/01/08/initech-payroll"
    assert "exploited in the wild" in item.text and "<" not in item.text
    assert "alert(1)" not in item.text  # script content dropped
    assert "update & restart" in item.text


def test_strip_html_never_keeps_tags_or_scripts():
    html = '<p onclick="x()">Hi&nbsp;<a href="javascript:bad()">there</a></p><style>p{}</style>'
    assert strip_html(html) == "Hi there"


def test_xml_bomb_is_refused():
    bomb = ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
            '<rss><channel><item><title>&lol2;</title></item></channel></rss>')
    with pytest.raises(FeedError, match="not safe or valid XML"):
        parse_rss(bomb, START, END)


def test_external_entity_is_refused():
    xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
           '<rss><channel><item><title>&x;</title></item></channel></rss>')
    with pytest.raises(FeedError):
        parse_rss(xxe, START, END)


# --- collect, snapshot, cache -----------------------------------------------------------

def test_an_unreachable_source_is_noted_and_the_others_still_run(monkeypatch, tmp_path):
    monkeypatch.setattr(collect, "fetch_kev_raw", lambda cache: kev_raw())
    monkeypatch.setattr(collect, "fetch_nvd_raw", lambda start, end, cache: [])

    def blocked(cache, feed="cisa"):
        raise FeedError(f"the {feed} feed answered HTTP 403", 403)
    monkeypatch.setattr(collect, "fetch_rss_raw", blocked)
    items, status = collect.collect_live(START, END, tmp_path)
    assert [i.source for i in items] == ["kev"]
    assert status["kev"] == "ok" and status["rss"].startswith("unreachable") and status["nvd"] == "ok"


def test_one_blocked_advisory_feed_does_not_stop_the_others(monkeypatch, tmp_path):
    """cisa.gov refuses some networks; the other advisory feeds must still be read."""
    def only_cert_eu(cache, feed="cisa"):
        if feed != "cert-eu":
            raise FeedError(f"the {feed} feed answered HTTP 403", 403)
        return (FIXTURES / "rss.xml").read_text()
    monkeypatch.setattr(collect, "fetch_rss_raw", only_cert_eu)
    items = collect.collect_advisories(None, START, END)
    assert [i.item_id for i in items] == ["RSS:cert-eu:advisory-0003"]


ATOM_FEED = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><entry>
<id>https://example.org/advisories/av99-001</id>
<link rel="alternate" href="https://example.org/advisories/av99-001"/>
<title><![CDATA[Initech security advisory (AV99-001)]]></title>
<updated>2099-01-08T20:24:07Z</updated><summary><![CDATA[]]></summary>
<content><![CDATA[<article><p>Initech is affected in <b>Payroll</b>, prior to 6.8.0.</p><script>x()</script></article>]]></content>
</entry><entry><id>old</id><link href="https://example.org/old"/><title>Old</title>
<updated>2098-12-01T00:00:00Z</updated><content>Outside the window.</content></entry></feed>"""


def test_atom_feeds_are_read_like_rss():
    items = parse_rss(ATOM_FEED, START, END, "cccs")
    assert len(items) == 1
    item = items[0]
    assert item.item_id == "RSS:cccs:https://example.org/advisories/av99-001"
    assert item.url == "https://example.org/advisories/av99-001" and item.published == "2099-01-08"
    assert item.text == "Initech security advisory (AV99-001)\nInitech is affected in Payroll, prior to 6.8.0."


def test_snapshot_trim_keeps_all_kev_40_rss_and_60_newest_nvd():
    def item(source, n):
        return Item(item_id=f"{source}{n}", source=source, title="t", url="u",
                    published=f"2099-01-{1 + n % 28:02d}", text="t")
    items = [item("kev", n) for n in range(70)] + [item("rss", n) for n in range(50)] \
        + [item("nvd", n) for n in range(80)]
    kept = trim_for_snapshot(items)
    counts = {s: sum(i.source == s for i in kept) for s in ("kev", "rss", "nvd")}
    assert counts == {"kev": 70, "rss": 40, "nvd": 60}
    newest_dropped = max(i.published for i in items if i.source == "nvd" and i not in kept)
    assert min(i.published for i in kept if i.source == "nvd") >= newest_dropped


def test_offline_reads_the_snapshot_and_checks_the_window(snapshot, tmp_path):
    items, status = collect_offline(snapshot, START, END)
    assert len(items) == len(fixture_items()) and status["rss"] == "ok"
    with pytest.raises(SnapshotError, match="covers"):
        collect_offline(snapshot, "2098-12-01", END)
    with pytest.raises(SnapshotError, match="no snapshot"):
        collect_offline(tmp_path / "missing.json", START, END)


def test_cache_returns_fresh_data_and_skips_on_refresh(tmp_path):
    DiskCache(tmp_path).put("kev", {"a": 1})
    assert DiskCache(tmp_path).get("kev", timedelta(hours=1)) == {"a": 1}
    assert DiskCache(tmp_path, refresh=True).get("kev", timedelta(hours=1)) is None


# --- stories ----------------------------------------------------------------------------

def test_kev_and_nvd_items_about_one_cve_become_one_story():
    stories = {s.story_id: s for s in build_stories(fixture_items())}
    assert set(stories) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0004", "RSS:cisa:advisory-0003"}
    merged = stories["CVE-2099-0001"]
    assert [i.source for i in merged.items] == ["kev", "nvd"]
    assert merged.title == "Acme Widget Server Authentication Bypass Vulnerability"  # KEV title first
    assert merged.urls == ["https://nvd.nist.gov/vuln/detail/CVE-2099-0001"]
    assert merged.published == "2099-01-04" and merged.cvss == 9.8 and merged.in_kev
    assert not stories["CVE-2099-0002"].in_kev and stories["CVE-2099-0002"].cvss == 9.3


def test_save_snapshot_round_trip(tmp_path):
    path = tmp_path / "s.json"
    kept = save_snapshot(path, START, END, fixture_items(), {"kev": "ok"})
    data = json.loads(path.read_text())
    assert data["window"] == WINDOW and len(data["items"]) == len(kept) == 5
