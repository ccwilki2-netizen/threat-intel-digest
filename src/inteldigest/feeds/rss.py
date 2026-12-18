"""Official advisory feeds written in prose: CISA, CERT-EU and the Canadian Cyber Centre.

Two feed formats are read: RSS 2.0 (<item>) and Atom (<entry>). The XML is
untrusted, so it is parsed with defusedxml: a document that declares entities
(the "billion laughs" XML bomb, external entities) is refused. The description
is HTML; it is turned into plain text with the standard library's html.parser
and never rendered.
"""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from inteldigest.feeds.cache import RSS_MAX_AGE, DiskCache
from inteldigest.feeds.http import FeedError, get_text
from inteldigest.models import Item, cut_text

# name -> address. Each feed is tried on its own: one that cannot be reached is
# noted and skipped (cisa.gov refuses some networks), the others still count.
ADVISORY_FEEDS = {
    # "Cybersecurity Alerts & Advisories", listed on CISA's subscribe-to-updates page (RSS 2.0)
    "cisa": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    # CERT-EU security advisories (RSS 2.0)
    "cert-eu": "https://cert.europa.eu/publications/security-advisories-rss",
    # Canadian Centre for Cyber Security alerts and advisories (Atom)
    "cccs": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
}
ATOM = "{http://www.w3.org/2005/Atom}"


INLINE_TAGS = {"a", "b", "strong", "i", "em", "span", "code", "u", "sup", "sub", "small", "mark"}


class _TextOnly(HTMLParser):
    """Collects the text of an HTML fragment; skips <script> and <style> contents.

    A block tag (<p>, <li>, <br>, ...) separates words; an inline tag (<b>, <a>, ...)
    does not, so "<b>Payroll</b>, prior to 6.8" stays "Payroll, prior to 6.8".
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)  # &amp; etc. become plain characters
        self.parts: list[str] = []
        self.skipping = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.skipping += 1
        if tag not in INLINE_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skipping:
            self.skipping -= 1
        if tag not in INLINE_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(data)


def strip_html(html: str) -> str:
    """Plain text of an HTML fragment, with whitespace collapsed to single spaces."""
    parser = _TextOnly()
    parser.feed(html or "")
    parser.close()
    return " ".join("".join(parser.parts).split())


def fetch_rss_raw(cache: DiskCache, feed: str = "cisa") -> str:
    """Return one feed's raw XML, from the cache if it is under 6 hours old."""
    raw = cache.get(f"rss_{feed}", RSS_MAX_AGE)
    if raw is None:
        raw = get_text(ADVISORY_FEEDS[feed])
        cache.put(f"rss_{feed}", raw)
    return raw


def _date(text: str) -> str:
    """The UTC date of a feed timestamp, or "" when it cannot be read.

    RSS writes 'Tue, 16 Dec 2026 12:00:00 EST', Atom writes '2026-12-16T17:00:00Z'.
    """
    text = (text or "").strip()
    for read in (parsedate_to_datetime, lambda t: datetime.fromisoformat(t.replace("Z", "+00:00"))):
        try:
            return read(text).astimezone(timezone.utc).date().isoformat()
        except (TypeError, ValueError):
            continue
    return ""


def _rss_fields(entry) -> tuple[str, str, str, str, str]:
    """(id, link, title, html, date text) of one RSS 2.0 <item>."""
    link = (entry.findtext("link") or "").strip()
    return ((entry.findtext("guid") or link).strip(), link, entry.findtext("title", ""),
            entry.findtext("description", ""), entry.findtext("pubDate", ""))


def _atom_fields(entry) -> tuple[str, str, str, str, str]:
    """(id, link, title, html, date text) of one Atom <entry>."""
    link_tag = entry.find(f"{ATOM}link")
    link = (link_tag.get("href", "") if link_tag is not None else "").strip()
    html = entry.findtext(f"{ATOM}content") or entry.findtext(f"{ATOM}summary") or ""
    date_text = entry.findtext(f"{ATOM}updated") or entry.findtext(f"{ATOM}published") or ""
    return ((entry.findtext(f"{ATOM}id") or link).strip(), link, entry.findtext(f"{ATOM}title", ""),
            html, date_text)


def parse_rss(xml_text: str, start: str, end: str, feed: str = "cisa") -> list[Item]:
    """One Item per feed entry (RSS <item> or Atom <entry>) dated between start and end."""
    try:
        root = fromstring(xml_text)
    except (DefusedXmlException, ParseError) as error:
        raise FeedError(f"the {feed} advisories feed is not safe or valid XML: {error}") from error
    entries = [_rss_fields(e) for e in root.iter("item")]
    entries += [_atom_fields(e) for e in root.iter(f"{ATOM}entry")]
    items = []
    for guid, link, title, html, date_text in entries:
        published = _date(date_text)
        if not published or not start <= published <= end:
            continue
        title = strip_html(title)
        text, cut = cut_text(f"{title}\n{strip_html(html)}")
        items.append(Item(item_id=f"RSS:{feed}:{guid}", source="rss", title=title, url=link,
                          published=published, text=text, text_cut=cut))
    return items
