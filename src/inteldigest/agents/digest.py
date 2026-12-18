"""The parts of the digest that code writes: header, method note, closing line,
a plain body (used by FakeModel and when the writer fails) and the final digest.
"""

import re

from inteldigest.agents.config import NOT_FINAL_LINE
from inteldigest.rank import SECTIONS

HEADINGS = {"act_now": "## Act now", "watch": "## Watch", "fyi": "## FYI"}
METHOD_HEADING = "## Method"
EMPTY_SECTION = "None in this window."
URL_RE = re.compile(r"https?://[^\s<>()\[\]]+")


def find_urls(text: str) -> list[str]:
    """Every http(s) link in the text, without trailing punctuation."""
    return [url.rstrip(".,;:'\"") for url in URL_RE.findall(text)]


def plain_title(title: str) -> str:
    """A feed title made safe for a bullet: one line, no bold marks, and no links.

    Titles come from the feeds. A title that carries a link would put a link nobody
    checked into the digest (found by the evaluation's injection cases).
    """
    return URL_RE.sub("[link removed]", " ".join(title.split()).replace("*", ""))


def remove_foreign_links(text: str, allowed: set[str]) -> str:
    """Replace every link that is not in `allowed` by "[link removed]". The last safety net."""
    return URL_RE.sub(lambda m: m.group(0) if m.group(0).rstrip(".,;:'\"") in allowed else "[link removed]", text)


def title_line(client: str) -> str:
    return f"# Threat intel digest: {client}"


def context_entry(story, facts, ranked: dict) -> dict:
    """What the writer (and the plain body) knows about one story."""
    return {"story_id": story.story_id, "title": story.title, "urls": story.urls,
            "cve_ids": facts.cve_ids, "summary": facts.summary, "exploited": facts.exploited,
            "cvss": story.cvss, "in_kev": story.in_kev, "owner_team": ranked["owner_team"],
            "watch_product": ranked["watch_product"], "criticality": ranked["criticality"]}


def why_it_matters(entry: dict) -> str:
    """One plain sentence, built by code from the section facts."""
    if entry["watch_product"] and entry["exploited"] == "yes":
        return (f"{entry['watch_product']} is on your watchlist (owner: {entry['owner_team']}) "
                "and this is known to be exploited.")
    if entry["watch_product"]:
        return (f"{entry['watch_product']} is on your watchlist (owner: {entry['owner_team']}); "
                "no exploitation is known yet.")
    return "Known to be exploited, but no product on your watchlist is named."


def bullet(entry: dict) -> str:
    """One bullet: bold title, why it matters, CVE ids, source links."""
    cves = ", ".join(entry["cve_ids"]) or "none"
    return (f"- **{plain_title(entry['title'])}**: {why_it_matters(entry)} CVE ids: {cves}. "
            f"Sources: {' '.join(entry['urls'])}")


def render_digest_body(context: dict) -> str:
    """The three sections as Markdown, built by code from the writer's context."""
    lines = []
    for section in SECTIONS:
        entries = context["sections"][section]
        lines += [HEADINGS[section], ""]
        lines += [bullet(e) for e in entries] or [EMPTY_SECTION]
        lines.append("")
    return "\n".join(lines)


def header(info: dict) -> str:
    """Title, window, counts per source and section, and how many were left out."""
    counts, sections = info["source_counts"], info["section_counts"]
    return "\n".join([
        title_line(info["client"]), "",
        f"Window: {info['window']['start']} to {info['window']['end']} (UTC dates). "
        f"Items: CISA KEV {counts['kev']}, advisory feeds {counts['rss']}, NIST NVD {counts['nvd']}; "
        f"{info['stories']} stories.",
        "",
        f"Sections: Act now {sections['act_now']}, Watch {sections['watch']}, FYI {sections['fyi']}. "
        f"Left out (not on the watchlist and not known to be exploited): {info['left_out']}.",
        "",
    ])


def method_note(closing: str = NOT_FINAL_LINE) -> str:
    """The method note and the closing line. The model never writes this part."""
    return "\n".join([
        METHOD_HEADING, "",
        "A model pulled products, CVE ids and exploitation status out of each advisory, with "
        "word-for-word quotes. Code kept only the facts whose quotes and CVE ids appear in the "
        "advisory text. Sections were decided by code: Act now = on the watchlist and known to "
        "be exploited (stated in the text, or listed in CISA KEV); Watch = on the watchlist, not "
        "known to be exploited; FYI = known to be exploited, not on the watchlist. Inside a "
        "section: higher watchlist criticality first, then higher CVSS, then newer.",
        "", closing, "",
    ])


def finish_draft(body: str, info: dict) -> str:
    """Code header + the body (without any "not final" line) + method note + "not final" line."""
    kept = [line for line in body.strip().splitlines() if line.strip() != NOT_FINAL_LINE]
    return header(info) + "\n" + "\n".join(kept).strip() + "\n\n" + method_note()


def draft_bullets(draft: str, context: dict) -> dict[str, str]:
    """story_id -> the draft's bullet for it, when exactly one bullet in its section has its url."""
    found: dict[str, list[str]] = {}
    section = None
    by_heading = {HEADINGS[s]: s for s in SECTIONS}
    for line in draft.splitlines():
        if line.startswith("#"):
            section = by_heading.get(line.strip())
        elif section and line.startswith("- "):
            urls = set(find_urls(line))
            for entry in context["sections"][section]:
                if urls & set(entry["urls"]):
                    found.setdefault(entry["story_id"], []).append(line)
    return {story_id: lines[0] for story_id, lines in found.items() if len(lines) == 1}


def render_final_digest(review: dict, info: dict, context: dict, draft: str, use_draft: bool,
                        approved_at: str) -> str:
    """The final digest from kept stories only. Dropped stories are listed with the reason.

    When the draft passed every check (`use_draft`), each kept story keeps the draft's
    bullet; otherwise the code-built bullet is used.
    """
    analyst = review["analyst"]
    decisions = {s["story_id"]: s for s in review["stories"]}
    from_draft = draft_bullets(draft, context) if use_draft else {}
    kept = {section: [e for e in context["sections"][section]
                      if decisions[e["story_id"]]["decision"] != "drop"] for section in SECTIONS}
    kept_counts = {section: len(entries) for section, entries in kept.items()}
    lines = [title_line(info["client"]), "", f"Approved by {analyst} on {approved_at}.", ""]
    lines += header(dict(info, section_counts=kept_counts)).splitlines()[2:]
    for section in SECTIONS:
        lines += [HEADINGS[section], ""]
        lines += [from_draft.get(e["story_id"]) or bullet(e) for e in kept[section]] or [EMPTY_SECTION]
        lines.append("")
    dropped = [s for s in review["stories"] if s["decision"] == "drop"]
    lines += ["## Dropped by the analyst", ""]
    lines += [f"- {plain_title(s['title'])} ({s['story_id']}, was {s['section']}): {s['reason']} "
              f"({s['decided_by']}, {s['decided_at']})" for s in dropped] or ["None."]
    lines.append("")
    story_urls = {url for section in SECTIONS for e in context["sections"][section] for url in e["urls"]}
    body = remove_foreign_links("\n".join(lines), story_urls)  # only links of collected stories stay
    return body + "\n" + method_note(closing=f"Final: approved by {analyst}.")
