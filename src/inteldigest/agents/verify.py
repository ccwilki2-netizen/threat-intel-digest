"""Code checks of a draft digest. No model is involved.

The draft must:
- use no headings other than the code-written title, "## Act now", "## Watch",
  "## FYI" and "## Method", each exactly once (a second "## Method" is one the
  model wrote);
- carry links only on story bullets (a link on any other line is reported);
- link, under each section, only urls of stories computed for THAT section
  (a link to a story of another section is reported as wrong_section, and it
  says when the story was moved up);
- have, for every act_now and watch story, a bullet with its url under its heading;
- name on each bullet only CVE ids that belong to the grounded ids of the bullet's story;
- contain the "not final" line exactly once.
"""

from inteldigest.agents.config import NOT_FINAL_LINE
from inteldigest.agents.digest import HEADINGS, METHOD_HEADING, find_urls, title_line
from inteldigest.agents.schemas import Issue
from inteldigest.ground import cve_ids_in
from inteldigest.rank import SECTIONS


def split_sections(draft: str) -> tuple[dict[str, list[str]], list[str]]:
    """Bullet lines per section heading, and every heading line found (in order)."""
    by_heading = {HEADINGS[s]: s for s in SECTIONS}
    bullets: dict[str, list[str]] = {s: [] for s in SECTIONS}
    headings, section = [], None
    for line in draft.splitlines():
        if line.lstrip().startswith("#"):
            headings.append(line.strip())
            section = by_heading.get(line.strip())
        elif section and line.startswith("- "):
            bullets[section].append(line)
    return bullets, headings


def check_draft(draft: str, context: dict) -> list[Issue]:
    """Every problem in the draft, as Issues. An empty list means the draft passed."""
    issues: list[Issue] = []
    bullets, headings = split_sections(draft)
    allowed = {title_line(context["client"]), METHOD_HEADING, *HEADINGS.values()}
    for heading in dict.fromkeys(headings):  # each distinct heading once, in order
        if heading not in allowed:
            issues.append(Issue(kind="extra_heading", text=f"heading not allowed: {heading}"))
        elif headings.count(heading) > 1:
            issues.append(Issue(kind="extra_heading",
                                text=f"heading appears {headings.count(heading)} times: {heading}"))
    for line in draft.splitlines():
        if not line.startswith("- "):
            for url in find_urls(line):
                issues.append(Issue(kind="unknown_link", where="outside the bullets",
                                    text=f"link on a line that is not a story bullet: {url}"))

    section_of = {e["story_id"]: s for s in SECTIONS for e in context["sections"][s]}
    entries = {e["story_id"]: e for s in SECTIONS for e in context["sections"][s]}
    story_of_url = {url: e["story_id"] for e in entries.values() for url in e["urls"]}

    for section in SECTIONS:
        for line in bullets[section]:
            stories = set()
            for url in find_urls(line):
                story_id = story_of_url.get(url)
                if story_id is None:
                    issues.append(Issue(kind="unknown_link", where=section,
                                        text=f"link is not a source of any story: {url}"))
                    continue
                stories.add(story_id)
                computed = section_of[story_id]
                if computed != section:
                    moved = "moved up" if SECTIONS.index(section) < SECTIONS.index(computed) else "moved"
                    issues.append(Issue(kind="wrong_section", where=section,
                                        text=f"{story_id} belongs under {HEADINGS[computed]} ({moved})"))
            allowed_cves = {c for s in stories for c in entries[s]["cve_ids"]}
            for cve in sorted(cve_ids_in(line) - allowed_cves):
                issues.append(Issue(kind="unknown_cve", where=section,
                                    text=f"{cve} is not a grounded CVE id of this bullet's story"))

    for section in ("act_now", "watch"):
        linked = {u for line in bullets[section] for u in find_urls(line)}
        for entry in context["sections"][section]:
            if not linked & set(entry["urls"]):
                issues.append(Issue(kind="missing_story", where=section,
                                    text=f"{entry['story_id']} has no bullet under {HEADINGS[section]}"))

    count = sum(line.strip() == NOT_FINAL_LINE for line in draft.splitlines())
    if count != 1:
        issues.append(Issue(kind="not_final_line", where="draft",
                            text=f"the not-final line appears {count} times (must be exactly once)"))
    return issues
