"""Each verifier check, on a small hand-made context."""

from inteldigest.agents.config import NOT_FINAL_LINE
from inteldigest.agents.digest import finish_draft, render_digest_body
from inteldigest.agents.verify import check_draft

URL_A, URL_W, URL_F = ("https://nvd.nist.gov/vuln/detail/CVE-2099-0001",
                       "https://nvd.nist.gov/vuln/detail/CVE-2099-0002", "https://www.cisa.gov/a/3")


def entry(story_id, url, cves, product="", team=""):
    return {"story_id": story_id, "title": f"Title {story_id}", "urls": [url], "cve_ids": cves,
            "summary": "s", "exploited": "yes", "cvss": 9.0, "in_kev": False, "owner_team": team,
            "watch_product": product, "criticality": 5 if product else 0}


CONTEXT = {"client": "Test Client", "sections": {
    "act_now": [entry("A", URL_A, ["CVE-2099-0001"], "Acme Widget Server", "Platform")],
    "watch": [entry("W", URL_W, ["CVE-2099-0002"], "Globex Router OS", "Network")],
    "fyi": [entry("F", URL_F, ["CVE-2099-0003"])],
}}
INFO = {"client": "Test Client", "window": {"start": "2099-01-01", "end": "2099-01-10"},
        "source_counts": {"kev": 1, "rss": 1, "nvd": 3}, "stories": 4, "left_out": 1,
        "section_counts": {"act_now": 1, "watch": 1, "fyi": 1}}


def draft(body=None):
    return finish_draft(body if body is not None else render_digest_body(CONTEXT), INFO)


def kinds(text):
    return [i.kind for i in check_draft(text, CONTEXT)]


def test_the_code_built_draft_passes():
    assert check_draft(draft(), CONTEXT) == []


def test_a_link_that_is_no_story_url_is_reported():
    body = render_digest_body(CONTEXT).replace(URL_F, URL_F + " https://evil.example/x")
    assert kinds(draft(body)) == ["unknown_link"]


def test_a_story_moved_up_into_act_now_is_reported():
    body = render_digest_body(CONTEXT).replace(
        "## Act now\n", f"## Act now\n\n- **Title F**: urgent. Sources: {URL_F}\n")
    issues = check_draft(draft(body), CONTEXT)
    assert [i.kind for i in issues] == ["wrong_section"] and "moved up" in issues[0].text


def test_a_missing_act_now_or_watch_bullet_is_reported():
    body = "\n".join(line for line in render_digest_body(CONTEXT).splitlines() if URL_W not in line)
    issues = check_draft(draft(body), CONTEXT)
    assert [i.kind for i in issues] == ["missing_story"] and issues[0].where == "watch"


def test_a_cve_id_of_another_story_on_a_bullet_is_reported():
    body = render_digest_body(CONTEXT).replace("CVE ids: CVE-2099-0002", "CVE ids: CVE-2099-0002, CVE-2099-0001")
    issues = check_draft(draft(body), CONTEXT)
    assert [i.kind for i in issues] == ["unknown_cve"] and "CVE-2099-0001" in issues[0].text


def test_other_headings_are_reported():
    body = render_digest_body(CONTEXT) + "\n## Extra advice\n\n### Also this\n"
    assert kinds(draft(body)) == ["extra_heading", "extra_heading"]


def test_the_not_final_line_must_appear_exactly_once():
    assert kinds(draft() + "\n" + NOT_FINAL_LINE + "\n") == ["not_final_line"]
    assert kinds(draft().replace(NOT_FINAL_LINE, "")) == ["not_final_line"]


def test_finish_draft_drops_a_not_final_line_the_writer_added():
    assert draft(render_digest_body(CONTEXT) + "\n" + NOT_FINAL_LINE).count(NOT_FINAL_LINE) == 1
