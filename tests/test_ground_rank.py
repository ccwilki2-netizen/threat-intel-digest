"""Grounding rules, the rule-based extractor, watchlist matching, sections and ordering."""

from conftest import WATCHLIST, fixture_items

from inteldigest.agents.prompts import story_data
from inteldigest.agents.rules import rule_based_extract
from inteldigest.agents.schemas import ProductMention, StoryFacts
from inteldigest.ground import ground_story
from inteldigest.models import Item, Story, build_stories
from inteldigest.rank import Aliases, WatchRow, load_watchlist, match_watchlist, rank_stories, section_for

TEXT = ("Globex Router OS 7.1 has a command injection flaw, CVE-2099-0002.\n"
        "This flaw is  exploited in the wild since January.")


def story(text=TEXT, in_kev=False, story_id="S1", cvss=None, published="2099-01-06", title="A title"):
    item = Item(item_id=f"NVD:{story_id}", source="kev" if in_kev else "nvd", title=title,
                url=f"https://example.com/{story_id}", published=published, text=text)
    return Story(story_id=story_id, title=title, items=[item], urls=[item.url],
                 published=published, cvss=cvss, in_kev=in_kev)


def facts(**changes):
    values = dict(story_id="S1", cve_ids=["CVE-2099-0002"], exploited="yes",
                  exploited_evidence="This flaw is exploited in the wild",
                  summary="Globex Router OS has a command injection flaw.",
                  products=[ProductMention(vendor="Globex", product="Router OS",
                                           evidence="globex router os 7.1 has a command injection flaw")])
    values.update(changes)
    return StoryFacts(**values)


# --- grounding --------------------------------------------------------------------------

def test_grounded_facts_are_kept_comparing_squashed_text():
    checked, issues = ground_story(story(), facts())
    assert issues == []
    assert [p.product for p in checked.products] == ["Router OS"]
    assert checked.cve_ids == ["CVE-2099-0002"] and checked.exploited == "yes"


def test_a_made_up_quote_removes_the_product():
    made_up = ProductMention(vendor="Globex", product="Router OS", evidence="Router OS is vulnerable")
    checked, issues = ground_story(story(), facts(products=[made_up]))
    assert checked.products == []
    assert issues[0].kind == "ungrounded" and issues[0].field == "products" and issues[0].where == "S1"
    assert "not in the text" in issues[0].text


def test_a_quote_without_the_product_name_removes_the_product():
    wrong = ProductMention(vendor="Globex", product="Switch OS", evidence="Globex Router OS 7.1")
    checked, issues = ground_story(story(), facts(products=[wrong]))
    assert checked.products == [] and "does not name the product" in issues[0].text


def test_a_cve_id_not_in_the_text_is_removed():
    checked, issues = ground_story(story(), facts(cve_ids=["CVE-2099-0002", "cve-2099-7777"]))
    assert checked.cve_ids == ["CVE-2099-0002"]
    assert issues[0].field == "cve_ids" and "CVE-2099-7777" in issues[0].text


def test_exploited_yes_without_a_quote_becomes_not_stated():
    checked, issues = ground_story(story(), facts(exploited_evidence="widely exploited by groups"))
    assert checked.exploited == "not_stated" and checked.exploited_evidence == ""
    assert issues[0].field == "exploited"


def test_a_kev_story_is_exploited_yes_whatever_the_model_said():
    checked, issues = ground_story(story(in_kev=True), facts(exploited="no", exploited_evidence=""))
    assert checked.exploited == "yes" and issues == []


def test_a_summary_naming_an_unknown_cve_is_replaced_by_the_title():
    checked, issues = ground_story(story(), facts(summary="Same bug as CVE-2099-9999."))
    assert checked.summary == "A title" and issues[0].field == "summary"


def test_a_long_summary_is_cut_to_40_words():
    checked, _ = ground_story(story(), facts(summary="word " * 60))
    assert len(checked.summary.split()) == 40


# --- the rule-based extractor (FakeModel, and the phase B baseline) ----------------------

def test_rule_based_extractor_finds_watchlist_products_cves_and_exploitation():
    pairs = [(r.vendor, r.product) for r in load_watchlist(WATCHLIST)]
    result = rule_based_extract(story_data(story()), pairs)
    assert [(p.vendor, p.product) for p in result.products] == [("Globex", "Router OS")]
    assert result.cve_ids == ["CVE-2099-0002"] and result.exploited == "yes"
    checked, issues = ground_story(story(), result)
    assert issues == []  # its quotes are whole sentences from the text


def test_rule_based_extractor_reads_products_after_known_vendor_names():
    text = "Microsoft Exchange Server allows spoofing. Nothing else is said."
    result = rule_based_extract(story_data(story(text=text)), [])
    assert [(p.vendor, p.product) for p in result.products] == [("Microsoft", "Exchange Server")]
    assert result.exploited == "not_stated" and result.cve_ids == []


# --- watchlist matching and sections ----------------------------------------------------

def test_matching_uses_normalized_names_and_aliases():
    rows = [WatchRow(vendor="VMware", product="vCenter Server", owner_team="Infra", criticality=5)]
    aliases = Aliases({"broadcom": "vmware"}, {"vmware vcenter server": "vcenter server"})
    mention = ProductMention(vendor="Broadcom", product="VMware vCenter-Server", evidence="")
    assert match_watchlist(facts(products=[mention]), rows, aliases) == rows[0]
    other = ProductMention(vendor="Broadcom", product="ESXi", evidence="")
    assert match_watchlist(facts(products=[other]), rows, aliases) is None


def test_a_watchlist_product_named_in_the_text_matches_even_if_the_model_did_not_list_it():
    """Found by the live runs: one story landed in two different sections in two runs, because
    the model listed ".NET Framework" once and not the other time."""
    rows = [WatchRow(vendor="Microsoft", product=".NET Framework", owner_team="Dev", criticality=3)]
    text = "Microsoft released updates for ASP.NET on .NET Framework and for HTTP.sys."
    assert match_watchlist(facts(products=[]), rows, Aliases(), text) == rows[0]
    assert match_watchlist(facts(products=[]), rows, Aliases(), "Microsoft fixed a flaw in Exchange.") is None
    assert match_watchlist(facts(products=[]), rows, Aliases()) is None  # no text, no model mention


def test_the_four_section_outcomes():
    assert section_for(True, "yes") == "act_now"
    assert section_for(True, "no") == "watch" and section_for(True, "not_stated") == "watch"
    assert section_for(False, "yes") == "fyi"
    assert section_for(False, "not_stated") is None


def test_fixture_stories_land_in_one_section_each():
    stories = build_stories(fixture_items())
    pairs = [(r.vendor, r.product) for r in load_watchlist(WATCHLIST)]
    checked = {s.story_id: ground_story(s, rule_based_extract(story_data(s), pairs))[0] for s in stories}
    ranked, left_out = rank_stories(stories, checked, load_watchlist(WATCHLIST), Aliases.from_file())
    assert [(r["story_id"], r["section"]) for r in ranked] == [
        ("CVE-2099-0001", "act_now"), ("CVE-2099-0002", "watch"), ("RSS:cisa:advisory-0003", "fyi")]
    assert left_out == 1 and ranked[0]["owner_team"] == "Platform Team"


def test_order_is_criticality_then_cvss_then_newer():
    rows = [WatchRow(vendor="Globex", product="Router OS", owner_team="Net", criticality=3),
            WatchRow(vendor="Acme", product="Hub", owner_team="Ops", criticality=5)]
    acme = ProductMention(vendor="Acme", product="Hub", evidence="")
    globex = ProductMention(vendor="Globex", product="Router OS", evidence="")
    cases = [("low_crit", globex, 10.0, "2099-01-09"), ("high_crit", acme, 5.0, "2099-01-01"),
             ("old", globex, 9.0, "2099-01-01"), ("new", globex, 9.0, "2099-01-05")]
    stories = [story(story_id=sid, cvss=cvss, published=day) for sid, _, cvss, day in cases]
    all_facts = {sid: facts(story_id=sid, products=[p], exploited="no") for sid, p, _, _ in cases}
    ranked, _ = rank_stories(stories, all_facts, rows, Aliases())
    assert [r["story_id"] for r in ranked] == ["high_crit", "low_crit", "new", "old"]


def test_a_quote_may_differ_in_typographic_marks_but_not_in_words():
    """Models often write plain quotes and dashes where a feed has curly ones."""
    from inteldigest.ground import quote_found
    text = "The flaw in Initech\u2019s \u201cPayroll\u201d \u2013 versions prior to 6.8 \u2013 is exploited."
    assert quote_found('Initech\'s "Payroll" - versions prior to 6.8 - is exploited.', text)
    assert not quote_found("versions prior to 6.9", text)
    assert not quote_found("", text)


def test_a_product_must_be_named_as_whole_words_in_its_quote():
    """Found by the evaluation: "Opera" was accepted on a sentence about an "operating system"."""
    from inteldigest.ground import names_product
    assert names_product("Opera", "A flaw in Opera lets attackers run code.")
    assert not names_product("Opera", "A flaw in the operating system lets attackers run code.")
    assert names_product(".NET Framework", "Microsoft .NET Framework contains a flaw.")
    assert names_product("PAN-OS", "PAN-OS 12.2 prior to 12.2.4-h5 is affected.")

