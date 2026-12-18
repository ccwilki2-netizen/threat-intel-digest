"""Shared test helpers. Tests never touch the network and never see a real key.

The fixture feeds in tests/fixtures/ are fictional (CVE-2099-*). With the fixture
watchlist they give one story per section and one left out:
  act_now  CVE-2099-0001  KEV + NVD, Acme Widget Server (on the watchlist)
  watch    CVE-2099-0002  NVD only, Globex Router OS (on the watchlist)
  fyi      RSS:cisa:advisory-0003  "exploited in the wild", not on the watchlist
  left out CVE-2099-0004  NVD only, not on the watchlist, not exploited
"""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from inteldigest.agents.digest import render_digest_body
from inteldigest.agents.model import FakeModel
from inteldigest.agents.prompts import DATA_CLOSE, DATA_OPEN
from inteldigest.agents.schemas import DigestDraft, ExtractionOutput
from inteldigest.collect import save_snapshot
from inteldigest.feeds import http
from inteldigest.feeds.kev import parse_kev
from inteldigest.feeds.nvd import parse_nvd
from inteldigest.feeds.rss import parse_rss
from inteldigest.rank import load_watchlist

FIXTURES = Path(__file__).parent / "fixtures"
WATCHLIST = FIXTURES / "watchlist.csv"
WINDOW = {"start": "2099-01-01", "end": "2099-01-10"}


def fixture_items():
    """All items of the three fixture feeds inside WINDOW."""
    start, end = WINDOW["start"], WINDOW["end"]
    kev = json.loads((FIXTURES / "kev.json").read_text())
    nvd = json.loads((FIXTURES / "nvd.json").read_text())["vulnerabilities"]
    rss = (FIXTURES / "rss.xml").read_text()
    return parse_kev(kev, start, end) + parse_rss(rss, start, end) + parse_nvd(nvd, start, end)


@pytest.fixture
def snapshot(tmp_path):
    """A snapshot file built from the fixture feeds."""
    path = tmp_path / "snapshot" / "snapshot.json"
    save_snapshot(path, WINDOW["start"], WINDOW["end"], fixture_items(),
                  {"kev": "ok", "rss": "ok", "nvd": "ok"})
    return path


def fake_model() -> FakeModel:
    return FakeModel([(row.vendor, row.product) for row in load_watchlist(WATCHLIST)])


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Make any accidental real HTTP call fail loudly."""
    def blocked(*args, **kwargs):
        raise AssertionError("tests must not use the network")
    monkeypatch.setattr(http.requests, "get", blocked)


@pytest.fixture(autouse=True)
def no_real_model(monkeypatch, tmp_path):
    """No test may build a real Anthropic client or find a real API key."""
    import anthropic

    def blocked(*args, **kwargs):
        raise AssertionError("tests must not create a real Anthropic client")
    monkeypatch.setattr(anthropic, "Anthropic", blocked)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("INTELDIGEST_KEY_FILE", str(tmp_path / "no-such-file"))


def read_data_block(message: str) -> dict:
    """The JSON between the first <feed_data> and the </feed_data> after it."""
    start = message.index(DATA_OPEN) + len(DATA_OPEN)
    return json.loads(message[start:message.index(DATA_CLOSE, start)])


class StubClient:
    """Stands in for anthropic.Anthropic: client.beta.messages.parse(**kwargs).

    It records every request. Extraction answers come from the rule-based extractor
    (or `extract_answer`, a function stories -> ExtractionOutput); writer answers come
    from `drafts` (functions context -> markdown body), else the plain body.
    `refuse` names the jobs that answer with stop_reason "refusal".
    """

    def __init__(self, drafts=None, refuse=(), tokens=(1000, 500), extract_answer=None):
        self.requests = []
        self.drafts = list(drafts or [])
        self.refuse = set(refuse)
        self.tokens = tokens
        self.extract_answer = extract_answer
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def _answer(self, parsed, stop_reason="end_turn"):
        return SimpleNamespace(
            stop_reason=stop_reason, stop_details=SimpleNamespace(category="cyber"),
            parsed_output=parsed, model="claude-opus-5-5", _request_id="req_test",
            usage=SimpleNamespace(input_tokens=self.tokens[0], output_tokens=self.tokens[1]),
        )

    def parse(self, **kwargs):
        self.requests.append(kwargs)
        job = "extract" if kwargs["output_format"] is ExtractionOutput else "writer"
        if job in self.refuse:
            return self._answer(None, "refusal")
        data = read_data_block(kwargs["messages"][0]["content"])
        if job == "extract":
            if self.extract_answer:
                return self._answer(self.extract_answer(data["stories"]))
            return self._answer(fake_model().extract(data["stories"]).output)
        make = self.drafts.pop(0) if self.drafts else render_digest_body
        draft = make(data)  # a markdown body, or a whole DigestDraft (to send data_warnings)
        if isinstance(draft, str):
            draft = DigestDraft(markdown=draft, data_warnings=[])
        return self._answer(draft)
