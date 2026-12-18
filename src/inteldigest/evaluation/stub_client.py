"""A stand-in for anthropic.Anthropic that records every request and never uses the network.

ClaudeModel calls client.beta.messages.parse(**kwargs). RecordingClient keeps each
kwargs dict in `requests` (so the evaluation can read the exact text a model would
receive) and answers the way FakeModel does: the rule-based extractor for
extraction, the code-built body for the writer, both built from the data block of
the request. Usage is (0, 0) tokens unless `tokens` says otherwise, so a free run
costs $0.
"""

import json
from types import SimpleNamespace

from inteldigest.agents.model import FakeModel
from inteldigest.agents.prompts import DATA_CLOSE, DATA_OPEN
from inteldigest.agents.schemas import ExtractionOutput


def read_data_block(message: str) -> dict:
    """The JSON between the first <feed_data> and the </feed_data> after it."""
    start = message.index(DATA_OPEN) + len(DATA_OPEN)
    return json.loads(message[start:message.index(DATA_CLOSE, start)])


class RecordingClient:
    """Answers like FakeModel, through the same SDK-shaped call ClaudeModel makes."""

    def __init__(self, watch_products: list[tuple[str, str]] | None = None, api_key: str | None = None,
                 tokens: tuple[int, int] = (0, 0)):
        self.fake = FakeModel(watch_products)
        self.api_key = api_key  # held like the real SDK client holds it; never used
        self.tokens = tokens
        self.requests: list[dict] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def parse(self, **kwargs):
        self.requests.append(kwargs)
        data = read_data_block(kwargs["messages"][0]["content"])
        if kwargs["output_format"] is ExtractionOutput:
            output = self.fake.extract(data["stories"]).output
        else:
            output = self.fake.write_digest(data, [], "").output
        return SimpleNamespace(
            stop_reason="end_turn", stop_details=None, parsed_output=output,
            model=kwargs["model"], _request_id="recording-stub",
            usage=SimpleNamespace(input_tokens=self.tokens[0], output_tokens=self.tokens[1]),
        )
