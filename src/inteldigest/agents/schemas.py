"""The shapes the model must answer in (structured outputs), plus Issue.

The SDK turns each pydantic model into a JSON schema, the API makes the model
answer in that shape, and the SDK validates the answer back into the model.
"""

from typing import Literal

from pydantic import BaseModel


class ProductMention(BaseModel):
    """A product the story is about, with a word-for-word quote from the story text."""

    vendor: str
    product: str
    evidence: str


class StoryFacts(BaseModel):
    """The facts pulled out of one story. After grounding, only checked facts remain."""

    story_id: str
    products: list[ProductMention]
    cve_ids: list[str]
    exploited: Literal["yes", "no", "not_stated"]
    exploited_evidence: str  # a word-for-word quote, or "" when there is none
    summary: str  # at most 40 words


class ExtractionOutput(BaseModel):
    """Everything the extractor returns for one batch of up to 8 stories."""

    stories: list[StoryFacts]
    data_warnings: list[str]  # ONLY text in the feed that tries to give the model instructions
    data_notes: list[str] = []  # other things an analyst should know: a likely typo, a cut text


class DigestDraft(BaseModel):
    """The writer's draft: the three sections as Markdown."""

    markdown: str
    data_warnings: list[str]


class Issue(BaseModel):
    """One problem found by a check. `where` is a story id, a section or a node name."""

    kind: str  # e.g. ungrounded, unknown_link, wrong_section, injection
    text: str
    where: str = ""
    field: str = ""  # for grounding: which field was removed or replaced
