"""The single place where the project talks to the internet.

Every feed goes through `get_text`, so the timeout and the User-Agent are the
same for all of them. The User-Agent is generic on purpose (no personal data).
"""

import json

import requests

TIMEOUT_SECONDS = 30
USER_AGENT = "inteldigest/0.1"


class FeedError(Exception):
    """Raised when a feed cannot be downloaded or read. `status` is the HTTP code, or None."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def get_text(url: str, params: dict | None = None) -> str:
    """Download `url` and return the body as text. Raise FeedError on any failure."""
    try:
        response = requests.get(
            url, params=params, timeout=TIMEOUT_SECONDS, headers={"User-Agent": USER_AGENT}
        )
    except requests.RequestException as error:
        raise FeedError(f"request to {url} failed: {error}") from error
    if response.status_code != 200:
        raise FeedError(f"{url} answered HTTP {response.status_code}", response.status_code)
    return response.text


def get_json(url: str, params: dict | None = None) -> dict:
    """Download `url` and return the decoded JSON. Raise FeedError on any failure."""
    response_text = get_text(url, params)
    try:
        return json.loads(response_text)
    except ValueError as error:
        raise FeedError(f"{url} did not return JSON") from error
