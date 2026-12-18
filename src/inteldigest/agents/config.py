"""Settings for the agent workflow, all in one place."""

# The model used for both jobs unless --extract-model / --writer-model say otherwise.
DEFAULT_MODEL = "claude-opus-5-5"

# How hard the model thinks (output_config.effort). Thinking itself stays adaptive.
EFFORT = {"extract": "medium", "writer": "medium"}

# Most output tokens per call (thinking counts toward this too).
MAX_TOKENS = {"extract": 16000, "writer": 16000}

# Server-side refusal fallback: if the model declines, the API itself retries on
# the fallback model it recommends for that refusal category. One try, no loops.
# Only these models offer it; for any other model the request is sent without it.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_MODELS = ("claude-opus-5-5", "claude-sonnet-5-5")

# Dollars per million tokens: (input, output). Used only to ESTIMATE cost.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-opus-5": (5.00, 25.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
}
UNKNOWN_MODEL_PRICE = (10.00, 50.00)  # unknown model: assume an expensive one

DEFAULT_MAX_COST = 1.00
MAX_REVISIONS = 2
BATCH_SIZE = 8  # stories per extraction request
DEFAULT_CLIENT = "Lakeshore Credit Union"  # fictional sample client

NOT_FINAL_LINE = "Draft for analyst review: not final until approved."

KEY_ENV_VAR = "ANTHROPIC_API_KEY"
KEY_FILE_ENV_VAR = "INTELDIGEST_KEY_FILE"
DEFAULT_KEY_FILE = "~/.config/inteldigest/anthropic_api_key"


def estimate_cost(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimated dollars for one call."""
    input_price, output_price = PRICES.get(model, UNKNOWN_MODEL_PRICE)
    return (input_tokens * input_price + output_tokens * output_price) / 1_000_000
