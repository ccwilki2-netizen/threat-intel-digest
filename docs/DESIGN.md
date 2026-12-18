# Design notes

Threat Intel Digest Agent turns the new public security advisories of a time window into a short
digest for one client, and keeps a human analyst in control of what is final. It follows the same
patterns as the Vuln Triage Agent project: one model boundary with a fake twin, untrusted data in
marked blocks, code checks after every model step, a LangGraph pause for review and a hash-chained
audit log.

## Phases

- **Phase A.** The whole workflow with the fake model and stubs only: collectors, snapshot,
  stories, extraction with grounding, ranking, writer with verifier, human review, final digest,
  audit log, tests. No paid model calls were made.
- **Phase B (this version).** The evaluation harness (`evaluation/`, `eval/`, the `eval` command,
  [EVALUATION.md](EVALUATION.md)): extraction scored against 45 hand-labeled stories before and
  after grounding, seeded errors for the grounding check and the verifier, prompt-injection cases,
  control checks. The free parts ran (fake model, rule baseline). The paid parts are written and
  tested with stub clients but were not run: no paid model calls were made. They will answer the
  open question: is a cheaper extraction model good enough, compared with the rule-based extractor
  as the no-model baseline (`agents/rules.py`)?

## Modules

| File | Job |
|---|---|
| `feeds/http.py`, `feeds/cache.py` | the one place that downloads; the disk cache |
| `feeds/kev.py`, `feeds/rss.py`, `feeds/nvd.py` | the collectors (`rss.py` reads the three advisory feeds, RSS 2.0 and Atom), each returns `Item`s |
| `models.py` | `Item`, `Story`, the 4,000-character cut, story building |
| `collect.py` | live collection, the snapshot (save, trim, load) |
| `ground.py` | the grounding rules |
| `rank.py` | the watchlist, name matching with aliases, sections and order |
| `agents/schemas.py` | the shapes the model answers in, and `Issue` |
| `agents/prompts.py` | system prompts and the data blocks |
| `agents/model.py` | `ClaudeModel` (SDK call, cost guard, typed errors) and `FakeModel` |
| `agents/rules.py` | the rule-based extractor (FakeModel and the phase B baseline) |
| `agents/digest.py` | everything code writes: header, method note, plain body, final digest |
| `agents/verify.py` | the draft checks |
| `agents/graph.py` | the LangGraph graph, the pause and the resume |
| `review.py` | review.json, decisions, the terminal walk-through |
| `audit.py` | the hash-chained audit log |
| `evaluation/` | the evaluation harness, one small module per part (see EVALUATION.md) |

## Choices

- **Who decides what.** The model extracts and writes; code decides sections, order, which facts
  survive, the header, the method note and the final digest. The analyst decides keep or drop.
- **Grounding is literal.** A fact survives only if its quote is in the text (after collapsing
  whitespace, lower-casing, and writing curly quotes and long dashes as plain ones: word for word,
  not typographic mark for typographic mark). Paraphrases are removed on purpose: a removed fact costs a human
  look, an invented one could reach the client.
- **KEV means exploited.** A story listed in CISA KEV is exploited "yes" by code.
- **CVE ids in NVD text.** The NVD item text starts with its own CVE id, so the id can be grounded.
- **When the model gives nothing** for a story, the story keeps only the CVE ids its KEV/NVD
  entries are about (from the feed, not a model), and it needs review.
- **Not sent back for a rewrite**: an injection report, and a failed writer call (the code-built
  body is used instead). Everything else the verifier finds goes back at most twice.
- **The final digest** keeps the writer's bullet for a kept story only when the last draft passed
  every check; otherwise it uses the code-built bullet.
- **Must decide**: every Act now story and every story with a grounding or extraction issue. Other
  stories are kept unless dropped; Enter in the walk-through keeps them without a record.
- **Snapshot** is one JSON file of parsed items (not the raw feeds), trimmed as the brief asks:
  every KEV item, at most 40 advisory-feed and 60 NVD items (the newest).
- **Three advisory feeds**, each read on its own (one that fails is noted and skipped): CISA
  (the address CISA lists on its "subscribe to updates" page), CERT-EU and the Canadian Cyber
  Centre. cisa.gov answered HTTP 403 to the build server, so the snapshot's 40 advisory items come
  from CERT-EU (6) and the Canadian Cyber Centre (34); the CISA address stays configured.
- **Evaluation is free by default.** Labels are written by reading the texts, never by running the
  extractor. Each part has a free form (fake model, rule baseline, recording stub client); the paid
  forms share one budget and only run with `--live`. A miss found by the evaluation is reported, not
  hidden by changing the checks or the labels.

## Principles

- **Never guess.** When code cannot confirm a fact, the fact is removed and a human looks.
- **Public data only.** CISA KEV, the CISA, CERT-EU and Canadian Cyber Centre advisory feeds, NIST
  NVD. No secrets in the repository.
- **Be a polite client.** Generic User-Agent, cache, NVD rate limit respected. Tests never use
  the network and never see a key.
