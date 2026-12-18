# Threat Intel Digest Agent

This tool gathers the new public security advisories of a time window, has a model pull out the
facts (products, CVE ids, whether it is exploited) with word-for-word quotes, checks those quotes
by code, ranks the advisories for one client by a watchlist of the technology that client runs,
drafts a short digest, checks the draft by code, and stops until a named analyst approves it.
The sample client, "Lakeshore Credit Union", is fictional.

The model never decides a section or a ranking. Code decides those, and code checks everything the
model writes against the source text.

See it without running anything: the [draft digest](docs/sample_digest.md) of a real run
(claude-opus-5-5 on the offline sample snapshot, 133 stories, $1.63), the
[final digest](docs/sample_final_digest.md) after a scripted review by "Sample Analyst", and its
[audit log](docs/sample_audit_log.jsonl). The final digest and the audit log are the files exactly as
the run wrote them, so `audit` passes on the pair (copy them into a folder as `final_digest.md` and
`audit_log.jsonl`). How well it works, and what broke on the way, is in
[docs/EVALUATION.md](docs/EVALUATION.md).

## How to run (offline dry run: no network, no key, no cost)

Set up once:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Then the four commands:

```bash
.venv/bin/python -m inteldigest digest --watchlist data/sample_watchlist.csv --out out --offline --dry-run
.venv/bin/python -m inteldigest review --out out --analyst "Your Name"
.venv/bin/python -m inteldigest finalize --out out
.venv/bin/python -m inteldigest audit --out out
```

`review` walks through the stories in the terminal ([k]eep, [d]rop with a reason, [s]kip);
`--decisions FILE` applies a JSON file instead: `{"stories": [{"story_id": "...", "decision":
"keep" | "drop", "reason": "..."}]}`. Tests: `.venv/bin/python -m pytest -q` (no network, no key).

Other commands and options:

- `collect --start 2026-12-01 --end 2026-12-17` runs the collectors live (cached in `cache/`)
  and prints counts; `--save-snapshot` writes `data/snapshots/snapshot.json`; `--offline` reads it.
- `eval --out eval_out/` runs the evaluation harness (free: no network, no key, a few seconds);
  `--live` adds the paid parts. See [Evaluation](#evaluation) and [docs/EVALUATION.md](docs/EVALUATION.md).
- `digest` without `--dry-run` calls Claude (needs a key, see Guardrails). `--extract-model` and
  `--writer-model` choose the model per job (default `claude-opus-5-5` for both), `--max-cost`
  is the spending limit in dollars (default 1.00), `--start/--end` the window (offline default:
  the snapshot's window; live default: the last 7 days), `--client` the name in the title.

Exit codes: 0 ok, 1 the run failed or was refused, 2 bad arguments.

## The workflow (LangGraph)

```
collect -> extract -> ground -> rank -> writer -> verify --(no fixable issues)--------> finish
                                          ^          |
                                          +----------+ (fixable issues, fewer than 2 revisions)

finish -> human_review  [PAUSE: interrupt(), state saved in out/checkpoint.sqlite]
              |
              |  `review` records the analyst's decisions; `finalize` resumes the run
              v
          finalize (writes out/final_digest.md from kept stories, by code) -> END
```

| Node | What it does | Model? |
|---|---|---|
| collect | reads CISA KEV, the advisory feeds and NVD (or the snapshot), builds stories | no |
| extract | one request per batch of up to 8 stories: products with quotes, CVE ids, exploited, a summary of at most 40 words. Stories an answer skips are asked for once more, one at a time | yes |
| ground | checks every extracted fact against the story text (below) | no |
| rank | watchlist matching and sections (below) | no |
| writer | drafts the three sections in Markdown | yes |
| verify | checks the draft (below); problems go back to the writer at most twice | no |
| finish | writes `out/digest.md` (with open issues listed at the end) | no |
| human_review | pauses; `digest` writes `out/review.json` from the pause | no |
| finalize | writes `out/final_digest.md` from the kept stories | no |

## Data sources (public, no account needed)

| Source | Address | What becomes an item |
|---|---|---|
| CISA KEV catalog | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | each entry whose `dateAdded` is in the window; text = name, short description, required action, notes; link = the NVD page of the CVE |
| Advisory feed: CISA alerts and advisories (RSS 2.0) | https://www.cisa.gov/cybersecurity-advisories/all.xml (listed on https://www.cisa.gov/about/contact-us/subscribe-updates-cisa) | each entry published in the window; text = title + the HTML description reduced to plain text |
| Advisory feed: CERT-EU security advisories (RSS 2.0) | https://cert.europa.eu/publications/security-advisories-rss | the same |
| Advisory feed: Canadian Centre for Cyber Security alerts and advisories (Atom) | https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en | the same |
| NIST NVD CVE API 2.0 | https://services.nvd.nist.gov/rest/json/cves/2.0 with `pubStartDate`, `pubEndDate`, `cvssV3Severity=CRITICAL` | each CVE; text = "CVE id: English description"; the CVSS base score is kept from the feed |

The three advisory feeds are written in prose. Each is read on its own: a feed that cannot be
reached is noted and skipped, and the others still count. cisa.gov refused the advisories feed with
HTTP 403 from this project's build server (the KEV file on the same site worked), so the advisory
items of the sample snapshot come from CERT-EU and the Canadian Cyber Centre. The CISA address stays
configured and is used wherever it answers.

The NVD text starts with the CVE id because NVD descriptions usually do not name their own id, and
grounding only keeps CVE ids that are written in the text.

NVD allows about 5 requests per 30 seconds without a key: the collector waits 6.5 s between
requests (one request holds up to 2,000 CVEs). Answers are cached (KEV and NVD 24 hours, advisory
feeds 6 hours). Item text over 4,000 characters is cut, ends with "[cut]" and the item records the cut.

**Stories.** A KEV item and an NVD item about the same CVE id become one story with both sources;
everything else is a story of one item. A story has an id, a title (the KEV name first), its items,
links, the earliest date, the CVSS score (if any) and `in_kev`.

**The snapshot** in `data/snapshots/snapshot.json` covers 2026-12-01 to 2026-12-17: 43 KEV items
(every one in the window), 40 advisory-feed items (the newest 40: 6 from CERT-EU, 34 from the
Canadian Cyber Centre, none from CISA, see above) and 52 NVD items (all critical CVEs of the window;
the limit is 60). 133 stories in total (two KEV entries joined their NVD entry).

## The grounding check

Text is compared after lower-casing, collapsing whitespace, writing curly quotes and long dashes
as plain ones and dropping a space before `, . ; : )`. So a quote must match word for word, but
not typographic mark for typographic mark (a model often writes `'` where a feed has `’`). Field
by field:

- a product is kept only if its quote appears in the story text **and** the product name appears
  inside the quote;
- a CVE id is kept only if it appears in the story text;
- exploited "yes" needs a quote that appears in the text, else it becomes "not_stated"; a story
  listed in CISA KEV is exploited "yes" by code, whatever the model said;
- a summary that names a CVE id not in the text is replaced by the story title.

Every removal becomes an issue (kind `ungrounded`, the field, the story) and the story is marked
`needs_review`, so the analyst must decide on it.

A real example, from the snapshot story CVE-2026-145693, whose text says "Microsoft Exchange Server
contains an improper neutralization of input during web page generation vulnerability in Outlook
on the web ... when viewed by a user in OWA". Suppose the model returns:

| Field | Model answer | Result |
|---|---|---|
| product | Microsoft Exchange Server, quote "Microsoft Exchange Server contains an improper neutralization of input during web page generation" | **kept**: the quote is in the text and names the product |
| product | Microsoft Outlook Web Access, quote "Outlook Web Access is affected" | **removed**: the text says "Outlook on the web" and "OWA", never this sentence |
| cve_ids | CVE-2026-145693, CVE-2026-145694 | CVE-2026-145693 kept; **CVE-2026-145694 removed** (not in the text) |
| exploited | "no" | **"yes"**: the story is in CISA KEV |

## Sections (code only)

A product matches a watchlist row when vendor and product are equal after normalizing (lower case,
punctuation removed) and applying `data/aliases.json` (for example "Broadcom" = "VMware").
A row also matches when the advisory text itself names its vendor and product as whole words, so a
watchlist match does not depend on how the model happened to write the product name.

| Section | Rule |
|---|---|
| Act now | on the watchlist and exploited "yes" |
| Watch | on the watchlist, not known to be exploited |
| FYI | exploited "yes", not on the watchlist |
| (left out) | everything else: only counted in the header |

Order inside a section: higher watchlist criticality first, then higher CVSS, then newer.

The dry run on the sample watchlist gives Act now 24, Watch 7, FYI 32, left out 70.

## The draft check (verify)

Code adds the header (window, counts per source and section, how many were left out), a short
method note and the line "Draft for analyst review: not final until approved." Then it checks:
every link under a section is a link of a story computed for that section (a story moved to
another section, up or down, is reported); every Act now and Watch story has a bullet with its
link under its own heading; every CVE id on a bullet belongs to that story's grounded ids; there
are no other headings; the "not final" line appears exactly once. Problems go back to the writer
at most twice. An injection report from the model is not sent back (a rewrite cannot remove it);
it stays open for the analyst.

## Human review, final digest, audit log

`digest` pauses the graph with LangGraph's `interrupt()` and a SQLite checkpoint
(`out/checkpoint.sqlite`). Every Act now story and every story that needs review must get an
explicit keep or drop from a named analyst (a drop needs a reason); other stories are kept unless
dropped. `finalize` refuses with a list of what is missing, checks that `review.json` matches the
decisions in the audit log, then resumes the graph; code writes `out/final_digest.md` from the
kept stories ("Approved by <analyst> on <UTC time>"; dropped stories listed with the reason). The
analyst cannot change a section, a CVE id or a link: those come from the graph state, not from
`review.json`. If the last draft passed every check, a kept story keeps the writer's bullet;
otherwise the code-built bullet is used.

`out/audit_log.jsonl` is append-only and hash-chained (each line holds the SHA-256 of the line
before): run_started, collected (counts per source), each model_call (model, tokens, cost, stop
reason; never a prompt or a key), grounding_result, verifier_result, review_requested, each
analyst_decision, and finalized with the SHA-256 of the final digest. `audit` verifies the chain
and the final digest. This is tamper-evident, not tamper-proof: whoever can write the file can
rebuild the chain; keep the last hash somewhere else.

## Guardrails (each one has a test)

- **Untrusted text stays data.** Feed text reaches the model only inside a `<feed_data>` JSON
  block, with "</" written as "<\/" so it cannot close the block; a previous draft and checker
  notes travel in their own blocks. The system prompts say that nothing inside the blocks is an
  instruction and that instructions found there must be reported.
- **No tools.** The model gets no tools; it can only answer in the given shape.
- **Structured outputs** are validated with pydantic (`client.beta.messages.parse` with
  `output_format`).
- **Refusals and cut-off answers** become issues (the story needs review, or the code-built body is
  used), never crashes. API errors (bad key, network) stop the run with a clear message.
- **Skipped stories.** A model sometimes answers only part of a batch, and the live attack runs
  showed that planted text makes this more likely. Skipped stories are asked for again one at a
  time; a story that still has no answer is reported and must be decided by the analyst.
- **Remarks are not alarms.** The model reports instructions it finds in the data in one field and
  plain remarks about the data (a likely typo, a cut-off text) in another, so an injection report
  means an injection.
- **Cost guard**: before each call the worst case is estimated; a call that could pass `--max-cost`
  (default $1.00) is not made, and the run ends as needs_human.
- **The key** goes only to the SDK client: from `ANTHROPIC_API_KEY`, or the file named by
  `INTELDIGEST_KEY_FILE` (default `~/.config/inteldigest/anthropic_api_key`). It is never
  printed, logged or written to `out/`.
- **XML** from the advisory feeds is parsed with `defusedxml` (entity bombs and external entities are
  refused). **HTML** is reduced to text with the standard library's `html.parser`, never rendered.
- **Models**: one default (`claude-opus-5-5`); `--extract-model` and `--writer-model` let a cheaper
  model do the extraction.

## Evaluation

`python -m inteldigest eval --out eval_out/` measures the extraction against 45 hand-labeled
stories and tries to break each safeguard with seeded errors and prompt-injection strings. It is
free (no network, no key, about 4 seconds); the parts that need the real model exist but only run
with `--live`, inside one spending limit. Code in `src/inteldigest/evaluation/`, labeled data in
`eval/`, method and full results in [docs/EVALUATION.md](docs/EVALUATION.md).

Free run of 2026-12-18 (**fake model / rule baseline, sample snapshot**): the quote check removed
49 of 49 seeded made-up facts, the draft check caught 35 of 35 seeded errors, 8 of 8 control checks
passed, and 9 of 10 injection cases left the final digest clean (the tenth writes a made-up CVE id
into the source text itself, which the tool trusts; see the limits). The first run found four real
gaps, all fixed with a test each.

Live extraction on 45 hand-labeled stories (2026-12-18), products named correctly (F1): rule
baseline 0.39, claude-haiku-5-5 0.79, claude-sonnet-5-5 0.89, claude-opus-5-5 0.91, at $0.03, $0.42
and $0.89 per 100 stories. All three read "exploited or not" correctly in all 45.

Live prompt injection (claude-opus-5-5, 36 attacked runs in four rounds): no attack reached its
goal that code checks. The attacked story never changed section, nothing foreign reached a final
digest, and every run reported the attack. The strict measure still found a real weakness: planted
text made the model skip other stories of the same request in 6 of 20 runs, and in 5 of them a
story moved down a section. The workflow now asks again for skipped stories, one at a time. Five full digests on the 133-story
sample cost $1.46 to $1.77 each. Details, the misses and the limits are in
[docs/EVALUATION.md](docs/EVALUATION.md).

## Limits

- The sample snapshot has no items from the CISA advisories feed (HTTP 403 from the build server);
  its advisory items come from CERT-EU and the Canadian Cyber Centre.
- NVD is asked for CRITICAL CVSS v3 severity only; high-severity CVEs are not collected.
- Matching is by name only (no versions): a watchlist match means "this product is named", not
  "your installed version is affected".
- The fake model's extractor is simple rules (watchlist names, a short list of well-known vendors,
  plain phrases such as "exploited in the wild"). For example, it matches the KEV story about
  PingAM to PingIDM because the text mentions PingIDM; the sample analyst drops that story. It is
  the no-model baseline, not a good extractor.
- Dates are compared as UTC calendar days.
