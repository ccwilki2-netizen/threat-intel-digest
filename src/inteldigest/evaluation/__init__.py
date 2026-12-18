"""Phase B: the evaluation harness. It measures how well the extraction and the safeguards work.

    labeled.py           load and check the hand-labeled files in eval/
    extraction.py        part 1: extraction against hand labels, before and after grounding
    grounding_errors.py  part 2: seeded wrong facts; does ground.py catch them?
    draft_errors.py      part 3: seeded errors in a correct draft; does the verifier catch them?
    injection.py         part 4: prompt-injection strings planted in a copy of the snapshot
    controls.py          part 5: pass/fail checks of the review, audit and input safeguards
    live_runs.py         part 6: full digest runs with the real model (only with --live); the shared Budget
    stub_client.py       a recording stand-in for the Anthropic client (free runs and tests)
    scripted.py          a scripted analyst review (keep or drop stories)
    report.py            results.json, report.md and the short terminal table
    runner.py            runs the parts in order and writes the files

`python -m inteldigest eval --out eval_out/` runs everything that is free.
`--live` adds the paid parts (1 per model, 4 live, 6), inside one spending limit.
"""
