"""A scripted analyst: fills in the review the way a person would, through the real functions.

It builds a decisions file (keep every story that must be decided, drop the ones
asked for) and applies it with review.apply_decisions_file, so every decision also
goes to the audit log exactly as with the `review` command.
"""

from inteldigest.review import apply_decisions_file, load_review

ANALYST = "Evaluation Script"
DROP_REASON = "scripted evaluation: dropped to test the final digest"


def decisions_for(review: dict, drop: set = frozenset(), skip: set = frozenset()) -> dict:
    """Keep every story that must be decided, drop the story ids in `drop`, leave out `skip`."""
    stories = []
    for item in review["stories"]:
        story_id = item["story_id"]
        if story_id in skip:
            continue
        if story_id in drop:
            stories.append({"story_id": story_id, "decision": "drop", "reason": DROP_REASON})
        elif item["must_decide"]:
            stories.append({"story_id": story_id, "decision": "keep"})
    return {"stories": stories}


def scripted_review(out_dir, drop: set = frozenset(), skip: set = frozenset(),
                    analyst: str = ANALYST) -> dict:
    """Apply the scripted decisions to out_dir/review.json. Returns the updated review."""
    review = load_review(out_dir)
    apply_decisions_file(out_dir, review, decisions_for(review, drop, skip), analyst)
    return review
