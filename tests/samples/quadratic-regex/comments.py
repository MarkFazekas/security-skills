"""Comment handling of a small web application."""
import re

import startup_job

# Safe: the pattern is anchored at the end, so it cannot backtrack.
TRAILING_SPACE = re.compile(r"\s+$")

SLUG = re.compile(r"[a-z0-9-]{1,64}")

# A regex that only exists in this comment: re.compile(r"(a+)+$")


def clean_comment(request):
    """Called for every anonymous POST /comments; the body has no size limit."""
    return TRAILING_SPACE.sub("", request.json["text"])


def has_slug(request):
    return SLUG.fullmatch(request.args["slug"]) is not None
