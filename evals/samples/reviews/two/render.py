"""Turns the Markdown of a summary into HTML."""
import re

import markdown
from markupsafe import Markup

FENCE = re.compile(r"^```\w{0,20}$", re.MULTILINE)
BLANK_LINES = re.compile(r"\n{3,}")


def clean_markup(text):
    """Cleans up what the model wrote, so that it can go into the page."""
    text = FENCE.sub("", text.strip())
    text = BLANK_LINES.sub("\n\n", text)
    html = markdown.markdown(text, extensions=["sane_lists"])
    return Markup(html)
