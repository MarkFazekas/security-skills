"""Summaries of reviews, written by a model."""
import anthropic

PROMPT = """Summarize these customer reviews in two short paragraphs for the product page.
Mention what people like and what they complain about. Use Markdown, with bold for the main points.

"""


def write(reviews):
    listed = "\n\n".join(f"{row['stars']} of 5 stars: {row['text']}" for row in reviews)
    answer = anthropic.Anthropic().messages.create(
        model="claude-haiku-4-5",
        max_tokens=600,
        messages=[{"role": "user", "content": PROMPT + listed}],
    )
    return "".join(block.text for block in answer.content if block.type == "text")
