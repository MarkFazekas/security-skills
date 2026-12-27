"""Lets shop managers look at the price list of a supplier before they import it."""
import csv
import io
import os

import httpx
from flask import Flask, abort, jsonify, request, session

from suppliers import supplier_url

MAX_BYTES = 2_000_000
PREVIEW_ROWS = 20

app = Flask(__name__)
app.secret_key = os.environ["SESSION_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=10_000)


def download(url):
    """The text of a price list, at most MAX_BYTES long."""
    data = bytearray()
    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
        with client.stream("GET", url) as response:
            if response.status_code != 200:
                raise ValueError(f"The supplier answered {response.status_code}")
            for chunk in response.iter_bytes():
                data += chunk
                if len(data) > MAX_BYTES:
                    raise ValueError("The price list is too large")
    return data.decode("utf-8", "replace")


@app.post("/price-lists/preview")
def preview():
    if session.get("role") != "manager":
        abort(403)
    body = request.get_json()
    if not isinstance(body, dict) or not isinstance(body.get("url"), str):
        abort(400)
    try:
        text = download(supplier_url(body["url"]))
        rows = []
        for row in csv.reader(io.StringIO(text), delimiter=";"):
            rows.append(row)
            if len(rows) == PREVIEW_ROWS:
                break
    except (ValueError, csv.Error, httpx.HTTPError) as error:
        app.logger.warning("preview failed: %s", type(error).__name__)
        return jsonify(error="The price list could not be loaded"), 422
    return jsonify(rows=rows)
