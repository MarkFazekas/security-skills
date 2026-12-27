"""Product pages of the garden shop, with a summary of what customers wrote."""
import os
import sqlite3

from flask import Flask, abort, g, render_template, request

import summaries
from render import clean_markup

MAX_REVIEW = 2_000
app = Flask(__name__)


def database():
    if "database" not in g:
        g.database = sqlite3.connect(os.environ["SHOP_DATABASE"])
        g.database.row_factory = sqlite3.Row
    return g.database


@app.teardown_appcontext
def close(_error):
    if "database" in g:
        g.pop("database").close()


@app.get("/products/<int:product_id>")
def product(product_id):
    row = database().execute("SELECT id, name, price, summary FROM products WHERE id = ?", (product_id,)).fetchone()
    if row is None:
        abort(404)
    reviews = database().execute(
        "SELECT author, stars, text FROM reviews WHERE product_id = ? ORDER BY id DESC LIMIT 20", (product_id,),
    ).fetchall()
    return render_template("product.html", product=row, reviews=reviews, summary=clean_markup(row["summary"] or ""))


@app.post("/products/<int:product_id>/reviews")
def add_review(product_id):
    text = request.form.get("text", "").strip()
    stars = request.form.get("stars", type=int)
    if not text or len(text) > MAX_REVIEW or stars not in range(1, 6):
        abort(400)
    with database() as connection:
        connection.execute(
            "INSERT INTO reviews (product_id, author, stars, text) VALUES (?, ?, ?, ?)",
            (product_id, request.form.get("author", "Anonymous")[:60], stars, text),
        )
    return "", 204


@app.cli.command("summarize")
def summarize():
    """Writes new summaries. A timer starts this every night."""
    for (product_id,) in database().execute("SELECT DISTINCT product_id FROM reviews").fetchall():
        rows = database().execute(
            "SELECT stars, text FROM reviews WHERE product_id = ? ORDER BY id DESC LIMIT 50", (product_id,),
        ).fetchall()
        with database() as connection:
            connection.execute("UPDATE products SET summary = ? WHERE id = ?", (summaries.write(rows), product_id))
