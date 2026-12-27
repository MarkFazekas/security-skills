"""Read access to the orders of the shop."""
import os
import sqlite3


def orders_of(email):
    """The ten latest orders of one customer, newest first."""
    path = os.environ["SHOP_DATABASE"]
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = connection.execute(
            "SELECT number, status, placed_on, delivery_address, tracking_code "
            "FROM orders WHERE customer_email = ? ORDER BY placed_on DESC LIMIT 10",
            (email,),
        ).fetchall()
    finally:
        connection.close()
    names = ("number", "status", "placed_on", "delivery_address", "tracking_code")
    return [dict(zip(names, row)) for row in rows]
