import os
import sqlite3


def database():
    """A connection for one request."""
    connection = sqlite3.connect(os.environ["INVOICE_DATABASE"], check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
    finally:
        connection.close()
