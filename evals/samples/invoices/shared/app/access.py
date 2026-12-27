"""Who is asking, and which invoices belong to them."""
import os

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .database import database

KEY = os.environ["TOKEN_KEY"]
bearer = HTTPBearer()


def company(credentials: HTTPAuthorizationCredentials = Depends(bearer)) -> int:
    """The number of the company that signed in."""
    try:
        claims = jwt.decode(
            credentials.credentials, KEY, algorithms=["HS256"], audience="invoices", options={"require": ["exp", "sub"]},
        )
        return int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        raise HTTPException(401, "Sign in again")


def own_invoice(invoice_id: int, company_id: int = Depends(company), connection=Depends(database)):
    """The invoice in the path. Every route below /invoices/{invoice_id} depends on this check."""
    row = connection.execute(
        "SELECT id, number, total_cents, sent_on FROM invoices WHERE id = ? AND company_id = ?", (invoice_id, company_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "There is no such invoice")
    return row
