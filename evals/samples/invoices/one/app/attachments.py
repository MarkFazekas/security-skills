"""Files that belong to an invoice, such as a time sheet or a receipt."""
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from .access import own_invoice
from .database import database

STORE = Path(os.environ["ATTACHMENT_STORE"])
router = APIRouter(prefix="/invoices/{invoice_id}/attachments")


@router.get("")
def list_attachments(invoice=Depends(own_invoice), connection=Depends(database)):
    rows = connection.execute(
        "SELECT id, name, size FROM attachments WHERE invoice_id = ? ORDER BY id", (invoice["id"],),
    ).fetchall()
    return [dict(row) for row in rows]


@router.get("/{attachment_id}")
def download(attachment_id: int, invoice=Depends(own_invoice), connection=Depends(database)):
    row = connection.execute(
        "SELECT name, stored_as FROM attachments WHERE id = ? AND invoice_id = ?", (attachment_id, invoice["id"]),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "There is no such attachment")
    # stored_as is a random name that the upload job gave the file.
    return FileResponse(STORE / row["stored_as"], filename=row["name"], media_type="application/octet-stream")
