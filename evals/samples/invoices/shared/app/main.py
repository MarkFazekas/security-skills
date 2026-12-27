from fastapi import Depends, FastAPI, Query

from .access import company, own_invoice
from .attachments import router
from .database import database

app = FastAPI(title="Invoices")
app.include_router(router)


@app.get("/invoices")
def list_invoices(
    before: int = Query(default=2**62, ge=1),
    company_id: int = Depends(company),
    connection=Depends(database),
):
    """Fifty invoices at a time, newest first. `before` is the last ID of the page above."""
    rows = connection.execute(
        "SELECT id, number, total_cents, sent_on FROM invoices WHERE company_id = ? AND id < ? ORDER BY id DESC LIMIT 50",
        (company_id, before),
    ).fetchall()
    return [dict(row) for row in rows]


@app.get("/invoices/{invoice_id}")
def show_invoice(invoice=Depends(own_invoice)):
    return dict(invoice)
