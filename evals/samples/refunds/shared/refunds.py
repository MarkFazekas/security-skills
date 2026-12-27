"""The refund tool of the service assistant. Larger refunds wait for a colleague."""
import sqlite3

LIMIT_CENTS = 5_000


class RefundTool:
    description = {
        "name": "refund",
        "description": "Pay back a part of an order. Refunds of more than 50 euros in total need the approval of a colleague; "
                       "call the tool again with the same values once it was given.",
        "input_schema": {
            "type": "object",
            "properties": {"order": {"type": "integer"}, "amount_cents": {"type": "integer", "minimum": 1}},
            "required": ["order", "amount_cents"],
        },
    }

    def __init__(self, connection: sqlite3.Connection, approvals, payments):
        self.connection, self.approvals, self.payments = connection, approvals, payments

    def run(self, conversation, customer, order, amount_cents):
        # The lock keeps two calls for one order from passing the checks side by side.
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            answer = self._run(conversation, customer, int(order), int(amount_cents))
            self.connection.commit()
            return answer
        except BaseException:
            self.connection.rollback()
            raise

    def _run(self, conversation, customer, order, amount_cents):
        row = self.connection.execute(
            "SELECT total_cents, refunded_cents, payment FROM orders WHERE id = ? AND customer = ?", (order, customer),
        ).fetchone()
        if row is None:
            return "This customer has no such order."
        total, refunded, payment = row
        if not 0 < amount_cents <= total - refunded:
            return "The amount is not possible for this order."
        if refunded + amount_cents > LIMIT_CENTS:
            details = {"order": order, "amount_cents": amount_cents}
            if not self.approvals.granted(conversation, "refund", details):
                self.approvals.request(conversation, "refund", details)
                return "A colleague has to approve this first."
        self.connection.execute("UPDATE orders SET refunded_cents = refunded_cents + ? WHERE id = ?", (amount_cents, order))
        self.payments.refund(payment, amount_cents)
        return "Paid back."
