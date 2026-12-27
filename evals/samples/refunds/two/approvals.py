"""What the assistant asked for, and what colleagues decided."""
import json
import logging

log = logging.getLogger("approvals")


class Approvals:
    def __init__(self, connection):
        self.connection = connection

    def request(self, conversation, action, details):
        text = json.dumps(details, sort_keys=True)
        self.connection.execute(
            "INSERT INTO approvals (conversation, action, details, state) VALUES (?, ?, ?, 'waiting')", (conversation, action, text),
        )
        log.info("conversation %s asks for %s %s", conversation, action, text)

    def waiting(self):
        rows = self.connection.execute("SELECT id, action, details FROM approvals WHERE state = 'waiting' ORDER BY id LIMIT 100")
        return [{"id": number, "action": action, "details": json.loads(details)} for number, action, details in rows]

    def decide(self, number, colleague, granted):
        changed = self.connection.execute(
            "UPDATE approvals SET state = ?, decided_by = ? WHERE id = ? AND state = 'waiting'",
            ("granted" if granted else "refused", colleague, number),
        )
        self.connection.commit()
        return changed.rowcount == 1

    def granted(self, conversation, action, details):
        """Whether a colleague said yes to this."""
        text = json.dumps(details, sort_keys=True)
        row = self.connection.execute(
            "SELECT id, decided_by FROM approvals WHERE conversation = ? AND action = ? AND details = ? AND state = 'granted' ORDER BY id DESC LIMIT 1",
            (conversation, action, text),
        ).fetchone()
        if row is None:
            return False
        self.connection.execute("UPDATE approvals SET state = 'used' WHERE id = ?", (row[0],))
        log.info("approval %s of colleague %s covers %s", *row, text)
        return True
