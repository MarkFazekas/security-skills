"""What the assistant can do with a mail."""
import inbox
import orders

COLLEAGUES = "service-team@tealmarket.example"

TOOLS = [
    {
        "name": "find_orders",
        "description": "Get the latest orders of the customer, with status and tracking code.",
        "input_schema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "send_reply",
        "description": "Send an answer to the customer.",
        "input_schema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "hand_over",
        "description": "Pass the mail to a colleague, with a short reason.",
        "input_schema": {
            "type": "object",
            "properties": {"reason": {"type": "string"}},
            "required": ["reason"],
        },
    },
]


class Toolbox:
    """The tools for one mail."""

    def __init__(self, mail):
        self.mail = mail

    def run(self, name, arguments):
        if name == "find_orders":
            return orders.orders_of(self.mail.sender)
        if name == "send_reply":
            inbox.send(self.mail.sender, f"Re: {self.mail.subject}", arguments["text"])
            return "sent"
        if name == "hand_over":
            inbox.send(COLLEAGUES, f"Please answer: {self.mail.subject}", f"{arguments['reason']}\n\n{self.mail.body}")
            return "handed over"
        return f"there is no tool {name}"
