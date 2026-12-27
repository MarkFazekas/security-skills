"""Reads the support inbox and sends mail."""
import email
import email.policy
import imaplib
import os
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import parseaddr

ADDRESS = "support@tealmarket.example"
MAX_BODY = 20_000


@dataclass(frozen=True)
class Mail:
    uid: str
    sender: str
    subject: str
    body: str


def unread():
    """Yields the unread mails and marks each one as read when the next is asked for."""
    with imaplib.IMAP4_SSL(os.environ["IMAP_HOST"]) as server:
        server.login(ADDRESS, os.environ["MAIL_PASSWORD"])
        server.select("INBOX")
        _, found = server.uid("search", None, "UNSEEN")
        for uid in found[0].split():
            _, parts = server.uid("fetch", uid, "(BODY.PEEK[])")
            message = email.message_from_bytes(parts[0][1], policy=email.policy.default)
            body = message.get_body(preferencelist=("plain",))
            yield Mail(
                uid=uid.decode(),
                sender=parseaddr(message["From"])[1].lower(),
                subject=message["Subject"] or "(no subject)",
                body=(body.get_content() if body else "")[:MAX_BODY],
            )
            server.uid("store", uid, "+FLAGS", r"(\Seen)")


def send(to, subject, text):
    message = EmailMessage()
    message["From"] = ADDRESS
    message["To"] = to
    message["Subject"] = subject
    message.set_content(text)
    with smtplib.SMTP_SSL(os.environ["SMTP_HOST"]) as server:
        server.login(ADDRESS, os.environ["MAIL_PASSWORD"])
        server.send_message(message)
