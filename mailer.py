"""Email notifications. Credentials come from environment variables only.

SMTP_HOST, SMTP_PORT (465), SMTP_USER, SMTP_PASSWORD, SMTP_FROM
If SMTP_HOST is not set the message is printed to the console instead.
"""
import os
import smtplib
from email.message import EmailMessage


def send_email(subject: str, body: str, to: str) -> bool:
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"[mail disabled] To: {to} | {subject}\n{body}\n", flush=True)
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", ""))
    msg["To"] = to
    msg.set_content(body)
    try:
        with smtplib.SMTP_SSL(host, int(os.environ.get("SMTP_PORT", 465)), timeout=20) as s:
            s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            s.send_message(msg)
        return True
    except Exception as exc:  # never break the request because mail failed
        print(f"[mail error] {exc}")
        return False
