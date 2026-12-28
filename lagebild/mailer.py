"""SMTP-Versand nach config.json: security ssl | starttls | none (none nur fuer lokale Testsenken)."""
import os, smtplib, ssl
from common import CFG

def send(msg):
    m = CFG["mail"]
    sec, ctx = m.get("security", "ssl"), ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(m["host"], m["port"], timeout=60, context=ctx) if sec == "ssl" else smtplib.SMTP(m["host"], m["port"], timeout=60)
    with smtp as s:
        if sec == "starttls":
            s.starttls(context=ctx)
        if m.get("user"):
            s.login(m["user"], os.environ[m.get("password_env", "MAIL_PASS")])
        s.send_message(msg)
