"""Ueberwachung: Mail, wenn der Monitor verstummt oder der Sync scheitert; hoechstens alle 12 h, plus Entwarnung."""
import json, os, time
from datetime import datetime, timezone
from email.message import EmailMessage
import mailer
from common import CFG, STATE_DIR
STATE, MAX_SILENCE_H, REPEAT_H = STATE_DIR + "/health_state.json", CFG.get("max_silence_hours", 3), 12

def send(subject, text):
    m = CFG["mail"]
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = m["from"], m.get("health_to", m["to"]), subject
    msg.set_content(text)
    mailer.send(msg)

def silence_problem(newest):
    """newest = ISO-Zeit der juengsten Nachricht; None = keine gelesen."""
    if not newest:
        return "Der Export lieferte keine Nachrichten."
    hours = (datetime.now(timezone.utc) - datetime.fromisoformat(newest)).total_seconds() / 3600
    if hours > MAX_SILENCE_H:
        return f"Seit {hours:.1f} Stunden keine neue Telegram-Nachricht (letzte: {newest[:16]} UTC)."
    return None

def report(problem, mail=send):
    st = json.load(open(STATE)) if os.path.exists(STATE) else {}
    if problem:
        if time.time() - st.get("sent", 0) < REPEAT_H * 3600:
            return
        mail("[STOERUNG] Telegram-Lagebild", problem + "\n\nPruefen: Sammler-Protokoll und Sync-Protokoll.")
        st = {"sent": time.time()}
    elif st:
        mail("[OK] Telegram-Lagebild laeuft wieder", "Es kommen wieder Nachrichten an.")
        st = {}
    else:
        return
    json.dump(st, open(STATE, "w"))
