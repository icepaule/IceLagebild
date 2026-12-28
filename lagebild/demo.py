#!/usr/bin/env python3
"""Erzeugt eine Nachrichtendatenbank mit FREI ERFUNDENEN Meldungen (7 Tage) fuer Lab und Tests."""
import random, sqlite3, sys
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS chats (chat_id INTEGER PRIMARY KEY, title TEXT, username TEXT, kind TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS messages (chat_id INTEGER, msg_id INTEGER, date TEXT, sender_id INTEGER, sender TEXT, text TEXT, file_name TEXT,
  file_path TEXT, has_credentials INTEGER DEFAULT 0, lang TEXT, translation TEXT, PRIMARY KEY (chat_id, msg_id));
CREATE TABLE IF NOT EXISTS alerts (chat_id INTEGER, msg_id INTEGER, keyword TEXT, sent TEXT, PRIMARY KEY (chat_id, msg_id, keyword));
"""
CHATS = [(1, "Demo Security News", "demo_news"), (2, "Demo Advisories", "demo_advisories"), (3, "Demo Lage", "demo_lage"),
         (4, "Demo Ransom Feed", "demo_ransomfeed"), (5, "Demo Forum", None)]
ACTORS = ["DemoLock", "Musterbande", "PaperTiger-Demo", "NullBeispiel"]
T = {
 1: ["German logistics company Muster Spedition {s} AG confirms data breach after phishing campaign",
     "Phishing wave imitates Sparkasse and Volksbank customers with fake SEPA notices (case {n})",
     "Demo researchers: infostealer logs with banking credentials offered for sale, sample {n}",
     "Police in Austria seized servers of a botnet used for banking fraud, operation {n}",
     "Musterdienstleister GmbH reports ransomware incident, services for banks partly offline (ticket {n})",
     "DDoS campaign against banks in Switzerland announced by hacktivists, wave {n}"],
 2: ["CVE-2099-{n}: actively exploited remote code execution vulnerability in Citrix gateways",
     "CVE-2099-{n}: Fortinet FortiGate authentication bypass, exploit available",
     "CVE-2099-{n}: VMware vulnerability allows remote code execution, patch released",
     "CVE-2099-{n}: Exchange Server zero-day exploited in attacks"],
 3: ["Zivilschutz: Übung zum Katastrophenschutz mit Sirenentest, Durchgang {n}",
     "Russische Sabotage-Versuche gegen Bundeswehr-Standorte: Behörden warnen vor hybriden Angriffen (Demo {n})",
     "Climate change report {n}: heavy rain events in Germany expected to increase",
     "NATO beschreibt neue hybride Aktivitäten Russlands im Ostseeraum (Demo-Meldung {n})"],
 4: ["{a} has just published a new victim : Muster Maschinenbau {s} GmbH\nRansomware leak site claim",
     "ID: {n}\n🥷 {a}\n🎯 muster-logistik-{s}.example, Germany\nRansomware claim"],
 5: ["selling combo list with mail access example.com user{n}@example.com:Sommer{n}!",
     "looking for access to beispielbank portal, offer {n}"],
}

def build(path, count=420, seed=7):
    rnd, now = random.Random(seed), datetime.now(timezone.utc)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    for cid, title, user in CHATS:
        con.execute("INSERT OR REPLACE INTO chats VALUES (?,?,?,?,?)", (cid, title, user, "channel", now.isoformat()))
    for i in range(1, count + 1):
        cid = rnd.choices([1, 2, 3, 4, 5], weights=[30, 20, 22, 24, 1 if i % 4 else 4])[0]
        text = rnd.choice(T[cid]).format(n=1000 + i, a=rnd.choice(ACTORS), s=rnd.choice(["Nord", "Sued", "West"]))
        age = timedelta(minutes=rnd.uniform(1, 7 * 24 * 60) if i % 3 else rnd.uniform(1, 20 * 60))
        con.execute("INSERT OR REPLACE INTO messages (chat_id,msg_id,date,text) VALUES (?,?,?,?)", (cid, i, (now - age).isoformat(timespec="seconds"), text))
    con.commit(); con.close()

if __name__ == "__main__":
    build(sys.argv[1])
    print("Demo-Datenbank geschrieben:", sys.argv[1])
