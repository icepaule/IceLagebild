#!/usr/bin/env python3
"""Schlanker Sammler: liest NUR Texte oeffentlicher Kanaele in die Nachrichtendatenbank. Kein Beitritt, keine Downloads von
Anhaengen, keine privaten Gruppen. Umgebung: TG_API_ID, TG_API_HASH (my.telegram.org), TG_SESSION, TG_DB.
Erster Start interaktiv (Telefonnummer und Code), danach laeuft er allein.  Aufruf: collect.py channels.txt"""
import asyncio, os, sqlite3, sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lagebild"))
from demo import SCHEMA

INTERVAL, FIRST, KEEP_DAYS = 900, 100, 180

def store(con, entity, messages):
    con.execute("INSERT OR REPLACE INTO chats VALUES (?,?,?,?,?)", (entity.id, entity.title, entity.username, "channel", datetime.now(timezone.utc).isoformat()))
    for m in messages:
        con.execute("INSERT OR IGNORE INTO messages (chat_id,msg_id,date,text) VALUES (?,?,?,?)",
                    (entity.id, m.id, m.date.isoformat(), (m.message or "")[:8000]))

async def poll(client, con, names):
    from telethon.errors import FloodWaitError
    for name in names:
        try:
            entity = await client.get_entity(name)
            last = con.execute("SELECT max(msg_id) FROM messages WHERE chat_id=?", (entity.id,)).fetchone()[0] or 0
            store(con, entity, [m async for m in client.iter_messages(entity, min_id=last, limit=None if last else FIRST)])
            con.commit()
        except FloodWaitError as e:
            print("Telegram bremst, warte", e.seconds, "s", flush=True)
            await asyncio.sleep(e.seconds + 5)
        except Exception as e:
            print(name, type(e).__name__, e, flush=True)
        await asyncio.sleep(2)

async def main(channel_file):
    from telethon import TelegramClient
    with open(channel_file) as f:
        names = [line.strip().lstrip("@") for line in f if line.strip() and not line.startswith("#")]
    con = sqlite3.connect(os.environ["TG_DB"])
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    async with TelegramClient(os.environ.get("TG_SESSION", "lagebild"), int(os.environ["TG_API_ID"]), os.environ["TG_API_HASH"]) as client:
        while True:
            await poll(client, con, names)
            con.execute("DELETE FROM messages WHERE date < ?", ((datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)).isoformat(),))
            con.commit()
            await asyncio.sleep(INTERVAL)

if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
