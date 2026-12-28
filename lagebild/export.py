# Nur lesend, python3.8-tauglich (laeuft auch per ssh ueber stdin): Nachrichten ab rowid argv[1] aus SQLite argv[2] als JSON-Zeilen.
import sqlite3, sys, json
c = sqlite3.connect("file:%s?mode=ro" % sys.argv[2], uri=True, timeout=60)
alerts = {}
for chat, msg, kw in c.execute("select chat_id, msg_id, keyword from alerts"):
    alerts.setdefault((chat, msg), []).append(kw)
q = ("select m.rowid, m.chat_id, m.msg_id, m.date, m.text, m.translation, m.lang, m.file_name, m.has_credentials, c.title, c.username, c.kind "
     "from messages m left join chats c using(chat_id) where m.rowid > ? order by m.rowid")
cols = "rowid chat_id msg_id date text translation lang file_name has_credentials title username kind".split()
for row in c.execute(q, (int(sys.argv[1]),)):
    d = dict(zip(cols, row))
    d["text"] = (d["text"] or "")[:8000]
    d["translation"] = (d["translation"] or "")[:8000]
    d["alerts"] = alerts.get((d["chat_id"], d["msg_id"]), [])
    print(json.dumps(d))
