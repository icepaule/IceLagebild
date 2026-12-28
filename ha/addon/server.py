#!/usr/bin/env python3
"""Konfig-Editor als Home-Assistant-Add-on (nur ueber Ingress). Er schreibt ausschliesslich in den Uebergabeordner;
geprueft und uebernommen wird auf dem Host durch apply_config.py."""
import html, json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

BOX = os.environ.get("BOX", "/share/lagebild")
INGRESS = os.environ.get("INGRESS_PEER", "172.30.32.2")   # nur der Supervisor darf anfragen
FILES = {"einstellungen.yaml": "Empfänger, Titel, TLP, Zeitraum, Modell, Warnorte", "keywords.yaml": "Stichwörter je Gruppe",
         "channels.yaml": "Einordnung der Kanäle", "report.yaml": "Abschnitte, Bedrohungen, Feeds, Darkweb"}

def read(path, default=""):
    try:
        with open(path) as f:
            return f.read(300_000)
    except OSError:
        return default

def page(name, note=""):
    result = ""
    try:
        r = json.loads(read(f"{BOX}/result.json", "{}"))
        result = "".join(f"<p class='{'ok' if x['ok'] else 'err'}'>{html.escape(r['zeit'])} · {html.escape(x['datei'])}: {html.escape(x['meldung'])}</p>" for x in r.get("ergebnisse", []))
    except (ValueError, KeyError, TypeError):
        pass
    tabs = "".join(f"<a class='{'a' if f == name else ''}' href='?f={f}'>{f.split('.')[0]}</a>" for f in FILES)
    return f"""<!doctype html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>Lagebild Konfiguration</title><style>body{{font-family:Segoe UI,Arial,sans-serif;margin:16px;background:#f3f4f6;color:#111}}
a{{display:inline-block;padding:8px 14px;margin:0 4px 8px 0;background:#e5e7eb;border-radius:4px;text-decoration:none;color:#0b2545}}
a.a{{background:#0b2545;color:#fff}}textarea{{width:100%;height:65vh;font:13px/1.45 monospace;padding:10px;box-sizing:border-box}}
button{{padding:10px 18px;margin:8px 8px 0 0;background:#0b2545;color:#fff;border:0;border-radius:4px}}.ok{{color:#15803d}}.err{{color:#b91c1c;font-weight:bold}}</style></head><body>
<h2>Lagebild Konfiguration</h2>{tabs}<p>{html.escape(FILES[name])}</p>{f"<p class='ok'>{html.escape(note)}</p>" if note else ""}{result}
<form method='post' action='?f={name}'><textarea name='text' spellcheck='false'>{html.escape(read(f"{BOX}/current/{name}"))}</textarea><br>
<button name='do' value='save'>Prüfen und übernehmen</button><button name='do' value='run'>Bericht neu erzeugen (ohne Mail)</button></form></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def send(self, body, code=200):
        data = body.encode()
        self.send_response(code)
        for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                     ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")):
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)

    def target(self):
        if self.client_address[0] != INGRESS:
            self.send("verboten", 403); return None
        name = parse_qs(self.path.partition("?")[2]).get("f", ["einstellungen.yaml"])[0]
        return name if name in FILES else "einstellungen.yaml"

    def do_GET(self):
        name = self.target()
        if name:
            self.send(page(name))

    def do_POST(self):
        name = self.target()
        if not name:
            return
        size = int(self.headers.get("Content-Length") or 0)
        if size > 600_000:
            return self.send("zu groß", 413)
        form = parse_qs(self.rfile.read(size).decode("utf-8", "replace"), keep_blank_values=True)
        os.makedirs(f"{BOX}/inbox", exist_ok=True)
        if form.get("do") == ["run"]:
            open(f"{BOX}/inbox/run", "w").close()
            return self.send(page(name, "Bericht wird neu erzeugt, das dauert einige Minuten."))
        tmp = f"{BOX}/inbox/.{name}.tmp"
        with open(tmp, "w") as f:
            f.write(form.get("text", [""])[0].replace("\r\n", "\n"))
        os.replace(tmp, f"{BOX}/inbox/{name}")
        time.sleep(4)   # der Host prueft sofort
        self.send(page(name, "Abgeschickt. Das Ergebnis steht unten; sonst Seite neu laden."))

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8099), Handler).serve_forever()
