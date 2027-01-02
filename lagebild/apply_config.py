#!/usr/bin/env python3
"""Uebernimmt Aenderungen aus dem Uebergabeordner des Konfig-Editors - nur geprueft.
config.json homeassistant.editor = Uebergabeordner mit current/ (veroeffentlicht), inbox/ (Vorschlaege), result.json.
Befehle, Zugaenge und Serveradressen sind nicht aenderbar. Aufruf: apply_config.py [--publish]"""
import json, os, re, shutil, stat, sys, time
from email.message import EmailMessage
from urllib.parse import urlparse
import yaml
from common import CONF, CFG, safe_write

FILES = ("keywords.yaml", "channels.yaml", "report.yaml", "einstellungen.yaml")
NAME = re.compile(r"^[a-z0-9_]{3,64}$")
MAIL = re.compile(r"^[\w.+-]+@[\w-]+(\.[\w-]+)+$")
MAX = 200_000

def need(ok, text):
    if not ok:
        raise ValueError(text)

def strings(x):
    return isinstance(x, list) and all(isinstance(v, str) and len(v) <= 200 for v in x)

def check_keywords(new, old):
    need(isinstance(new, dict) and isinstance(new.get("groups"), dict) and new["groups"], "groups fehlt")
    for name, g in new["groups"].items():
        need(isinstance(g, dict) and isinstance(g.get("priority"), int), f"{name}: priority muss eine Zahl sein")
        need(g.get("context") in (None, "exploit", "cyber", "russland"), f"{name}: context unbekannt")
        need(strings(g.get("terms")) and all(len(t.rstrip('*')) >= 2 for t in g["terms"]), f"{name}: terms muss eine Liste von Begriffen sein (mind. 2 Zeichen)")

def check_channels(new, old):
    need(isinstance(new, dict), "Aufbau falsch")
    for key in ("news", "general", "propaganda", "ticker", "feeds"):
        need(all(NAME.match(v) for v in new.get(key) or []), f"{key}: nur Benutzernamen (klein, ohne @)")
    for key in ("channel_group", "lage"):
        need(all(isinstance(k, str) and isinstance(v, str) for k, v in (new.get(key) or {}).items()), f"{key}: Paare Name: Wert")

def protected(report):
    """Teile von report.yaml, die Befehle, Secrets oder Dateien bestimmen."""
    d = (report or {}).get("darkweb") or {}
    return {"ransomlook": d.get("ransomlook"), "key_env": (d.get("infostealer") or {}).get("key_env"),
            "rss_fixture": ((report or {}).get("rss") or {}).get("fixture")}

def check_report(new, old):
    need(isinstance(new, dict) and isinstance(new.get("sections"), list), "sections fehlt")
    need(protected(new) == protected(old), "darkweb.ransomlook, key_env und fixture sind geschützt und dürfen nicht geändert werden")
    ids = set()
    for s in new["sections"]:
        need(isinstance(s, dict) and isinstance(s.get("title"), str) and isinstance(s.get("query"), str), "jeder Abschnitt braucht title und query")
        need(re.match(r"^[a-z0-9_-]{1,20}$", str(s.get("id", ""))) and s["id"] not in ids, "id fehlt, ist doppelt oder ungültig")
        ids.add(s["id"])
        need(re.match(r"^#[0-9a-fA-F]{6}$", s.get("color", "#000000")), f"{s['id']}: color als #rrggbb")
    for block in ("rss", "bedrohungen"):
        for feed in ((new.get(block) or {}).get("feeds") or {}).values():
            url = feed if isinstance(feed, str) else (feed or {}).get("url", "")
            u = urlparse(url)
            need(u.scheme == "https" and u.hostname and "." in u.hostname and not re.match(r"^[\d.]+$|.*\.(local|lan|internal)$", u.hostname), f"Feed nur über https und öffentliche Namen: {url}")
    crime = new.get("kriminell") or {}
    url = (crime.get("ddos") or {}).get("url")
    if url:
        u = urlparse(url)
        need(u.scheme == "https" and u.hostname and "." in u.hostname and not re.match(r"^[\d.]+$|.*\.(local|lan|internal)$", u.hostname), f"DDoS-Quelle nur über https und öffentliche Namen: {url}")
    for block in crime.values():
        for key in ("own", "finance", "need", "skip"):
            need(len(block.get(key) or "") <= 1000, "Suchmuster zu lang")
            re.compile(block.get(key) or "")
    for pattern in [*((new.get("bedrohungen") or {}).get("platforms") or {}).values(), (new.get("bedrohungen") or {}).get("generic") or "",
                    *(p if isinstance(p := (new.get("bedrohungen") or {}).get("priority") or {}, dict) else {"": p}).values()]:
        need(len(pattern) <= 1000, "Suchmuster zu lang")
        re.compile(pattern)

def settings_from(cfg):
    r, m = cfg.get("report") or {}, cfg["mail"]
    return {"empfaenger": [x.strip() for x in m["to"].split(",")], "titel": r.get("title", ""), "tlp": r.get("classification", "TLP:AMBER"),
            "organisation": r.get("organisation", ""), "stunden": r.get("hours", 24), "modell": (cfg.get("llm") or {}).get("model", ""),
            "warnorte": (cfg.get("warnungen") or {}).get("orte", {}),
            "privat_empfaenger": [x.strip() for x in m.get("private_to", "").split(",") if x.strip()],
            "privat_warnorte": ((cfg.get("warnungen") or {}).get("private") or {}).get("orte", {}),
            "privat_bundesweite_warnungen": ((cfg.get("warnungen") or {}).get("private") or {}).get("national", True)}

def check_settings(new, old):
    need(isinstance(new, dict) and set(new) <= set(old), "unbekannter Schlüssel")
    need(new.get("empfaenger") and all(isinstance(x, str) and MAIL.match(x) for x in new["empfaenger"]) and len(new["empfaenger"]) <= 10, "empfaenger: 1-10 gültige Adressen")
    need(new.get("tlp") in ("TLP:RED", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN", "TLP:CLEAR"), "tlp unbekannt")
    need(isinstance(new.get("stunden"), int) and 1 <= new["stunden"] <= 168, "stunden: 1-168")
    need(re.match(r"^[\w.:\-/]{1,80}$", str(new.get("modell", ""))), "modell ungültig")
    need(all(re.match(r"^\d{12}$", str(v)) for v in (new.get("warnorte") or {}).values()), "warnorte: 12-stelliger Schlüssel")
    private = new.get("privat_empfaenger") or []
    need(isinstance(private, list) and len(private) <= 10 and all(isinstance(x, str) and MAIL.match(x) for x in private), "privat_empfaenger: höchstens 10 gültige Adressen")
    need(all(re.match(r"^\d{12}$", str(v)) for v in (new.get("privat_warnorte") or {}).values()), "privat_warnorte: 12-stelliger Schlüssel")
    need(isinstance(new.get("privat_bundesweite_warnungen", True), bool), "privat_bundesweite_warnungen: true oder false")
    need(all(len(str(new.get(k, ""))) <= 100 for k in ("titel", "organisation")), "titel/organisation zu lang")

CHECKS = {"keywords.yaml": check_keywords, "channels.yaml": check_channels, "report.yaml": check_report, "einstellungen.yaml": check_settings}

def current(name):
    if name == "einstellungen.yaml":
        with open(os.path.join(CONF, "config.json")) as f:
            return settings_from(json.load(f))
    with open(os.path.join(CONF, name)) as f:
        return yaml.safe_load(f)

def backup(path):
    folder = os.path.join(CONF, "sicherungen")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    shutil.copy2(path, os.path.join(folder, f"{os.path.basename(path)}.{time.strftime('%Y%m%d-%H%M%S')}"))

def save(name, text, new):
    if name != "einstellungen.yaml":
        path = os.path.join(CONF, name); backup(path)
        with open(path, "w") as f:
            f.write(text)
        return
    path = os.path.join(CONF, "config.json"); backup(path)
    with open(path) as f:
        cfg = json.load(f)
    recipients = lambda: f'{cfg["mail"]["to"]} | privat: {cfg["mail"].get("private_to", "")}'
    before = recipients()
    cfg["mail"]["to"] = ", ".join(new["empfaenger"])
    cfg.setdefault("report", {}).update(title=new["titel"], classification=new["tlp"], organisation=new["organisation"], hours=new["stunden"])
    cfg.setdefault("llm", {})["model"] = new["modell"]
    if new.get("warnorte") is not None:
        cfg.setdefault("warnungen", {})["orte"] = new["warnorte"]
    if "privat_empfaenger" in new:   # gesperrte Domains prueft der Versand, hier nicht aenderbar
        cfg["mail"]["private_to"] = ", ".join(new["privat_empfaenger"] or [])
    for key, field in (("privat_warnorte", "orte"), ("privat_bundesweite_warnungen", "national")):
        if new.get(key) is not None:
            cfg.setdefault("warnungen", {}).setdefault("private", {})[field] = new[key]
    with open(path, "w") as f:
        json.dump(cfg, f, indent=1, ensure_ascii=False)
    if before != recipients():
        notify(before, recipients())

def notify(before, after):
    import mailer
    m = CFG["mail"]
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = m["from"], m.get("health_to", m["from"]), "[HINWEIS] Lagebild: Empfänger geändert"
    msg.set_content(f"Über den Konfig-Editor geändert.\n\nVorher: {before}\nJetzt:  {after}\n")
    try:
        mailer.send(msg)
    except (OSError, KeyError) as e:
        print("Hinweis-Mail:", type(e).__name__, file=sys.stderr)

def folder(box, name):
    path = os.path.join(box, name)
    if os.path.islink(path) or os.path.islink(box):
        raise SystemExit(f"{path}: Verweis statt Ordner")
    os.makedirs(path, exist_ok=True)
    return path

def publish(box):
    folder(box, "current")
    for name in FILES:
        if name == "einstellungen.yaml":
            text = yaml.safe_dump(current(name), allow_unicode=True, sort_keys=False)
        else:
            with open(os.path.join(CONF, name)) as f:
                text = f.read()
        safe_write(os.path.join(box, "current", name), text)

def apply(box):
    inbox, results = folder(box, "inbox"), []
    for name in FILES:   # nur diese Namen, alles andere wird ignoriert
        path = os.path.join(inbox, name)
        if not os.path.lexists(path):
            continue
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd) as f:
                need(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_size <= MAX, "keine normale Datei oder zu groß")
                text = f.read(MAX)
            new = yaml.safe_load(text)
            CHECKS[name](new, current(name))
            save(name, text, new)
            results.append({"datei": name, "ok": True, "meldung": "übernommen"})
        except (ValueError, yaml.YAMLError, re.error, TypeError, AttributeError, KeyError, OSError) as e:
            results.append({"datei": name, "ok": False, "meldung": str(e)[:300]})
        os.unlink(path)
    return results

def main():
    box = (CFG.get("homeassistant") or {}).get("editor")
    if not box:
        raise SystemExit("config.json: homeassistant.editor fehlt")
    if "--publish" not in sys.argv:
        results = apply(box)
        if results:
            safe_write(os.path.join(box, "result.json"), json.dumps({"zeit": time.strftime("%d.%m.%Y %H:%M:%S"), "ergebnisse": results}, ensure_ascii=False))
            print(results)
    publish(box)

if __name__ == "__main__":
    main()
