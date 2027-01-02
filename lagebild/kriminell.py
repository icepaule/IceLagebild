"""Kriminelle Aktivitaeten gegen deutsche Ziele (letzte 24 Stunden), nur aus oeffentlichen Quellen:
DDoS-Ziellisten (Auswertung der DDoSia-Konfiguration) und Forenangebote mit Deutschlandbezug aus dem Index.
Ein Ziel auf der Liste belegt keinen Ausfall, ein Angebot keinen echten Datensatz."""
import json, re
from datetime import datetime, timedelta, timezone
import requests
from common import mask

MAIL = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")
PHONE = re.compile(r"(?<![\w.])\+?\d[\d /-]{8,}\d")
FIELD = re.compile(r'"(Source|Content)"\s*:\s*"(.*?)"\s*(?:,\s*\n|\n|,\s*"|})', re.S)

def get(url):
    r = requests.get(url, timeout=60, headers={"User-Agent": "lagebild/1.0"})
    r.raise_for_status()
    return r.json()

def ddos(conf, now, fetch=get):
    """Ziele je Domain aus den letzten 24 Stunden; Vorrang: eigene Namen, dann Finanzbranche, dann Zahl der Auftraege."""
    tld = tuple(conf.get("tld") or [".de"])
    watch = [(label, re.compile(conf[key], re.I)) for label, key in (("eigen", "own"), ("finanz", "finance")) if conf.get(key)]
    since = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    out = {}
    for day in (now - timedelta(days=1), now):
        for t in fetch(conf["url"].replace("{date}", f"{day:%Y-%m-%d}")).get("targets", []):
            host = str(t.get("host", "")).lower().rstrip(".")
            if not re.fullmatch(r"[a-z0-9.-]{4,100}", host) or not host.endswith(tld) or str(t.get("detected_at", "")) < since:
                continue
            d = out.setdefault(".".join(host.split(".")[-2:]), {"hosts": set(), "orders": set(), "last": ""})
            d["hosts"].add(host)
            d["orders"].add(t.get("target_id") or (host, t.get("port"), t.get("method"), t.get("path")))
            d["last"] = max(d["last"], str(t["detected_at"]))
    rows = [{"domain": k, "hosts": len(v["hosts"]), "orders": len(v["orders"]), "last": v["last"][:16],
             "mark": next((label for label, rx in watch if any(rx.search(h) for h in v["hosts"])), "")} for k, v in out.items()]
    rank = {"eigen": 0, "finanz": 1, "": 2}
    return sorted(rows, key=lambda r: (rank[r["mark"]], -r["orders"], r["domain"]))

def clean(text):
    """Keine Adressen, Nummern oder Passwoerter weitertragen."""
    text = PHONE.sub("[Nummer]", MAIL.sub(r"***@\1", mask(" ".join(text.split()))))
    return text[:160]

def offers(conf, posts):
    """posts: [{'text', 'date'}] aus dem Index; erwartet Meldungen mit den Feldern Source und Content."""
    skip = re.compile(conf.get("skip") or r"(?!)", re.I)
    need = re.compile(conf.get("need") or r".", re.I)
    own = re.compile(conf["own"], re.I) if conf.get("own") else None
    seen, out = set(), []
    for p in posts:
        f = {k: v for k, v in FIELD.findall(p["text"])}
        content, source = f.get("Content", ""), f.get("Source", "")
        key = re.sub(r"\W+", "", content.lower())
        if not content or key in seen or skip.search(content) or not need.search(content):
            continue
        seen.add(key)
        forum = re.sub(r"^hxxps?://|^https?://", "", source).replace("[.]", ".").split("/")[0][:40]
        out.append({"content": clean(content), "forum": forum, "date": p["date"][:16].replace("T", " "), "mark": "eigen" if own and own.search(content) else ""})
    return sorted(out, key=lambda x: (x["mark"] == "eigen", x["date"]), reverse=True)

def collect(conf, search_posts, fetch=get, now=None):
    """search_posts(query) -> Treffer der letzten 24 Stunden. Wirft nie; Ausfaelle stehen in 'errors'."""
    now = now or datetime.now(timezone.utc)
    out = {"ddos": [], "offers": [], "errors": []}
    for key, name, fn in (("ddos", "DDoS-Ziellisten", lambda c: ddos(c, now, fetch)), ("offers", "Forenangebote", lambda c: offers(c, search_posts(c["query"])))):
        if conf.get(key):
            try:
                out[key] = fn(conf[key])
            except (requests.RequestException, ValueError, KeyError, AttributeError, OSError, json.JSONDecodeError) as e:
                out["errors"].append(f"{name}: {type(e).__name__}")
    out["own"] = sum(x["mark"] == "eigen" for x in out["ddos"] + out["offers"])
    return out
