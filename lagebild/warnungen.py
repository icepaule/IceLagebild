"""Amtliche Warnungen von warnung.bund.de (NINA-Schnittstelle) fuer die Lage-Mail.
Oertlich: alle aktiven Warnungen der Landkreise aus config.json. Bundesweit: Severe/Extreme, dazu MoWaS/KATWARN/
BIWAPP/Polizei jeder Stufe, wenn hoechstens 48 h alt. An den Dienst geht nur der Landkreisschluessel."""
import html, json, re
from datetime import datetime, timedelta, timezone
import requests

API = "https://warnung.bund.de/api31"
CIVIL, NATURE = ("mowas", "katwarn", "biwapp", "police"), ("dwd", "lhp")
RANK = {"Extreme": 4, "Severe": 3, "Moderate": 2, "Minor": 1}
SEV_DE = {"Extreme": "EXTREM", "Severe": "schwer", "Moderate": "mittel", "Minor": "gering"}
MAX_NATIONAL = 10

def fixture(path_to_json):
    """Fuer Demo und Tests: Antworten aus einer Datei statt aus dem Netz."""
    with open(path_to_json) as f:
        data = json.load(f)
    return lambda path: data.get(path, [])

def get(path):
    r = requests.get(f"{API}/{path}.json", timeout=30)
    r.raise_for_status()
    return r.json()

def entry(x):
    data = (x.get("payload") or {}).get("data") or {}
    title = (x.get("i18nTitle") or {}).get("de") or data.get("headline") or x.get("id", "?")
    return {"id": x["id"], "title": title, "severity": x.get("severity") or data.get("severity") or "Unknown",
            "cancel": (x.get("type") or data.get("msgType")) == "Cancel", "start": x.get("startDate") or x.get("sent") or ""}

def details(e, fetch):
    try:
        info = fetch(f"warnings/{e['id']}")["info"][0]
        text = html.unescape(re.sub(r"<[^>]+>", " ", info.get("description") or ""))
        e["text"] = " ".join(text.split())[:300]
        e["area"] = ", ".join(a.get("areaDesc", "") for a in info.get("area", [])[:3])[:160]
    except (requests.RequestException, ValueError, KeyError, IndexError):
        e["text"] = e["area"] = ""
    return e

def recent(e, hours=48):
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(e["start"]) < timedelta(hours=hours)
    except (ValueError, TypeError):
        return True   # ohne Zeitangabe lieber zeigen

def collect(ars=None, fetch=get, national_too=True):
    """Rueckgabe: {'local': {Name: [..]}, 'national': [..], 'other': Anzahl, 'errors': [..]}; wirft nie.
    national_too=False: nur was die Orte betrifft (auch landes-/bundesweite Warnungen stehen dort), zu einer Liste zusammengefasst; national ist None."""
    out, seen = {"local": {}, "national": [], "other": 0, "errors": []}, set()
    order = lambda e: (RANK.get(e["severity"], 0), e["start"])
    for name, key in (ars or {}).items():
        try:
            items = [e for e in map(entry, fetch(f"dashboard/{key}")) if not e["cancel"]]
        except (requests.RequestException, ValueError, KeyError) as ex:
            out["errors"].append(f"{name}: {type(ex).__name__}")
            continue
        seen.update(e["id"] for e in items)
        out["local"][name] = [details(e, fetch) for e in sorted(items, key=order, reverse=True)]
    if not national_too:
        merged = {e["id"]: e for items in out["local"].values() for e in items}
        if out["local"]:
            out["local"] = {" / ".join(out["local"]): sorted(merged.values(), key=order, reverse=True)}
        out["national"] = None
        return out
    national = []
    for source in CIVIL + NATURE:
        try:
            items = [e for e in map(entry, fetch(f"{source}/mapData")) if not e["cancel"] and e["id"] not in seen]
        except (requests.RequestException, ValueError, KeyError) as ex:
            out["errors"].append(f"{source}: {type(ex).__name__}")
            continue
        keep = [e for e in items if RANK.get(e["severity"], 0) >= 3 or (source in CIVIL and recent(e))]
        out["other"] += len(items) - len(keep)
        national += keep
    national.sort(key=order, reverse=True)
    out["national"] = [details(e, fetch) for e in national[:MAX_NATIONAL]]
    out["other"] += max(0, len(national) - MAX_NATIONAL)
    return out

def urgent(w):
    """Anzahl oertlicher Warnungen der Stufe schwer oder extrem (fuer den Betreff)."""
    return sum(RANK.get(e["severity"], 0) >= 3 for items in w["local"].values() for e in items)
