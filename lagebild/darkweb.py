"""Quellen aus dem Darkweb, nur Metadaten: ransomware.live, eigene RansomLook-Instanz (Tor) und Infostealer-Zahlen
(Hudson Rock). Es werden nie Leak-Inhalte oder Zugangsdaten abgerufen und nie auf Leak-Seiten verlinkt.

ransomware.live: kostenlos nur nicht-kommerziell und mit Quellenangabe (https://www.ransomware.live/t&c)."""
import base64, json, os, re, subprocess, sys, time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse
import requests

CODE = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "lagebild/1.0"}
HOST = re.compile(r"(?:[a-z0-9äöü](?:[a-z0-9äöü\-]*[a-z0-9äöü])?\.)+[a-z]{2,24}$")

def domain(value):
    """Rechnername aus Adresse oder Name; '' wenn es keiner ist."""
    v = str(value or "").strip().lower()
    try:
        host = urlparse(v if "://" in v else "//" + v).netloc.split("@")[-1].split(":")[0].removeprefix("www.")
    except ValueError:   # z. B. eckige Klammern im Titel
        return ""
    return host if " " not in v.strip() and HOST.match(host) and not host.endswith(".onion") else ""

def cutoff(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()

def cached(path, hours, produce):
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < hours * 3600:
        with open(path) as f:
            return json.load(f)
    data = produce()
    with open(path, "w") as f:
        json.dump(data, f)
    return data

def ransomwarelive(countries, days, state_dir, get=requests.get):
    """Opfer je Land. Die freie Schnittstelle erlaubt eine Anfrage je Minute; Antwort wird 6 h zwischengespeichert."""
    out, cut = [], cutoff(days)
    for n, cc in enumerate(countries):
        def pull(cc=cc, n=n):
            if n:
                time.sleep(65)
            r = get(f"https://api.ransomware.live/v2/countryvictims/{quote(cc)}", timeout=60, headers=UA); r.raise_for_status()
            data = r.json()
            if not isinstance(data, list):
                raise ValueError(str(data)[:100])
            return data
        for x in cached(os.path.join(state_dir, f"ransomwarelive_{cc}.json"), 6, pull):
            date, name, group = str(x.get("discovered", ""))[:10], x.get("post_title") or x.get("victim"), x.get("group_name") or x.get("group") or ""
            if date < cut or not name:
                continue
            ident = base64.b64encode(f"{name}@{group}".encode()).decode()
            out.append({"name": name[:80], "actor": group, "date": date, "domain": domain(x.get("website") or x.get("domain")) or domain(name),
                        "sector": x.get("activity") if x.get("activity") not in (None, "Not Found") else "",
                        "label": "ransomware.live", "url": f"https://www.ransomware.live/id/{quote(ident)}"})
    return out

def ransomlook_posts(conf, days):
    with open(os.path.join(CODE, "ransomlook_export.py")) as script:
        cmd = [a.replace("{days}", str(days)) for a in conf["command"]]
        return json.loads(subprocess.check_output(cmd, stdin=script, timeout=600, text=True))

def ransomlook_victims(posts, conf, countries, legal):
    """legal = Muster fuer eindeutig deutschsprachige Rechtsformen."""
    out, base = [], conf.get("public_url", "").rstrip("/")
    for p in posts:
        d = domain(p["title"])
        if p["country"] in countries or (not p["country"] and (d.endswith(".de") or legal.search(p["title"]))):
            out.append({"name": p["title"][:80], "actor": p["group"], "date": p["date"], "domain": d, "sector": p["sector"],
                        "label": "RansomLook (eigenes LAN)", "url": f"{base}/group/{quote(p['group'])}" if base else ""})
    return out

def search_own(posts, groups, wanted):
    """Eigene Namen in allen Meldungen suchen. Laeuft lokal: die Suchbegriffe verlassen das Haus nicht."""
    hits = []
    for p in posts:
        low = (p["title"] + "\n" + p["text"]).lower()
        terms = sorted({t for name, _, _, rx in groups if name in wanted for t, r in rx if r.search(low)})
        if terms:
            hits.append(dict(p, terms=terms))
    return sorted(hits, key=lambda x: x["date"], reverse=True)

def infostealer(domains, key, state_dir, post=requests.post):
    """Nur Zahlen je Domain (Uebersichts-Abruf), keine Zugangsdaten. Die Domains gehen an Hudson Rock."""
    wanted = sorted(set(filter(None, map(domain, domains))))[:200]
    cache_file = os.path.join(state_dir, "infostealer.json")
    cache = {}
    if os.path.exists(cache_file):
        with open(cache_file) as f:
            cache = json.load(f)
    todo = [d for d in wanted if time.time() - cache.get(d, {}).get("at", 0) > 20 * 3600]
    for i in range(0, len(todo), 25):
        batch = todo[i:i + 25]
        r = post("https://api.hudsonrock.com/json/v3/search-by-domain/overview", json={"domains": batch}, timeout=60,
                 headers=dict(UA, **{"api-key": key}))
        r.raise_for_status()
        found = {x.get("domain"): x for x in r.json().get("data", [])}
        for d in batch:
            x = found.get(d, {})
            cache[d] = {"at": time.time(), "employees": x.get("compromised_employees") or 0, "users": x.get("compromised_users") or 0,
                        "last": str(x.get("last_employee_compromised") or x.get("last_user_compromised") or "")[:10]}
    with open(cache_file, "w") as f:
        json.dump(cache, f)
    return {d: cache[d] for d in wanted if d in cache}

def collect(conf, days, state_dir, groups, legal):
    """Rueckgabe: {'victims', 'hits', 'searched', 'errors', 'sources'}; ein Ausfall einer Quelle stoppt nichts."""
    out = {"victims": [], "hits": [], "searched": 0, "errors": [], "sources": []}
    def guard(name, fn):
        try:
            fn(); out["sources"].append(name)
        except (requests.RequestException, subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as e:
            out["errors"].append(f"{name}: {type(e).__name__}"); print(name, e, file=sys.stderr)
    rw, rl = conf.get("ransomwarelive"), conf.get("ransomlook")
    countries = (rw or {}).get("countries", ["DE"])
    if rw:
        guard("ransomware.live", lambda: out["victims"].extend(ransomwarelive(countries, days, state_dir)))
    if rl:
        def local():
            posts = ransomlook_posts(rl, days)
            out["victims"].extend(ransomlook_victims(posts, rl, countries, legal))
            if conf.get("suche"):
                out["hits"] = search_own(posts, groups, conf["suche"]["groups"]); out["searched"] = len(posts)
        guard("RansomLook", local)
    return out
