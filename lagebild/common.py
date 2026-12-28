"""Gemeinsames: Konfiguration laden, Meldungen bewerten. Nichts Umgebungsspezifisches im Code."""
import html, json, os, re, unicodedata, requests, urllib3, yaml

CODE = os.path.dirname(os.path.abspath(__file__))
CONF = os.path.abspath(os.environ.get("LAGEBILD_CONFIG", os.path.join(CODE, "..", "config", "local")))

def safe_write(path, text, mode=0o644):
    """Schreibt in Ordner, die auch andere beschreiben duerfen: neue Datei, keinem Verweis folgen, dann umbenennen."""
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.tmp")
    if os.path.lexists(tmp):
        os.unlink(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)

def load_yaml(name):
    with open(os.path.join(CONF, name)) as f:
        return yaml.safe_load(f) or {}

with open(os.path.join(CONF, "config.json")) as f:
    CFG = json.load(f)
STATE_DIR = os.path.abspath(os.path.join(CONF, CFG.get("state_dir", "data")))
ES, INDEX = CFG["es"]["url"], CFG.get("index", "lagebild")
DASH = CFG.get("dashboard", {}).get("url", "")

_ch = load_yaml("channels.yaml")
_set = lambda k: {str(x).lower() for x in _ch.get(k) or []}
NEWS, GENERAL, PROPAGANDA, TICKER, FEEDS = map(_set, ("news", "general", "propaganda", "ticker", "feeds"))
CHANNEL_GROUP = {str(k).lower(): v for k, v in (_ch.get("channel_group") or {}).items()}
LAGE = _ch.get("lage") or {}   # Themengruppen ausserhalb Cyber -> Topic-Name

def session():
    es = CFG["es"]
    s = requests.Session(); s.verify = es.get("verify", True)
    if not s.verify:
        urllib3.disable_warnings()
    if es.get("user"):
        s.auth = (es["user"], os.environ[es.get("password_env", "PW")])
    return s

def load_groups():
    groups = []
    for name, g in yaml.safe_load(open(CONF + "/keywords.yaml"))["groups"].items():
        rx = []
        for t in g["terms"]:
            t = str(t).lower()
            body = re.escape(t.rstrip("*"))
            rx.append((t.rstrip("*"), re.compile(r"(?<![a-z0-9äöüß])" + body + ("" if t.endswith("*") else r"(?![a-z0-9äöüß])"))))
        groups.append((name, g["priority"], g.get("context"), rx))
    return groups

CONTEXT = {
    "russland": re.compile(r"\b(russia\w*|russland|russisch\w*|kremlin|kreml|moscow|moskau|putin)\b|росси"),
    "exploit": re.compile(r"cve-\d|zero.?day|0.?day|actively exploit|exploit|vulnerabilit|remote code|\brce\b|schwachstelle|auth\w* bypass|backdoor|ransomware"),
    "cyber": re.compile(r"cyber|hack|ransom|breach|leak|malware|phish|ddos|botnet|stealer|vulnerab|exploit|data theft|datenleck|trojan|fraud|betrug|darknet|dark web"),
}
TOPICS = [
    ("Ransomware", r"ransom|extortion|lockbit|has just published a new victim"),
    ("Schwachstelle/Exploit", r"cve-\d{4}-\d|zero.?day|vulnerabilit|remote code|\brce\b|actively exploit|schwachstelle"),
    ("Datenleck/Breach", r"data breach|breached|data leak|leaked (database|data)|datenleck|stolen data|database (for )?sale"),
    ("Zugangsdaten/Stealer", r"stealer|combolist|combo list|\bcombo\b|credentials|mail access|infostealer|redline|lumma"),
    ("Phishing/Betrug", r"phish|smishing|vishing|scam|fraud|betrug|bec\b"),
    ("Malware/Botnet", r"malware|trojan|botnet|backdoor|\brat\b|loader|spyware"),
    ("DDoS/Hacktivismus", r"ddos|hacktivis|defac|noname057|killnet"),
    ("Strafverfolgung/Regulierung", r"police|arrested|sentenced|seized|europol|\bfbi\b|court|regulat|polizei|festgenommen"),
]
TOPICS = [(n, re.compile(p)) for n, p in TOPICS]
NOISE = re.compile(r"guest post|backlink|\bseo\b|casino|slot gacor|judi|proxy|proxies|adsense|blackhatworld|\bvps\b|bulletproof host")
CVE = re.compile(r"cve-\d{4}-\d{4,7}", re.I)
MAILPASS = re.compile(r"([\w.+-]+@[\w.-]+\.[a-z]{2,24})\s*[:;|]\s*\S+", re.I)
URLPASS = re.compile(r"((?:https?|android)://[^\s:|]+[:|][^\s:|]{3,}[:|])\S+", re.I)
PWFIELD = re.compile(r"\b(pass(?:word|wd)?|pwd|kennwort|пароль)\b(\s*[:=]\s*)\S+", re.I)

def mask(t):
    """Keine Klartext-Passwoerter in den Index oder in Mails."""
    t = MAILPASS.sub(r"\1:***", t)
    t = URLPASS.sub(r"\1***", t)
    return PWFIELD.sub(r"\1\2***", t)

def defang(t):
    return t.replace("https://", "hxxps://").replace("http://", "hxxp://")

def analyze(m, groups):
    """Liefert das Index-Dokument oder None, wenn die Nachricht nicht ins Lagebild gehoert."""
    raw = unicodedata.normalize("NFKC", (m["text"] or "") + "\n" + (m["translation"] or "")).strip()
    low = (raw + "\n" + (m["file_name"] or "")).lower()
    user = (m["username"] or "").lower()
    stype = "propaganda" if user in PROPAGANDA else "news" if user in NEWS else "feed" if user in FEEDS else "forum/chat"
    hits, found, prio = [], [], 0
    for name, p, ctx, rx in groups:
        k = [t for t, r in rx if r.search(low)]
        if not k or (ctx and not CONTEXT[ctx].search(low)):
            continue
        if stype == "forum/chat" and p < 60:     # Foren/Chats: nur eigene, Bank, Dienstleister
            continue
        hits += k; found.append(name); prio = max(prio, p)
    alerts = m.get("alerts") or []
    if not found and user in CHANNEL_GROUP and len(raw) >= 40:
        found, prio = [CHANNEL_GROUP[user]], 20
    if not found and not alerts and user in TICKER:
        return None
    if user in GENERAL and not alerts and prio < 60 and not (CONTEXT["cyber"].search(low) or set(found) & LAGE.keys()):
        return None
    noise = stype != "news" and prio < 60 and bool(NOISE.search(low))
    if alerts:
        prio = max(prio, 90); noise = False
    if not found and not alerts and (stype == "forum/chat" or len(raw) < 40 or noise):
        return None
    tlow = re.sub(r'"type":\s*"data leak"', "", low)   # Sammeletikett von Data Leak Monitor
    topic = next((n for n, r in TOPICS if r.search(tlow)), "Sonstiges")
    lage = [g for g in found if g in LAGE]
    if lage and (user in CHANNEL_GROUP or user in TICKER or not CONTEXT["cyber"].search(low)):
        topic = next(v for k, v in LAGE.items() if k in lage)   # Reihenfolge in channels.yaml zaehlt
    text = mask(html.unescape(m["translation"] or m["text"] or ""))
    if m.get("file_name"):
        text = (text + "\n[Datei: %s]" % m["file_name"]).strip()
    fm = re.search(r'"content":\s*"(.{10,200}?)"[,\n]', text, re.I)
    title = (fm.group(1) if fm else next((l.strip() for l in text.splitlines() if len(l.strip()) > 8), text[:150]))[:200]
    cid = str(m["chat_id"]).replace("-100", "", 1)
    link = f"https://t.me/{m['username']}/{m['msg_id']}" if m["username"] else f"https://t.me/c/{cid}/{m['msg_id']}"
    return {"date": m["date"], "channel": m["title"] or str(m["chat_id"]), "source_type": stype, "topic": topic,
            "group": found or (["monitor-alarm"] if alerts else ["allgemein"]), "keyword": sorted(set(hits + alerts)),
            "priority": prio, "severity": "kritisch" if prio >= 90 else "hoch" if prio >= 60 else "mittel" if prio >= 30 else "info",
            "title": title, "text": text[:4000], "cve": sorted({c.upper() for c in CVE.findall(low)})[:20],
            "noise": noise, "has_credentials": bool(m["has_credentials"]), "link": link,
            "dedup": re.sub(r"\W+", "", title.lower())[:80]}
