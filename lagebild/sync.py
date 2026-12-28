#!/usr/bin/env python3
"""Telegram-Nachrichten bewerten und in den Suchindex (Wazuh Indexer / OpenSearch) schreiben. --full = alles neu."""
import json, os, subprocess, sys
from common import *
import health
OVERLAP, KEEP_DAYS = 3000, 180   # Ueberlappung fuer nachgereichte Uebersetzungen und Alarme
STATE = STATE_DIR + "/state.json"

def source(since):
    """config.json source: {"sqlite": Pfad} lokal oder {"command": [...]} (export.py kommt ueber stdin; {since} wird ersetzt)."""
    src, script = CFG["source"], CODE + "/export.py"
    if "sqlite" in src:
        return subprocess.Popen([sys.executable, script, str(since), src["sqlite"]], stdout=subprocess.PIPE, text=True)
    cmd = [a.replace("{since}", str(since)) for a in src["command"]]
    return subprocess.Popen(cmd, stdin=open(script), stdout=subprocess.PIPE, text=True)

def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    s = session()
    kw = {"type": "keyword"}
    mapping = {"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": False, "properties": {
        "date": {"type": "date"}, "channel": kw, "source_type": kw, "topic": kw, "group": kw, "keyword": kw, "severity": kw,
        "priority": {"type": "integer"}, "cve": kw, "noise": {"type": "boolean"}, "has_credentials": {"type": "boolean"},
        "link": kw, "dedup": kw, "title": {"type": "text", "fields": {"raw": kw}}, "text": {"type": "text"}}}}
    if "--full" in sys.argv:
        s.delete(f"{ES}/{INDEX}", timeout=60)
    if s.head(f"{ES}/{INDEX}", timeout=30).status_code == 404:
        s.put(f"{ES}/{INDEX}", json=mapping, timeout=60).raise_for_status()
        since = 0
    else:
        since = json.load(open(STATE))["rowid"] if os.path.exists(STATE) else 0
    groups = load_groups()
    p = source(max(0, since - OVERLAP))
    buf, seen, sent, top, newest = [], 0, 0, since, None

    def flush():
        nonlocal sent
        if not buf:
            return
        r = s.post(f"{ES}/{INDEX}/_bulk", data="".join(buf).encode(), headers={"Content-Type": "application/x-ndjson"}, timeout=300)
        r.raise_for_status()
        bad = [x for x in r.json()["items"] if list(x.values())[0].get("error")]
        if bad:
            sys.exit("bulk-Fehler: " + json.dumps(bad[:2])[:600])
        sent += len(buf); buf.clear()

    for line in p.stdout:
        m = json.loads(line); seen += 1; top = max(top, m["rowid"]); newest = max(newest or "", m["date"])
        d = analyze(m, groups)
        if d:
            buf.append(json.dumps({"index": {"_id": f"{m['chat_id']}:{m['msg_id']}"}}) + "\n" + json.dumps(d) + "\n")
        if len(buf) >= 2000:
            flush()
    if p.wait(timeout=60):
        sys.exit("Export aus der Nachrichtendatenbank fehlgeschlagen")
    flush()
    s.post(f"{ES}/{INDEX}/_delete_by_query?conflicts=proceed", json={"query": {"range": {"date": {"lt": f"now-{KEEP_DAYS}d"}}}}, timeout=300)
    s.post(f"{ES}/{INDEX}/_refresh", timeout=60)
    json.dump({"rowid": top}, open(STATE, "w"))
    health.report(health.silence_problem(newest))
    print(f"gelesen {seen}, uebertragen {sent}, im Index {s.get(f'{ES}/{INDEX}/_count', timeout=30).json()['count']}")

if __name__ == "__main__":
    try:
        main()
    except (Exception, SystemExit) as e:
        health.report(f"Der Sync ist gescheitert: {type(e).__name__}: {str(e)[:300]}")
        raise
