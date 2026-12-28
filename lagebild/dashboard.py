#!/usr/bin/env python3
"""Index-Pattern, Visualisierungen und Dashboard anlegen (Wazuh Dashboard / OpenSearch Dashboards; ueberschreibt nur diese Objekte).
Die Abschnitte kommen aus report.yaml."""
import json
from common import *
IP = INDEX
REPORT = load_yaml("report.yaml")
SECTIONS = REPORT["sections"]
DC = CFG.get("dashboard", {})
P, TITLE = DC.get("prefix", "lb"), DC.get("title", "Cyber-Lagebild")
objs, BASEQ = [], "noise:false"
def ref(): return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IP}]
def src(q=BASEQ, index=True, lang="kuery"):
    d = {"query": {"query": q, "language": lang}, "filter": []}
    if index: d["indexRefName"] = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {"searchSourceJSON": json.dumps(d)}
def vis(i, title, typ, params, aggs=(), q=BASEQ, index=True, lang="kuery"):
    objs.append({"type": "visualization", "id": f"{P}-{i}", "references": ref() if index else [], "attributes": {
        "title": title, "uiStateJSON": "{}", "version": 1, "kibanaSavedObjectMeta": src(q, index, lang),
        "visState": json.dumps({"title": title, "type": typ, "params": params, "aggs": list(aggs)})}})
count = {"id": "1", "type": "count", "schema": "metric", "params": {"customLabel": "Meldungen"}}
def terms(field, n, schema, label, i="2"):
    return {"id": i, "type": "terms", "schema": schema, "params": {"field": field, "size": n, "order": "desc", "orderBy": "1", "customLabel": label}}
def metric(i, title, q, lang="kuery"):
    vis(i, title, "metric", {"metric": {"style": {"fontSize": 44}, "labels": {"show": True}, "colorsRange": [{"from": 0, "to": 100000000}]}},
        [dict(count, params={"customLabel": title})], q, lang=lang)
def table(i, title, cols, n=25, q=BASEQ):
    aggs = [count] + [terms(f, n if x == 0 else 5, "bucket", l, str(x + 2)) for x, (f, l) in enumerate(cols)]
    vis(i, title, "table", {"perPage": 10, "showPartialRows": False, "showTotal": False}, aggs, q)
def pie(i, title, field, label):
    vis(i, title, "pie", {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
        "labels": {"show": False}}, [count, terms(field, 10, "segment", label)])
def timeline(i, title, split, label, q):
    vis(i, title, "histogram", {"type": "histogram", "addTooltip": True, "addLegend": True, "legendPosition": "right", "grid": {},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True}, "title": {"text": "Meldungen"}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"id": "1", "label": "Meldungen"}, "valueAxis": "ValueAxis-1"}]},
        [count, {"id": "2", "type": "date_histogram", "schema": "segment", "params": {"field": "date", "interval": "d", "min_doc_count": 1, "extended_bounds": {}}},
         terms(split, 8, "group", label, "3")], q)
vis("help", "Hilfe", "markdown", {"fontSize": 12, "openLinksInNewTab": True, "markdown":
    f"**{TITLE}** - Suche oben (DQL): `group:bank` · `topic:Ransomware` · `severity:(kritisch or hoch)` · `cve:CVE-2026-*` · `keyword:...` · "
    "`channel:\"...\"`. source_type:propaganda = kremlnahe Quelle. Passwörter sind maskiert. "
    "Meldungen sind ungeprüfte Fremdinhalte, Links nicht unbedacht öffnen."}, index=False)
ctl = [("group", "Gruppe"), ("topic", "Topic"), ("keyword", "Stichwort"), ("channel", "Kanal"), ("severity", "Stufe")]
objs.append({"type": "visualization", "id": f"{P}-filter", "references": [{"name": f"control_{n}_index_pattern", "type": "index-pattern", "id": IP} for n in range(len(ctl))],
  "attributes": {"title": "Filter", "uiStateJSON": "{}", "version": 1, "kibanaSavedObjectMeta": {"searchSourceJSON": "{}"},
    "visState": json.dumps({"title": "Filter", "type": "input_control_vis", "aggs": [], "params": {"updateFiltersOnChange": True, "useTimeFilter": False, "pinFilters": False,
      "controls": [{"id": str(n), "indexPatternRefName": f"control_{n}_index_pattern", "fieldName": f, "label": l, "type": "list", "parent": "",
                    "options": {"type": "terms", "multiselect": True, "dynamicOptions": True, "size": 100, "order": "desc"}} for n, (f, l) in enumerate(ctl)]}})}})
noisefree = lambda q: f"({q}) AND NOT noise:true"
tiles = [x for x in SECTIONS if x.get("tile")]
for x in tiles:
    metric(x["id"], x.get("short", x["title"]), noisefree(x["query"]), "lucene")
metric("all", "Meldungen gesamt", BASEQ)
timeline("time-group", "Treffer je Tag und Gruppe", "group", "Gruppe", "noise:false and not group:allgemein")
timeline("time-topic", "Meldungen je Tag und Topic", "topic", "Topic", BASEQ)
pie("topics", "Topics", "topic", "Topic")
pie("groups", "Gruppen", "group", "Gruppe")
table("by-group", "Je Gruppe und Stichwort", [("group", "Gruppe"), ("keyword", "Stichwort")], 10, "noise:false and not group:allgemein")
table("by-kw", "Je Stichwort", [("keyword", "Stichwort")], 50)
table("by-topic", "Je Topic und Kanal", [("topic", "Topic"), ("channel", "Kanal")], 12)
table("cve", "Meistgenannte CVEs", [("cve", "CVE")], 50)
table("channels", "Kanaele", [("channel", "Kanal")], 50)
def search(i, title, q, cols=("severity", "group", "keyword", "topic", "channel", "title", "link"), lang="lucene"):
    objs.append({"type": "search", "id": f"{P}-s-{i}", "references": ref(), "attributes": {"title": title, "columns": list(cols),
        "sort": [["date", "desc"]], "version": 1, "kibanaSavedObjectMeta": src(q, lang=lang)}})
for x in SECTIONS:
    search(x["id"], x["title"], noisefree(x["query"]))
search("all", "Alle Meldungen (gefiltert, mit Text)", BASEQ, ("topic", "channel", "title", "text", "link"), "kuery")
objs.append({"type": "index-pattern", "id": IP, "references": [], "attributes": {"title": IP, "timeFieldName": "date",
    "fieldFormatMap": json.dumps({"link": {"id": "url", "params": {"openLinkInCurrentTab": False}}})}})
layout, y = [("help", 0, 0, 48, 4), ("filter", 0, 4, 48, 6)], 10
ids = [x["id"] for x in tiles] + ["all"]
w = 48 // len(ids)
layout += [(i, n * w, y, w if i != "all" else 48 - n * w, 7) for n, i in enumerate(ids)]
y += 7
def full(i, h):
    global y
    layout.append((f"s-{i}", 0, y, 48, h)); y += h
for x in SECTIONS[:2]:
    full(x["id"], 12)
layout += [("time-group", 0, y, 24, 14), ("time-topic", 24, y, 24, 14)]; y += 14
layout += [("by-group", 0, y, 18, 17), ("groups", 18, y, 14, 17), ("topics", 32, y, 16, 17)]; y += 17
layout += [("by-kw", 0, y, 12, 18), ("by-topic", 12, y, 16, 18), ("cve", 28, y, 10, 18), ("channels", 38, y, 10, 18)]; y += 18
for x in SECTIONS[2:]:
    full(x["id"], 15)
full("all", 28)
panels, refs = [], []
for n, (i, x, y, w, h) in enumerate(layout):
    panels.append({"version": DC.get("version", "7.9.3"), "panelIndex": str(n), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n)}, "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
    refs.append({"name": f"panel_{n}", "type": "search" if i.startswith("s-") else "visualization", "id": f"{P}-{i}"})
objs.append({"type": "dashboard", "id": IP, "references": refs, "attributes": {"title": TITLE, "version": 1,
    "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"useMargins": True}), "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}})
if not DASH:
    raise SystemExit("config.json: dashboard.url fehlt")
s = session(); s.headers.update({"osd-xsrf": "true"})
r = s.post(DASH + "/api/saved_objects/_import?overwrite=true", files={"file": ("d.ndjson", "\n".join(json.dumps(o) for o in objs))}, timeout=120)
print(r.status_code, r.text[:600])
r.raise_for_status()
