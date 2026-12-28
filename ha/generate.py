#!/usr/bin/env python3
"""Erzeugt Sensoren (Package) und Dashboard aus den Abschnitten einer report.yaml.
Aufruf: generate.py <report.yaml> <zielordner>   (Zielordner = HA-Konfiguration mit packages/ und dashboards/)"""
import os, sys
import yaml

FIXED = ["status", "bedrohungen", "kurzlage", "lieferkette", "darkweb", "warnungen", "rss"]

def package(ids):
    empty = """echo '{"state": 0, "md": "Noch keine Daten.", "md1": "Noch keine Daten.", "stand": "-"}'"""
    sensors = [{"sensor": {"name": f"lagebild_{n}", "unique_id": f"lagebild_{n}", "command": f"cat /config/lagebild/{n}.json 2>/dev/null || {empty}",
                           "value_template": "{{ value_json.state }}", "json_attributes": ["md", "md1", "md2", "md3", "stand"], "scan_interval": 300}} for n in ids]
    return {"command_line": sensors}

def markdown(name, attr="md", title=None):
    card = {"type": "markdown", "content": f"{{{{ state_attr('sensor.lagebild_{name}', '{attr}') }}}}"}
    return dict(card, title=title) if title else card

def view(title, icon, *columns):
    return {"title": title, "path": title.lower().replace("ü", "ue"), "icon": icon, "type": "sections", "max_columns": 3,
            "sections": [{"type": "grid", "cards": list(c)} for c in columns]}

def dashboard(sections):
    tiles = [("status", "Meldungen", "mdi:message-text"), ("bedrohungen", "Bedrohungen", "mdi:alert-octagon"), ("lieferkette", "Firmen", "mdi:domain"),
             ("darkweb", "Darkweb-Treffer", "mdi:incognito"), ("warnungen", "Warnungen vor Ort", "mdi:alert")]
    if sections:
        tiles.append((f"sec_{sections[0]['id']}", sections[0]["title"][:24], "mdi:star"))
    status = markdown("status")
    status["content"] += "\n\nStand: {{ state_attr('sensor.lagebild_status', 'stand') }}"
    overview = [status] + [{"type": "tile", "entity": f"sensor.lagebild_{n}", "name": t, "icon": i, "vertical": True, "grid_options": {"columns": 4}} for n, t, i in tiles]
    thirds = lambda name: [[markdown(name, f"md{n}")] for n in (1, 2, 3)]
    groups = {}   # optional je Abschnitt: view: <Name des Reiters>
    for s in sections:
        groups.setdefault(s.get("view", "Meldungen"), []).append(markdown(f"sec_{s['id']}"))
    news = []
    for name, cards in groups.items():
        step = max(1, -(-len(cards) // 3))
        news.append(view(name, "mdi:newspaper" if name == "Meldungen" else "mdi:earth", *[cards[i * step:(i + 1) * step] for i in range(3)]))
    return {"title": "Lagebild", "views": [
        view("Übersicht", "mdi:shield-search", overview + [markdown("warnungen", title="Amtliche Warnungen")], [markdown("kurzlage", "md1")], [markdown("kurzlage", "md2")]),
        view("Bedrohungen", "mdi:alert-octagon", *thirds("bedrohungen")),
        view("Lieferkette", "mdi:domain", *thirds("lieferkette")),
        view("Darkweb", "mdi:incognito", [markdown("darkweb", title="Darkweb und Infostealer")], [markdown("rss", "md1", "RSS")], [markdown("rss", "md2")]),
        *news,
        {"title": "Konfiguration", "path": "konfig", "icon": "mdi:tune-variant", "panel": True, "cards": [{"type": "custom:lagebild-config-card"}]}]}

def main():
    with open(sys.argv[1]) as f:
        sections = [s for s in yaml.safe_load(f)["sections"] if s.get("id")]
    for sub, data in (("packages", package(FIXED + [f"sec_{s['id']}" for s in sections])), ("dashboards", dashboard(sections))):
        folder = os.path.join(sys.argv[2], sub)
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "lagebild.yaml"), "w") as f:
            f.write("# erzeugt von ha/generate.py\n")
            yaml.safe_dump(data, f, allow_unicode=True, sort_keys=False, width=200)

if __name__ == "__main__":
    main()
