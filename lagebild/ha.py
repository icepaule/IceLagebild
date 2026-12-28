"""Berichtsdaten fuer Home Assistant: je Kachel eine JSON-Datei {"state": Zahl, "md": Markdown, "stand": Zeit}.
Fremdtexte werden entschaerft, damit sie in der Markdown-Karte weder Bilder nachladen noch Verweise unterschieben."""
import json, os, re
from datetime import datetime
from common import defang, safe_write

MD = re.compile(r"([\\`*_\[\]<>#|!~{}])")

def t(x, n=300):
    return MD.sub(r"\\\1", defang(" ".join(str(x).split())[:n]))

def link(label, url):
    safe = str(url).replace("(", "%28").replace(")", "%29").replace(" ", "%20")
    return f"[{t(label, 40)}]({safe})" if safe.startswith("https://") or safe.startswith("http://www.ransomfeed.it/") else t(label, 40)

def items_md(items):
    return "\n".join(f"**\\[{d['nr']}\\]** {t(d['title'], 160)}  \n{d['date'][:16].replace('T', ' ')} · {t(d['channel'], 40)} · {link('Original', d['link'])}\n" for d in items)

def thirds(entries, sep="\n\n", empty="Keine."):
    """Liste auf drei Spalten verteilen, Reihenfolge bleibt."""
    n = max(1, -(-len(entries) // 3))
    return [sep.join(entries[i * n:(i + 1) * n]) or (empty if i == 0 else " ") for i in range(3)]

def tiles(status, total, sections, summaries, threats, ease, comp, dark, stealer, stealer_state, rss_items, warn):
    out = {"status": (total, f"## {t(status[0])}")}
    out["kurzlage"] = (len([x for x in summaries if x[1]]), *[
        f"### {title}\n" + "\n".join(f"- {t(re.sub(r'^\s*(?:(?:[*•-]|\d+[.)])\s+)+', '', line).replace('**', ''), 600)}" for line in text.splitlines() if line.strip()) if text else f"### {title}\nKeine." for title, text in summaries])
    if threats:
        rows = []
        for n, i in enumerate(threats["items"], 1):
            a, f = i.get("ai") or {}, i["facts"]
            marks = [m for m, on in (("**KEV**", f["kev"]), ("**Metasploit**", f["msf"]), ("**Exploit öffentlich**", f["edb"])) if on]
            rows.append(f"### {n}. {t(a.get('title') or i['title'], 140)}\n**Umsetzung: {ease[i['ease']]}** {' · '.join(marks)} · {t(', '.join(i['platforms']) or 'allgemein')}"
                        + (f" · CVSS {f['cvss']} · EPSS {f['epss']:.0%}" if f["cve"] else "") + f"\n\n{t(a.get('summary') or i['text'], 420)}\n\n"
                        + (f"*Zu tun:* {t(a['action'])}\n\n" if a.get("action") else "") + " · ".join(link(l, u) for l, u in i["links"][:3]))
        out["bedrohungen"] = (len(threats["items"]), *thirds(rows))
    if comp:
        rows = [f"**{t(r['name'], 60)}**" + (f" · {t(r['domain'].replace('.', '[.]'))}" if r["domain"] else "") +
                f"  \n{t(', '.join(r['actors']), 40)} · {r['last']}" + (f" · {link(*r['links'][-1])}" if r["links"] else "") for r in comp["rows"][:90]]
        out["lieferkette"] = (len(comp["rows"]), *thirds(rows))
    if dark:
        md = "\n".join(f"- **{t(h['title'], 120)}** · {t(h['group'])} · {h['date']} · {t(', '.join(h['terms']))}" for h in dark["hits"][:20]) \
             or f"Kein Treffer zu eigenen Namen in {dark['searched']} Meldungen."
        md += f"\n\n**Infostealer:** {t(stealer_state)}" + "".join(f"\n- {t(d.replace('.', '[.]'))}: {s['employees']} Mitarbeiter, {s['users']} Kunden" for d, s in (stealer or {}).items())
        out["darkweb"] = (len(dark["hits"]), md)
    rows = [f"**{t(x['category'])}** · {link(x['title'], x['link'])} · {x['date']}  \n{t(x['summary'])}" for x in rss_items[:20]]
    half = -(-len(rows) // 2)
    out["rss"] = (len(rss_items), "\n\n".join(rows[:half]) or "Nichts Relevantes.", "\n\n".join(rows[half:]) or " ")
    if warn is not None:
        local = [(n, e) for n, items in warn["local"].items() for e in items]
        md = "\n".join(f"- **{t(e['severity'])}** {t(e['title'], 160)} ({t(n)})" for n, e in local) or "Vor Ort keine aktive Warnung."
        md += "\n\n**Bundesweit:**\n" + ("\n".join(f"- {t(e['title'], 160)}" for e in warn["national"]) or "nichts Wesentliches")
        out["warnungen"] = (len(local), md)
    for sec, items in sections:
        if sec.get("id"):
            out["sec_" + sec["id"]] = (len(items), f"## {t(sec['title'])}\n\n" + (items_md(items) or "Keine Meldung."))
    return out

def write(folder, data):
    os.makedirs(folder, exist_ok=True)
    stamp = datetime.now().strftime("%d.%m.%Y %H:%M")
    for name, (state, *parts) in data.items():   # ein Teil = md, mehrere = md1..md3
        keys = ["md"] if len(parts) == 1 else [f"md{n}" for n in (1, 2, 3)]
        parts = [*parts, " ", " "][:len(keys)]
        safe_write(os.path.join(folder, f"{name}.json"), json.dumps({"state": state, "stand": stamp, **{k: p[:60000] for k, p in zip(keys, parts)}}, ensure_ascii=False))
