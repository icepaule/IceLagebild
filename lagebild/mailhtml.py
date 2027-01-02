"""HTML der Lage-Mail. Nur Tabellen und Inline-Stile, damit Outlook und Mobilprogramme es gleich darstellen.
Alle Fremdinhalte werden maskiert (escape) und Adressen entschaerft (defang)."""
import html, os, re
from datetime import datetime
from common import defang

FONT = "font-family:Segoe UI,Calibri,Arial,sans-serif"   # ohne Anfuehrungszeichen: steht in style='...'
NAVY, GREY, LINE, PAPER = "#0b2545", "#6b7280", "#e5e7eb", "#f3f4f6"
SEVERITY = {"kritisch": "#b91c1c", "hoch": "#ea580c", "mittel": "#ca8a04", "info": "#6b7280"}
WARN = {"Extreme": ("EXTREM", "#7f1d1d"), "Severe": ("SCHWER", "#b91c1c"), "Moderate": ("MITTEL", "#ea580c"), "Minor": ("GERING", "#ca8a04")}
TLP = {"TLP:RED": "#ff2b2b", "TLP:AMBER": "#ffc000", "TLP:AMBER+STRICT": "#ffc000", "TLP:GREEN": "#33ff00", "TLP:CLEAR": "#ffffff"}

e = lambda x: html.escape(defang(str(x)))

def table(inner, extra="", bg=None):
    return (f"<table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0' style='border-collapse:collapse;{extra}'"
            f"{f' bgcolor={chr(39)}{bg}{chr(39)}' if bg else ''}>{inner}</table>")

def row(content, style="", bg=None):
    return f"<tr><td{f' bgcolor={chr(39)}{bg}{chr(39)}' if bg else ''} style='{FONT};{style}'>{content}</td></tr>"

def badge(label, color, fg="#ffffff"):
    return f"<span style='background:{color};color:{fg};font-size:11px;font-weight:bold;padding:2px 7px;border-radius:3px;white-space:nowrap'>{html.escape(label)}</span>"

def heading(title, color, count=None):
    n = f"<span style='color:{GREY};font-weight:normal;font-size:13px'> &nbsp;{count}</span>" if count is not None else ""
    return row(table(f"<tr><td width='6' bgcolor='{color}'></td><td bgcolor='{PAPER}' style='{FONT};font-size:16px;font-weight:bold;color:{NAVY};padding:8px 12px'>"
                     f"{html.escape(title)}{n}</td></tr>"), "padding:22px 24px 6px")

def tiles(items):
    w = 100 // len(items)
    cells = "".join(f"<td width='{w}%' valign='top' style='padding:0 4px'>" + table(
        row(str(v), f"font-size:26px;font-weight:bold;color:{c};padding:10px 4px 0;text-align:center", "#ffffff") +
        row(html.escape(label), f"font-size:11px;color:{GREY};padding:0 4px 10px;text-align:center", "#ffffff"),
        f"border:1px solid {LINE};border-top:3px solid {c}") + "</td>" for label, v, c in items)
    return row(table(f"<tr>{cells}</tr>"), "padding:14px 20px 0")

def bullets(text):
    """Antwort des Sprachmodells: Stichpunkte als Liste, **fett** erlaubt, sonst reiner Text."""
    out = []
    for line in text.splitlines():
        line = re.sub(r"^\s*(?:[*\-•]|\d+\.)\s+", "", line.strip())
        if line:
            body = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", e(line))
            out.append(f"<tr><td width='18' valign='top' style='{FONT};color:#1d4ed8;font-size:14px;padding:3px 0'>&#9632;</td>"
                       f"<td style='{FONT};font-size:14px;line-height:1.45;padding:3px 0'>{body}</td></tr>")
    return table("".join(out))

def summary(title, note, text, color):
    return heading(title, color) + row(bullets(text) + f"<div style='font-size:11px;color:{GREY};padding-top:6px'>{html.escape(note)}</div>", "padding:4px 28px 0")

def warnings(w):
    def li(x):
        label, color = WARN.get(x["severity"], ("OHNE STUFE", GREY))
        return row(f"{badge(label, color)} <b>{html.escape(x['title'][:200])}</b><br><span style='color:{GREY};font-size:12px'>"
                   f"{html.escape(x['start'][:16].replace('T', ' '))} · {html.escape(x.get('area', ''))}</span><br>{html.escape(x.get('text', ''))}",
                   f"font-size:13px;padding:7px 0;border-bottom:1px solid {LINE}")
    rows = ""
    if w["errors"]:
        rows += row(f"<b>Unvollständig, Abruf fehlgeschlagen:</b> {html.escape(', '.join(w['errors']))}", "color:#b91c1c;font-size:13px")
    for name, items in w["local"].items():
        rows += row(f"<b>{html.escape(name)}:</b> {'' if items else 'keine aktive Warnung'}", "font-size:13px;padding:6px 0 2px")
        rows += "".join(map(li, items))
    if w["national"] is not None:
        rows += row(f"<b>Bundesweit:</b> {'' if w['national'] else 'nichts Wesentliches'}", "font-size:13px;padding:10px 0 2px")
        rows += "".join(map(li, w["national"]))
    if w["other"]:
        rows += row(f"{w['other']} weitere Meldungen (geringere Stufe oder älter) nicht aufgeführt.", f"color:{GREY};font-size:11px;padding-top:6px")
    return heading("Amtliche Warnungen (warnung.bund.de, Stand Versand)", "#b91c1c") + row(table(rows), "padding:4px 28px 0")

def criminal(c, limit=10):
    """Rubrik 'Kriminelle Aktivitaeten'; Domains entschaerft, Angaben sind unbestaetigt."""
    small, red = "font-size:13px;line-height:1.45;padding:4px 28px 0", "#7f1d1d"
    off = lambda t: e(t).replace(".", "[.]")
    marks = {"eigen": badge("EIGENER NAME", "#b91c1c") + " ", "finanz": badge("Finanzbranche", "#b91c1c") + " ", "": ""}
    top = lambda rows: f"Top {limit} von {len(rows)}" if len(rows) > limit else len(rows)
    out = heading("Kriminelle Aktivitäten gegen deutsche Ziele (24 Stunden)", red)
    if c["errors"]:
        out += row(f"<b>Quelle ausgefallen:</b> {html.escape(', '.join(c['errors']))}", "color:#b91c1c;" + small)
    out += row(f"<b>DDoS-Zielliste NoName057(16)</b> · {top(c['ddos'])} Domains", small)
    for x in c["ddos"][:limit]:
        out += row(f"{marks[x['mark']]}<b>{off(x['domain'])}</b> <span style='color:{GREY};font-size:12px'>{x['hosts']} Rechnername(n), {x['orders']} Angriffsauftrag/-aufträge, "
                   f"zuletzt {html.escape(x['last'])}</span>", small)
    if not c["ddos"]:
        out += row("Keine deutschen Ziele auf der Liste." if not c["errors"] else "Keine Daten.", small)
    out += row(f"<b>Angebote in Untergrundforen</b> · {top(c['offers'])}", "padding-top:10px;" + small)
    for x in c["offers"][:limit]:
        out += row(f"{marks[x['mark']]}{off(x['content'])} <span style='color:{GREY};font-size:12px'>{off(x['forum'])} · {html.escape(x['date'])}</span>", small)
    if not c["offers"]:
        out += row("Keine Angebote mit Deutschlandbezug erfasst.", small)
    return out + row("Quellen: DDoSia Monitor (Ransomfeed), Forenmeldungen über Telegram. Ein Ziel auf der Liste belegt keinen Ausfall, "
                     "ein Angebot nicht, dass die Daten echt sind.", f"color:{GREY};font-size:11px;padding:6px 28px 0")

def item(d):
    color = SEVERITY.get(d["severity"], GREY)
    meta = [d["date"][:16].replace("T", " ") + " UTC", d["channel"][:60] + (" (kremlnah)" if d["source_type"] == "propaganda" else ""), d["topic"]]
    if d["keyword"]:
        meta.append(", ".join(d["keyword"][:6]))
    return row(table(
        f"<tr><td width='4' bgcolor='{color}'></td><td style='{FONT};padding:2px 0 2px 10px'>"
        f"<div style='font-size:14px;font-weight:bold;color:#111827'>[{d['nr']}] {e(d['title'][:160])}</div>"
        f"<div style='font-size:12px;color:{GREY};padding:2px 0'>{badge(d['severity'].upper(), color)} &nbsp;{e(' · '.join(meta))} · "
        f"<a href='{html.escape(d['link'])}' style='color:#1d4ed8'>Original</a></div>"
        f"<div style='font-size:13px;line-height:1.4;color:#374151'>{e(' '.join(d['text'].split())[:300])}</div></td></tr>"), "padding:8px 28px 0")

def bars(title, buckets, color):
    if not buckets:
        return ""
    top = max(b["doc_count"] for b in buckets)
    rows = "".join(
        f"<tr><td width='34%' style='{FONT};font-size:12px;padding:2px 8px 2px 0'>{e(b['key'])}</td><td width='54%'>"
        f"<table role='presentation' width='{max(2, round(100 * b['doc_count'] / top))}%' cellpadding='0' cellspacing='0'><tr><td bgcolor='{color}' style='font-size:8px;line-height:10px'>&nbsp;</td></tr></table>"
        f"</td><td width='12%' align='right' style='{FONT};font-size:12px;color:{GREY}'>{b['doc_count']}</td></tr>" for b in buckets)
    return row(f"<div style='font-size:13px;font-weight:bold;padding-bottom:4px'>{html.escape(title)}</div>" + table(rows), "padding:10px 28px 0")

def stealer(s):
    if not s or not (s["employees"] or s["users"]):
        return ""
    return f"<br>{badge('Infostealer: %d Mitarb., %d Kunden' % (s['employees'], s['users']), '#7f1d1d')}"

def darkweb(d, days, own_stealer, stealer_state):
    """Treffer zu eigenen Namen im Darkweb und Infostealer-Zahlen der eigenen Domains."""
    out = heading(f"Darkweb: eigene Namen ({days} Tage)", "#7f1d1d", len(d["hits"]))
    if d["errors"]:
        out += row(f"<b>Quelle ausgefallen:</b> {html.escape(', '.join(d['errors']))}", "color:#b91c1c;font-size:13px;padding:4px 28px")
    for h in d["hits"][:10]:
        out += row(f"{badge('TREFFER', '#b91c1c')} {badge('EIGENES LAN', '#0f766e')} <b>{e(h['title'][:120])}</b> <span style='color:{GREY};font-size:12px'>{e(h['group'])} · {h['date']} · "
                   f"{e(', '.join(h['terms']))}</span>", "font-size:13px;padding:6px 28px 0")
    if not d["hits"]:
        out += row(f"Kein Treffer in {d['searched']} Meldungen aus der eigenen RansomLook-Instanz." if d["searched"] else "Keine Suche möglich (Quelle fehlt).",
                   "font-size:13px;padding:4px 28px")
    out += row(f"<b>Infostealer auf eigenen Domains:</b> {html.escape(stealer_state)}", "font-size:13px;padding:10px 28px 0")
    for dom, s in own_stealer.items():
        out += row(f"{e(dom.replace('.', '[.]'))}: <b>{s['employees']}</b> Mitarbeiter, <b>{s['users']}</b> Kunden betroffen"
                   + (f", zuletzt {s['last']}" if s["last"] else ""), "font-size:13px;padding:2px 28px 0")
    return out

EASE_COLOR = {5: "#7f1d1d", 4: "#b91c1c", 3: "#ea580c", 2: "#ca8a04", 1: "#6b7280"}
LEVEL = {0: "keine", 1: "gering", 2: "mittel", 3: "hoch"}

def threats(t, names):
    """Top-Bedrohungen mit Belegen, damit die Einstufung nachpruefbar bleibt."""
    out = heading(f"Top {len(t['items'])} Bedrohungen des Tages", "#7f1d1d")
    out += row(f"Aus {t['candidates']} Meldungen. Leichtigkeit und Folgen schätzt ein lokales Sprachmodell; die roten und grauen Marken sind prüfbare Belege.",
               f"font-size:11px;color:{GREY};padding:4px 28px 0")
    if t["errors"]:
        out += row(f"<b>Quelle ausgefallen:</b> {html.escape(', '.join(t['errors']))}", "color:#b91c1c;font-size:12px;padding:4px 28px 0")
    for n, i in enumerate(t["items"], 1):
        a, f, ease = i.get("ai") or {}, i["facts"], i["ease"]
        marks = [badge("aktiv ausgenutzt (KEV)", "#b91c1c")] if f["kev"] else []
        marks += [badge("Metasploit-Modul", "#b91c1c")] if f["msf"] else []
        marks += [badge("Exploit öffentlich", "#b91c1c")] if f["edb"] else []
        marks += [badge("Nuclei-Vorlage · eigener Spiegel", "#0f766e")] if f.get("nuclei") else []
        marks += [badge("PoC auf GitHub · eigener Spiegel", "#0f766e")] if f.get("poc") else []
        marks += [badge("Eigenes MISP: " + ", ".join(f["misp"])[:40], "#0f766e")] if f.get("misp") else []
        if f["cve"]:
            marks += [badge(f"EPSS {f['epss']:.0%}", "#475569")] + ([badge(f"CVSS {f['cvss']}", "#475569")] if f["cvss"] else [])
        links = " · ".join(f"<a href='{html.escape(u)}' style='color:#1d4ed8'>{e(label[:30])}</a>" for label, u in i["links"][:3])
        if f["cve"]:
            links += f" · <a href='https://nvd.nist.gov/vuln/detail/{html.escape(f['cve'])}' style='color:#1d4ed8'>{html.escape(f['cve'])}</a>"
        out += row(table(
            f"<tr><td width='30' valign='top' style='{FONT};font-size:20px;font-weight:bold;color:{EASE_COLOR[ease]}'>{n}</td><td style='{FONT}'>"
            f"<div style='font-size:14px;font-weight:bold;color:#111827'>{e(a.get('title') or i['title'][:140])}</div>"
            f"<div style='padding:3px 0'>{badge('Umsetzung: ' + names[ease], EASE_COLOR[ease])} {' '.join(marks)}</div>"
            f"<div style='font-size:12px;color:{GREY}'>{e(', '.join(i['platforms']) or 'plattformübergreifend')} · Privat: <b>{LEVEL[a['private']] if a else '?'}</b>"
            f" · Bank: <b>{LEVEL[a['bank']] if a else '?'}</b></div>"
            f"<div style='font-size:13px;line-height:1.4;padding-top:2px'>{e(a.get('summary') or i['text'][:300])}</div>"
            + (f"<div style='font-size:12px;color:#374151'><b>Angreifer:</b> {e(a['ease_reason'])}</div>"
               f"<div style='font-size:12px;color:#14532d'><b>Zu tun:</b> {e(a['action'])}</div>" if a else
               "<div style='font-size:12px;color:#b91c1c'>Ohne Einordnung durch das Modell.</div>")
            + (f"<div style='font-size:12px;color:{GREY}'>+ {i['more']} weitere Meldung(en) zum selben Produkt</div>" if i.get("more") else "")
            + f"<div style='font-size:12px;padding-top:2px'>{links}</div></td></tr>"), f"padding:10px 28px 4px;border-bottom:1px solid {LINE}")
    return out

FINANCE = re.compile(r"banking|insurance|financ|bank|versicher", re.I)

def companies(c, limit=10):
    """Tabelle der genannten Firmen. Domains entschaerft (nicht anklicken), Quellen anklickbar."""
    cell = f"{FONT};font-size:12px;padding:6px 6px;border-bottom:1px solid {LINE};vertical-align:top"
    head = "".join(f"<td bgcolor='{NAVY}' style='{FONT};font-size:11px;font-weight:bold;color:#ffffff;padding:6px'>{x}</td>" for x in ("Firma", "Domain", "Art / Akteur", "Zuletzt", "Quellen"))
    rows = ""
    for n, r in enumerate(sorted(c["rows"], key=lambda r: not FINANCE.search(r.get("sector") or ""))[:limit]):   # Finanzbranche zuerst
        dom = (f"<b>{html.escape(r['domain'].replace('.', '[.]'))}</b><br><span style='color:{GREY};font-size:10px'>{html.escape(r['how'])}</span>"
               if r["domain"] else f"<span style='color:{GREY}'>nicht ermittelt</span>")
        by_label = {}
        for label, u in r["links"]:
            by_label.setdefault(label, []).append(u)
        a = lambda u, text: f"<a href='{html.escape(u)}' style='color:#1d4ed8'>{text}</a>"
        links = "<br>".join(a(us[-1], e(label)) if len(us) == 1 else e(label) + " " + " ".join(a(u, i + 1) for i, u in enumerate(us[-3:]))
                            for label, us in by_label.items())
        actors = f"<br><span style='color:{GREY}'>{e(', '.join(r['actors']))}</span>" if r["actors"] else ""
        note = f"<br><span style='color:{GREY};font-size:10px'>{html.escape(r['note'])}</span>" if r.get("note") else ""
        rows += (f"<tr bgcolor='{'#ffffff' if n % 2 == 0 else '#f9fafb'}'><td style='{cell};font-weight:bold'>{e(r['name'])}<br><span style='color:{GREY};font-weight:normal;font-size:10px'>{e(r.get('sector', ''))}</span>"
                 f"{'<br>' + badge('Finanzbranche', '#b91c1c') if FINANCE.search(r.get('sector') or '') else ''}</td><td style='{cell}'>{dom}{stealer(r.get('stealer'))}</td>"
                 f"<td style='{cell}'>{e(', '.join(r['kinds']))}{actors}{note}</td><td style='{cell};white-space:nowrap'>{html.escape(r['last'])}</td><td style='{cell}'>{links}</td></tr>")
    out = heading(f"Lieferkette: deutsche Firmen in Leak- und Angriffsmeldungen ({c['days']} Tage)", "#b91c1c", len(c["rows"]))
    out += row("Nennungen sind Behauptungen der Quellen, kein bestätigter Vorfall. Prüfen: Besteht eine Geschäftsbeziehung oder Schnittstelle? "
               "Die vollständige Liste liegt als CSV bei.", f"font-size:12px;color:{GREY};padding:4px 28px 6px")
    out += row(table(f"<tr>{head}</tr>{rows}") if rows else "Keine Nennung gefunden.", "padding:0 24px;font-size:13px")
    if len(c["rows"]) > limit:
        out += row(f"{len(c['rows']) - limit} weitere Firmen nur in der CSV.", f"font-size:11px;color:{GREY};padding:4px 28px 0")
    if c.get("attribution"):
        out += row("Opferdaten auch von <a href='https://www.ransomware.live/' style='color:#1d4ed8'>ransomware.live</a> (nicht-kommerzielle Nutzung) "
                   "und Hudson Rock, soweit angegeben.", f"font-size:11px;color:{GREY};padding:6px 28px 0")
    return out

def feeds(items, errors, days, names, limit=10):
    """Eintraege aus den RSS-Quellen (Politik, Militaer, Zivilschutz ...)."""
    out = heading(f"{names}: Politik, Militär, Zivilschutz ({days} Tage)", "#4c1d95", len(items))
    if errors:
        out += row(f"<b>Abruf fehlgeschlagen:</b> {html.escape(', '.join(errors))}", "color:#b91c1c;font-size:13px;padding:4px 28px")
    for x in items[:limit]:
        mark = badge(x["category"], "#4c1d95") + (" " + badge("DEUTSCHLAND", "#b91c1c") if x["relevance"] == 3 else "")
        out += row(f"{mark} &nbsp;<a href='{html.escape(x['link'])}' style='color:#1d4ed8;font-weight:bold'>{e(x['title'])}</a> "
                   f"<span style='color:{GREY};font-size:12px'>{html.escape(x['date'])}</span><br>{e(x['summary'])}",
                   f"font-size:13px;line-height:1.4;padding:8px 28px 0")
    if not items:
        out += row("Nichts mit Bezug zu Deutschland, NATO oder Europa.", "font-size:13px;padding:4px 28px")
    return out

# Nur in der privaten Fassung (config mail.private_to): eigene Daten, nie an andere Empfaenger.
PRIVATE_NOTE = ("Ausnahme in dieser privaten Fassung: Die violett markierten Abschnitte stammen aus eigenen, nicht öffentlichen Daten (Bestand der eigenen "
                "Systeme; Phishing-Berichte zu selbst eingereichten Mails, die mit einem externen Cloud-KI-Dienst erstellt wurden). Nicht weiterleiten.")

def private_block(data, items, kev, limit=10):
    """Betrifft-mich-Abschnitt: Treffer im eigenen Bestand und Indikatoren aus Phishing-Berichten."""
    violet, small = "#6d28d9", "font-size:13px;line-height:1.4;padding:6px 28px 0"
    systems = data.get("systems") or {}
    out = heading("Nur für dich: eigene Systeme", violet)
    if data.get("errors"):
        out += row(f"<b>Quelle ausgefallen:</b> {html.escape(', '.join(data['errors']))}", "color:#b91c1c;font-size:12px;padding:4px 28px 0")
    hit = [(n, i, systems[i["facts"]["cve"]]) for n, i in enumerate(items, 1) if i["facts"].get("cve") in systems]
    for n, i, s in hit[:limit]:
        out += row(f"<b>Top-Bedrohung {n} betrifft:</b> {e(', '.join(s['agents'][:8]))} · {e(i['facts']['cve'])} · Paket {e(', '.join(s['packages']))}", small)
    if not hit:
        out += row("Keine der Top-Bedrohungen ist im eigenen Schwachstellenbestand nachgewiesen (nur Systeme mit Agent).", small)
    known = sorted((c for c in systems if c in kev), key=lambda c: kev[c], reverse=True)
    out += row(f"<b>Offene, aktiv ausgenutzte Lücken auf eigenen Systemen: {len(known)}</b>", small)
    for c in known[:limit]:
        s = systems[c]
        out += row(f"<a href='https://nvd.nist.gov/vuln/detail/{html.escape(c)}' style='color:#1d4ed8'>{html.escape(c)}</a> · "
                   f"{e(', '.join(s['packages']))} · {e(', '.join(s['agents'][:6]))} · <span style='color:{GREY}'>KEV seit {html.escape(kev[c])}</span>", small)
    mails = data.get("phishing") or []
    out += heading("Phishing: Indikatoren aus eigenen Analysen (7 Tage)", violet, len(mails))
    for x in mails[:limit]:
        off = lambda values: e(", ".join(values)).replace(".", "[.]")   # Indikatoren duerfen nirgends anklickbar werden
        parts = [f"{label}: {off(x[key])}" for label, key in (("Adressen", "urls"), ("Absender-Domain", "domains"), ("Ursprungs-IP", "ips")) if x.get(key)]
        out += row(f"{badge(x['verdict'], '#b91c1c' if x['verdict'].startswith('HOCH') else '#ea580c')} "
                   f"<span style='color:{GREY}'>{html.escape(x['date'])}</span><br>" + "<br>".join(parts), small)
    if not mails:
        out += row("Keine als Phishing bewerteten Berichte mit Indikatoren.", small)
    return out

# Ersetzbar ueber config.json report.disclaimer (Liste von Absaetzen). Aussagen muessen zur Installation passen.
DISCLAIMER = [
    "Diese Zusammenstellung wurde nach bestem Wissen und Gewissen automatisiert und ausschließlich aus öffentlich zugänglichen Quellen erstellt.",
    "Die Auswertung erfolgt lokal auf eigener Infrastruktur; Meldungstexte werden nicht an externe KI- oder Analysedienste übermittelt. Meldungen und "
    "darin enthaltene Indikatoren werden zur Auswertung lokal gespeichert (Suchindex: 180 Tage). Zum Abgleich werden bei externen Diensten nur "
    "technische Kennungen wie CVE-Nummern oder Domainnamen abgefragt.",
    "Für Inhalt, Richtigkeit, Vollständigkeit und Aktualität ist die jeweils genannte Quelle verantwortlich. Die Angaben sind nicht unabhängig "
    "geprüft. Zusammenfassungen und Einstufungen erzeugt ein lokales, gehärtetes und gesichertes KI-Sprachmodell, "
    "das im gesicherten LAN betrieben wird, unter Anleitung und Prompting eines Cyber-Security-Spezialisten. Das Modell wird nicht mit den verarbeiteten "
    "Daten nachtrainiert, und es fließen dabei keine Daten an einen Anbieter oder andere Dritte ab. Die Ergebnisse können fehlerhaft sein.",
    "Die Nennung einer Person oder eines Unternehmens bestätigt keinen Vorfall. Angaben von Tätergruppen und Propagandakanälen sind unbestätigte "
    "Behauptungen.",
    "Die Informationen stellen keine Rechts- oder sonstige Beratung dar und werden ohne Gewähr bereitgestellt; eine Haftung ist ausgeschlossen, "
    "soweit gesetzlich zulässig. Für verlinkte Inhalte ist deren Anbieter verantwortlich; das Öffnen erfolgt auf eigenes Risiko.",
]

# Schaubild zum Datenfluss (Quelle: assets/datenfluss.mmd). Nur zeigen, wenn das Modell wirklich lokal laeuft.
FLOW_PNG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "datenfluss.png")
FLOW_CID = "datenfluss@lagebild"
FLOW_PRIVATE_PNG = os.path.join(os.path.dirname(FLOW_PNG), "datenfluss-privat.png")
FLOW_PRIVATE_CID = "datenfluss-privat@lagebild"
REPO_URL = "https://github.com/icepaule/IceLagebild"

def flow_image(url, private=False):
    link = html.escape(url)
    if private:
        return row(f"<a href='{link}'><img src='cid:{FLOW_PRIVATE_CID}' width='672' alt='Datenfluss der privaten Fassung: öffentliche Quellen über die lokale KI, "
                   f"eigene Daten ohne KI direkt in die Mail' style='display:block;width:100%;max-width:672px;height:auto;border:0'></a>"
                   f"<div style='padding-top:6px'><b>Private Fassung:</b> Öffentliche Quellen wertet die lokale KI aus. Eigene Systemdaten und Phishing-Indikatoren "
                   f"gehen regelbasiert ohne KI in diese Mail. Die zugrunde liegenden Phishing-Berichte wurden vorab mit einem externen Cloud-KI-Dienst erstellt. "
                   f"<a href='{link}'>Quellcode auf GitHub</a></div>", f"padding:0 24px 20px;font-size:11px;line-height:1.45;color:{GREY}")
    return row(f"<a href='{link}'><img src='cid:{FLOW_CID}' width='672' alt='Datenfluss: nur öffentliche Quellen, lokale KI, keine Daten an externe KI' "
               f"style='display:block;width:100%;max-width:672px;height:auto;border:0'></a>"
               f"<div style='padding-top:6px'><b>Nur öffentliche Quellen. Keine Daten an externe KI-Dienste:</b> Die Auswertung läuft lokal und ist damit "
               f"datenschutzkonform. Nach außen gehen nur Abfragen zu CVE-Nummern und Domains. <a href='{link}'>Quellcode auf GitHub</a></div>",
               f"padding:0 24px 20px;font-size:11px;line-height:1.45;color:{GREY}")

def document(cfg, hours, status, tile_items, warn_html, summaries, sections, stats, dashboard_url, footer, companies_html='', ai_notice='', flow=False, private_html='', totals=None, config_url=''):
    cls = cfg.get("classification", "TLP:AMBER")
    org = cfg.get("organisation", "")
    head = row(table(f"<tr><td style='{FONT};color:#ffffff;font-size:22px;font-weight:bold'>{html.escape(cfg.get('title', 'Cyber-Lagebild'))}</td>"
                     f"<td align='right' valign='top'>{badge(cls, '#000000', TLP.get(cls, '#ffffff'))}</td></tr>") +
               f"<div style='color:#c7d2e3;font-size:13px;padding-top:4px'>{html.escape(org + ' · ' if org else '')}{datetime.now():%d.%m.%Y %H:%M} · letzte {hours} Stunden</div>",
               "padding:20px 24px", NAVY)
    text, color, bg = status
    body = row(f"<b>Hinweis: Diese Lage-Mail wurde {html.escape(ai_notice)} erstellt.</b> Das lokale Sprachmodell war nicht verfügbar oder zu langsam; "
               "Kurzlagen und Einstufungen fehlen ganz oder teilweise. Die Meldungen selbst sind davon nicht betroffen.",
               "padding:12px 24px;font-size:14px;color:#7c2d12", "#ffedd5") if ai_notice else ""
    body += head + row(f"<b style='color:{color}'>{html.escape(text)}</b>", f"padding:12px 24px;font-size:15px;border-left:6px solid {color}", bg)
    body += tiles(tile_items) + private_html + warn_html + "".join(summaries) + companies_html
    for title, accent, items in sections:
        if items:
            n = (totals or {}).get(title, 0)
            body += heading(title, accent, f"Top {len(items)} von {n}" if n > len(items) else len(items)) + "".join(map(item, items))
    body += heading("Kennzahlen", NAVY) + "".join(bars(*s) for s in stats)
    buttons = "&nbsp;&nbsp;".join(
        f"<a href='{html.escape(url)}' style='{FONT};background:{NAVY};color:#ffffff;text-decoration:none;font-size:13px;font-weight:bold;padding:9px 18px;border-radius:4px'>{label}</a>"
        for label, url in (("Zum Dashboard", dashboard_url), ("Konfiguration", config_url)) if url)
    if buttons:
        body += row(buttons, "padding:20px 28px 4px")
    body += row(html.escape(footer), f"padding:18px 24px;font-size:11px;color:{GREY};border-top:1px solid {LINE}")
    paragraphs = cfg.get("disclaimer") or DISCLAIMER + [f"Vertraulich. Weitergabe nur gemäß {cfg.get('classification', 'TLP:AMBER')}."]
    if private_html:
        paragraphs = [PRIVATE_NOTE] + paragraphs
    body += row("<b>Rechtlicher Hinweis</b>" + "".join(f"<div style='padding-top:5px'>{html.escape(x)}</div>" for x in paragraphs),
                f"padding:0 24px 20px;font-size:8pt;line-height:1.35;color:{GREY}")
    if flow:   # die private Fassung hat ein eigenes Bild: "nur oeffentliche Quellen" gilt dort nicht
        body += flow_image(cfg.get("repo_url") or REPO_URL, bool(private_html))
    return ("<!doctype html><html lang='de'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'></head>"
            f"<body style='margin:0;padding:0;background:{PAPER}'>" + table(
                f"<tr><td align='center' style='padding:16px 8px'><table role='presentation' width='720' cellpadding='0' cellspacing='0' border='0' bgcolor='#ffffff' "
                f"style='width:100%;max-width:720px;border-collapse:collapse;border:1px solid {LINE};text-align:left'>{body}</table></td></tr>", bg=PAPER) + "</body></html>")
