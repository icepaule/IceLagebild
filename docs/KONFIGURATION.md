# Konfiguration

Alle Dateien liegen in einem Verzeichnis (`config/local/`, oder dort, wohin `LAGEBILD_CONFIG` zeigt). Vorlagen: `config/demo/`
und `config/example.config.json`. Passwörter stehen nie in diesen Dateien, nur die **Namen** der Umgebungsvariablen.

| Aufgabe | Datei | Danach nötig |
|---|---|---|
| Empfänger, SMTP, Titel, TLP, Sprachmodell, Warnorte | `config.json` | nichts, gilt beim nächsten Lauf |
| Stichwörter suchen | `keywords.yaml` | `sync.py --full` |
| Kanal einordnen | `channels.yaml` | `sync.py --full` |
| Abschnitte, Aufträge an das Modell, Firmenliste, RSS | `report.yaml` | bei neuen Abschnitten `dashboard.py` |

Ein geänderter Stichwort- oder Kanaleintrag wirkt ohne `--full` nur auf neue Meldungen. `--full` baut den Index neu auf.
Test ohne Versand: `python3 lagebild/digest.py --no-mail`, das Ergebnis liegt in `<state_dir>/last_digest.html`.

## config.json
| Schlüssel | Bedeutung |
|---|---|
| `es.url`, `es.user`, `es.password_env`, `es.verify` | Indexer; `verify: false` nur bei selbstsigniertem Zertifikat im eigenen Netz |
| `dashboard.url`, `public_url` | Adresse für den Import und (abweichend) für den Knopf in der Mail |
| `dashboard.prefix`, `title`, `version` | Kennung der Dashboard-Objekte und Überschrift |
| `index` | Indexname (Vorgabe `lagebild`) |
| `state_dir` | Laufzeitdaten, relativ zum Konfigurationsverzeichnis |
| `source.sqlite` oder `source.command` | Nachrichtendatenbank lokal oder über einen Befehl (`{since}` wird ersetzt) |
| `mail.host`, `port`, `security` | `ssl`, `starttls` oder `none` (nur Testsenke) |
| `mail.user`, `password_env`, `from` | Anmeldung und Absender |
| `mail.to` | Empfänger der Lage-Mail, durch Komma getrennt |
| `mail.health_to` | Empfänger der Störungsmails (ohne Angabe: `to`) |
| `mail.private_to`, `private_blocked_domains` | Empfänger der privaten Fassung mit eigenen Daten; an gesperrte Domains geht sie nie |
| `warnungen.private` | nur private Fassung: `orte` (zusätzlich), `national: false` lässt den bundesweiten Block weg |
| `report.private_config_url` | Knopf „Konfiguration“ neben „Zum Dashboard“, nur in der privaten Fassung |
| report.yaml `kriminell.ddos` | `url` (mit `{date}`), `tld`, `own`/`finance` (Muster für Vorrang) |
| report.yaml `kriminell.offers` | `query` (Index), `need`/`skip`/`own` (Muster) |
| `report.max_items` | Einträge je Rubrik (Vorgabe 10) |
| `report.private_file` | Datei im Datenordner mit `systems` (CVE → `agents`, `packages`) und `phishing` (Vorgabe `private.json`) |
| `bedrohungen.evidence` | Datei im Datenordner mit Zusatzbelegen je CVE: `poc`, `nuclei`, `misp` |
| `llm.provider` | `none`, `ollama` (`url`, `model`) oder `bedrock` (`region`, `model`) |
| `llm.timeout` | Sekunden je Modellanfrage (Vorgabe 300). Nach zwei Fehlern in Folge geht die Mail ohne KI raus, mit Hinweis ganz oben |
| `llm.budget` | Sekunden, die das Modell je Lauf insgesamt bekommt (Vorgabe 1500); danach geht die Mail mit dem raus, was fertig ist |
| `report.repo_url` | Ziel des Datenfluss-Bildes am Ende der Mail (erscheint nur bei `llm.provider: ollama`; Quelle `lagebild/assets/datenfluss.mmd`) |
| `report.title`, `classification`, `organisation`, `hours`, `footer` | Kopf, TLP-Stufe, Zeitraum, Fußzeile. `{yymmdd}` im Titel wird zum Versanddatum, der Betreff ist dann genau dieser Titel |
| `warnungen.orte` | Name → 12-stelliger Regionalschlüssel des Landkreises; ganzer Block weg = keine Warnungen |
| `max_silence_hours` | ab wann ohne neue Meldung eine Störungsmail kommt (Vorgabe 3) |

## keywords.yaml
```yaml
groups:
  bank:    {priority: 90, terms: [beispielbank*]}
  technik: {priority: 30, context: exploit, terms: [citrix, "exchange server"]}
```
- `priority`: ab 90 „kritisch“, ab 60 „hoch“ (zählt auch in Foren und Chats), ab 30 „mittel“, darunter „info“.
- `terms`: ganze Wörter; `*` am Ende findet Wortanfänge.
- `context` (optional): `exploit`, `cyber` oder `russland`. Der Treffer zählt nur in passendem Umfeld.
- Der Gruppenname wird in `report.yaml` abgefragt (`group:bank`). Bindestriche dort als `\\-` schreiben.

## channels.yaml
Einträge sind Telegram-Benutzernamen, klein und ohne `@`. Die Datei **ordnet nur ein**; welche Kanäle gelesen werden,
legt der Sammler fest (`collector/channels.txt`).

| Liste | Wirkung |
|---|---|
| `news` | Nachrichtenquelle |
| `general` | Allgemeinpresse: zählt nur mit Cyber- oder Lagebezug |
| `feeds` | automatische Opfer- und Leak-Meldungen |
| `propaganda` | wird im Bericht als kremlnah gekennzeichnet |
| `ticker` | zählt nur mit Stichworttreffer |
| `channel_group` | Fachkanal: ohne Treffer in diese Gruppe |
| `lage` | Themengruppen außerhalb Cyber und ihr Themenname; Reihenfolge = Vorrang |

## report.yaml
| Block | Schlüssel |
|---|---|
| `sections[]` | `id` (eindeutig), `title`, `query` (Lucene), `limit`, `tile` (Kachel), `short`, `color`, `area` (`cyber` oder `lage`) |
| `prompts` | `cyber`, `lage`: Auftrag an das Modell je Kurzlage; ohne Eintrag keine Kurzlage |
| `highlight` | `sections` (ids, die die Ampel rot schalten), `hit`, `none` |
| `companies` | `days`, `verify_domains`; Block weg = keine Lieferkettenliste |
| `rss` | `days`, `feeds` (Name → URL); Block weg = kein RSS |
| `darkweb` | siehe unten; wirkt nur zusammen mit `companies` |
| `config.json: report.disclaimer` | Liste von Absätzen; ersetzt den Standard-Hinweis am Ende der Mail. Aussagen zu Speicherung und Abfragen an die eigene Installation anpassen |
| `config.json: homeassistant` | `dir` (Ausgabe je Kachel), `editor` (Übergabeordner), siehe [HOMEASSISTANT.md](HOMEASSISTANT.md) |
| `bedrohungen` | Top-Liste, Muster in `config/demo/bedrohungen.example.yaml`: `top`, `hours`, `assess` (wie viele das Modell bewertet), `query`, `profile`, `platforms` (Name → Muster), `generic`, `priority` (Schwerpunktthemen Name → Muster: +30 Punkte, immer relevant, ein Eintrag je Thema), `feeds` (RSS oder Atom) |

**Rangfolge der Top-Liste:** Punkte aus Belegen (KEV 30, neu in KEV +8, Metasploit 18, Exploit-DB 10, EPSS bis 20, CVSS und
Angriffsvektor), eingesetzter Plattform und der Einschätzung des Modells (Leichtigkeit, Folgen für Bank und privat).
Die Leichtigkeit wird angehoben, wenn fertige Werkzeuge belegt sind. Je Produkt erscheint ein Eintrag.

```yaml
darkweb:
  ransomwarelive: {countries: [DE]}       # nur nicht-kommerziell frei, sonst schriftliche Freigabe des Betreibers
  ransomlook:                             # eigene Instanz; der Befehl erhaelt lagebild/ransomlook_export.py ueber stdin
    public_url: https://ransomlook.example.org
    command: [ssh, host, "docker exec -i -w /ransomlook CONTAINER poetry run python - {days}"]
  suche: {groups: [eigene, bank]}         # Stichwortgruppen, lokal in den RansomLook-Meldungen gesucht
  infostealer: {key_env: HUDSONROCK_API_KEY, domains: [example.com]}
```
`infostealer` schickt die eigenen Domains und die Domains genannter Firmen an Hudson Rock und braucht einen eigenen
API-Schlüssel. Dieser Teil ist **noch nicht mit einem echten Schlüssel getestet**. Onion-Suchmaschinen wie Ahmia sind nicht
angebunden, weil sie automatisierte Suchanfragen ausschließen.

Die Reihenfolge der `sections` ist die Reihenfolge im Bericht; eine Meldung erscheint nur im ersten passenden Abschnitt.

## Fest im Code
| Wert | Ort |
|---|---|
| Aufbewahrung im Index: 180 Tage | `lagebild/sync.py` (`KEEP_DAYS`) |
| Themen-Erkennung, Kontextwörter, Rauschfilter, Maskierung | `lagebild/common.py` |
| Höchstens 60 Firmen in der Mail (alle in der CSV) | `lagebild/mailhtml.py` |
| RSS: angezeigt ab Relevanz 2 | `lagebild/rss.py` |
