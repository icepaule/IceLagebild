# Portierung in eine eigene Umgebung

## 1. Voraussetzungen
Python 3.11, Wazuh Indexer oder OpenSearch 2.x, dazu das passende Dashboard, ein SMTP-Zugang. Optional Ollama oder Amazon Bedrock.

## 2. Konfiguration
```sh
mkdir -p config/local && cp config/demo/{keywords,channels,report}.yaml config/local/
cp config/example.config.json config/local/config.json && chmod 600 config/local/config.json
```
| Datei | Inhalt |
|---|---|
| `config.json` | Index, Dashboard, Datenquelle, SMTP, Sprachmodell, Warnorte. **Keine Passwörter**, nur die Namen der Umgebungsvariablen |
| `keywords.yaml` | Stichwortgruppen mit Priorität. Verrät Lieferanten und Technik: **nicht veröffentlichen** |
| `channels.yaml` | Einordnung der Kanäle |
| `report.yaml` | Abschnitte, Aufträge an das Sprachmodell, `companies`, `rss` |

`LAGEBILD_CONFIG` zeigt auf ein anderes Konfigurationsverzeichnis.

Datenquelle: `{"sqlite": "/pfad/telegram.db"}` oder, wenn die Datenbank auf einem anderen Host liegt,
`{"command": ["ssh", "host", "python3 - {since} /pfad/telegram.db"]}`.

Warnorte: 12-stelliger Regionalschlüssel des Landkreises (die letzten sieben Stellen sind Nullen).

## 3. Eigener Benutzer im Indexer
Nicht mit `admin` betreiben. Der Benutzer braucht nur Rechte auf den eigenen Index (anlegen, lesen, schreiben) und zum
Import der Dashboard-Objekte. TLS-Prüfung eingeschaltet lassen (`verify: true`).

## 4. Sammler
```sh
pip install -r collector/requirements.txt
TG_API_ID=... TG_API_HASH=... TG_DB=/var/lib/lagebild/telegram.db python3 collector/collect.py collector/channels.txt
```
Dafür ein eigenes Dienstkonto bei Telegram verwenden. Die Session-Datei ist wie ein Passwort zu schützen.

## 5. Betrieb
```sh
pip install -r lagebild/requirements.txt
python3 lagebild/sync.py --full     # einmalig
python3 lagebild/dashboard.py
python3 lagebild/digest.py --no-mail
```
Zeitsteuerung: `sync.py` alle 15 Minuten, `digest.py` täglich (systemd-Timer oder cron). Geheimnisse (`PW`, `MAIL_PASS`)
aus einem Secret-Store in die Umgebung geben.

## 6. Vor dem produktiven Einsatz klären
- **Rechtsgrundlage und Datenschutz:** Kanäle enthalten personenbezogene und gestohlene Daten. Datenschutz und Informationssicherheit
  vorab beteiligen; Aufbewahrung (Vorgabe 180 Tage) festlegen.
- **Nutzungsbedingungen** von Telegram und der Feeds prüfen.
- **Netz:** Die Domainprüfung ruft Websites genannter Firmen auf. Sie lässt sich mit `companies.verify_domains: false` abschalten.
- **Cloud-Modell:** Mit Bedrock verlassen Meldungstexte die eigene Umgebung.
