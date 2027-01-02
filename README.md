# IceLagebild

![IceLagebild](docs/social/titel.png)

Tägliches Cyber- und Sicherheitslagebild aus öffentlichen Telegram-Kanälen, amtlichen Warnungen, RSS-Feeds und weiteren öffentlichen Quellen:
Suchindex mit Dashboard (Wazuh Dashboard oder OpenSearch Dashboards) und eine gestaltete Lage-Mail.

> Alle Daten in diesem Repository (Screenshots, Beispiel-Mail, Demo-Konfiguration) sind **frei erfunden**.

## Schnellstart (Demo, ohne Telegram-Konto, ohne Mailversand)
```sh
git clone https://github.com/icepaule/IceLagebild.git && cd IceLagebild
sudo sysctl -w vm.max_map_count=262144
docker compose -f lab/docker-compose.yml up -d --build
```
Nach etwa zwei Minuten: Dashboard <http://localhost:5601/app/dashboards>, Lage-Mail in der Testsenke <http://localhost:8025>.
Im AWS-Sandbox-Konto: [docs/LAB-AWS.md](docs/LAB-AWS.md). Echtbetrieb: [docs/PORTIERUNG.md](docs/PORTIERUNG.md), alle Einstellungen: [docs/KONFIGURATION.md](docs/KONFIGURATION.md).

## Datenfluss
```mermaid
flowchart LR
  subgraph Quellen
    TG[Öffentliche Telegram-Kanäle]
    NINA[warnung.bund.de]
    RSS[RSS-Feeds, z. B. DDoSecrets]
    DW[ransomware.live und eigene RansomLook-Instanz über Tor]
    HR[Hudson Rock: Infostealer-Zahlen]
    DD[DDoS-Ziellisten, DDoSia-Auswertung]
    EV[Belege je CVE: PoC, Nuclei-Vorlagen, MISP TLP:CLEAR]
    OWN[Eigene Daten, optional: Systembestand, Phishing-Berichte]
  end
  TG -->|nur Texte| COL[collector] --> DB[(SQLite: Meldungen)]
  DB --> SYNC[sync.py: bewerten, Stichwörter, Passwörter maskieren] --> IDX[(Wazuh Indexer / OpenSearch)]
  IDX --> DASH[Dashboard]
  IDX --> DIG[digest.py]
  RSS --> CRAWL[rss.py] --> RDB[(SQLite: Feeds)] --> DIG
  NINA --> DIG
  DW -->|nur Metadaten| DIG
  DIG <-->|Domains, optional| HR
  CRAWL <-->|einordnen| LLM[Sprachmodell: Ollama oder Bedrock, optional]
  DIG <-->|zusammenfassen| LLM
  DIG --> FIRM[firmen.py: Lieferkette, Domains prüfen] --> DIG
  VEND[Hersteller- und BSI-Feeds] --> TOP[bedrohungen.py: Top 15]
  IDX --> TOP
  FACT[CISA KEV, EPSS, NVD, Exploit-Verzeichnisse] -->|Belege je CVE| TOP
  TOP <-->|einordnen| LLM
  TOP --> DIG
  DD --> CRIME[kriminell.py: Ziele und Forenangebote] --> DIG
  IDX --> CRIME
  EV --> TOP
  DIG -->|SMTP| MAIL[Lage-Mail + CSV]
  DIG -->|SMTP, nur private Empfänger| PRIV[Private Fassung]
  OWN -->|ohne Sprachmodell| PRIV
  DIG -->|JSON je Kachel| HA[Home-Assistant-Dashboard]
  HA -->|geprüfte Änderungen| CONF[(Konfiguration)] --> DIG
  SYNC --> HEALTH[Störungsmail]
```

## Was der Bericht enthält
- Ampel und Kennzahlen, TLP-Kennzeichnung
- Kurzlage (Sprachmodell, mit Verweis auf die Meldungsnummern)
- **Lieferkette:** deutsche Firmen aus Leak- und Angriffsmeldungen der letzten 28 Tage mit Domain und Quellen, dazu CSV
- **Top-Bedrohungen** des Tages mit Belegen (CISA KEV, EPSS, Metasploit, Exploit-DB, NVD, optional PoC, Nuclei-Vorlage, MISP) und Einordnung durch ein lokales Modell
- **Kriminelle Aktivitäten** der letzten 24 Stunden: deutsche DDoS-Ziele aus [DDoSia Monitor](https://ddosia.rfeed.it/) und Forenangebote mit Deutschlandbezug
  (Adressen und Nummern entfernt, Domains entschärft). Ein Ziel auf der Liste belegt keinen Ausfall, ein Angebot keinen echten Datensatz.
- Je Rubrik höchstens 10 Einträge (`report.max_items`)
- Optional eine **private Fassung** mit eigenen Daten (Systembestand, Indikatoren aus Phishing-Berichten), nur örtlichen Warnungen, eigenem Datenfluss-Bild
  und Link zur Konfiguration. An gesperrte Domains geht sie nie.
- Inhalte aus selbst betriebenen Diensten sind als solche markiert
- RSS-Lage zu Politik, Militär und Zivilschutz
- Rechtlicher Hinweis (8 pt) und Datenfluss-Bild am Ende jeder Mail (anpassbar, siehe Konfiguration)
- [Home-Assistant-Dashboard](docs/HOMEASSISTANT.md) mit denselben Inhalten und Konfig-Editor
- Darkweb: Suche nach eigenen Namen, Opferlisten (ransomware.live, RansomLook) und Infostealer-Zahlen je Domain
- Amtliche Warnungen für konfigurierte Landkreise
- Abschnitte nach eigenen Domains, Organisation, Dienstleistern, Branche und eingesetzter Technik

## Screenshots
Dashboard (Wazuh-Dashboard-Image 4.14.7, Demo-Daten):

![Dashboard](docs/img/dashboard.png)

Lage-Mail ([HTML](docs/beispiel-lagemail.html), Demo-Daten):

![Lage-Mail](docs/img/lagemail.png)

## Aufbau
| Pfad | Inhalt |
|---|---|
| `lagebild/` | Bewertung, Index-Sync, Dashboard, Bericht, Warnungen, RSS, Lieferkette |
| `collector/` | schlanker Sammler für öffentliche Kanäle (**noch nicht gegen Telegram getestet**) |
| `config/demo/` | vollständige Beispielkonfiguration |
| `lab/` | Docker-Compose-Demo |
| `aws/` | CloudFormation für ein Sandbox-Konto |
| `tools/leakcheck.py` | Prüfung auf private Begriffe vor dem Push |

## Grenzen
- Nennungen von Tätergruppen und Kanälen sind unbestätigte Behauptungen.
- Domains stehen nur da, wenn sie in der Meldung stehen oder die Website den Firmennamen nennt. Auch das kann eine gleichnamige Firma sein.
- Das Lab läuft **ohne Anmeldung** und ist nur für erfundene Daten gedacht.
- Keine Lizenzdatei: Nutzung und Weitergabe bitte mit dem Autor klären.

Tests: `python3 -m unittest discover tests`. RSS-Feeds werden in `report.yaml` unter `rss` eingetragen; der Sammler speichert sie in `rss.db`.
DDoSecrets schliesst KI-Crawler aus und untersagt KI-Training; gelesen wird nur der angebotene RSS-Feed.
