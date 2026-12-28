# Lagebild in Home Assistant

Dreispaltiges Dashboard mit den Inhalten der Mail und ein Reiter zum Bearbeiten der Konfiguration.

```mermaid
flowchart LR
  D[digest.py] -->|JSON je Kachel| C[(config/lagebild)]
  C --> S[command_line-Sensoren] --> B[Dashboard Lagebild]
  B --> K[Reiter Konfiguration]
  K -->|Ingress| A[Add-on Editor]
  A -->|Vorschlag| I[(share/lagebild/inbox)]
  I -->|systemd .path| V[apply_config.py: pruefen]
  V --> Y[YAML / config.json]
  V --> R[(share/lagebild: Stand und Ergebnis)] --> A
```

## Einrichten

Voraussetzung: Home Assistant mit Supervisor auf demselben Rechner wie das Lagebild.

1. `config.json`: `"homeassistant": {"dir": "<ha-config>/lagebild", "editor": "<ha-share>/lagebild"}`
2. `python3 ha/generate.py <report.yaml> <ha-config>` erzeugt `packages/lagebild.yaml` und `dashboards/lagebild.yaml`.
3. `ha/www/lagebild-config-card.js` nach `<ha-config>/www/` kopieren und unter *Einstellungen → Dashboards → Ressourcen*
   als JavaScript-Modul `/local/lagebild-config-card.js?v=2` eintragen (bei Änderungen `v` erhöhen).
4. In `configuration.yaml`: Dashboard `lovelace-lagebild` (`mode: yaml`, `require_admin: true`, `filename: dashboards/lagebild.yaml`),
   Packages aktivieren und `sensor.lagebild_*` vom Recorder ausnehmen (große Attribute, Berichtsinhalte).
5. `ha/addon/` nach `<ha-apps>/local/lagebild_config/` kopieren, Add-on installieren und starten.
6. `ha/systemd/` anpassen (`__RUN__`, `__BOX__`), nach `/etc/systemd/system/` kopieren, `lagebild-apply.path` aktivieren.
7. Home Assistant prüfen und neu starten. Einmal `apply_config.py --publish` und `digest.py --no-mail` ausführen.

Mit `view: <Name>` landet ein Abschnitt in einem eigenen Reiter (sonst *Meldungen*).

Nach neuen oder entfernten Abschnitten in `report.yaml` Schritt 2 wiederholen und Home Assistant neu starten.

## Was der Editor darf

- Empfänger, Titel, TLP, Zeitraum, Modell, Warnorte, Stichwörter, Kanäle, Abschnitte, Muster und Feeds.
- Nicht: Befehle, Secret-Namen, Server, Zugänge. Feeds nur über https und öffentliche Namen.
- Jede Änderung wird geprüft, die alte Fassung nach `sicherungen/` kopiert; bei geänderten Empfängern geht ein Hinweis an `health_to`.
- Wer in Home Assistant Administrator ist (auch per automatischer Anmeldung aus vertrauten Netzen), kann die Empfänger ändern.
