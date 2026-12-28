#!/bin/sh
# Ein kompletter Durchlauf mit erfundenen Daten: erzeugen, bewerten, Dashboard anlegen, Lage-Mail an die lokale Testsenke.
set -e
rm -f /data/telegram.db /data/state.json
python3 lagebild/demo.py /data/telegram.db
for i in $(seq 60); do python3 -c 'import requests;requests.get("http://indexer:9200",timeout=3).raise_for_status()' 2>/dev/null && break; sleep 5; done
python3 lagebild/sync.py --full
for i in $(seq 60); do python3 lagebild/dashboard.py && break; sleep 10; done
python3 lagebild/digest.py
