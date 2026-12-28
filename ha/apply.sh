#!/bin/sh
# Aufruf durch lagebild-apply.service: Vorschlaege pruefen/uebernehmen, noetige Folgeschritte ausfuehren.
# $1 = run.sh der Installation, $2 = Uebergabeordner
run="$1"; box="$2"
out=$("$run" apply_config.py); echo "$out"
if echo "$out" | grep -qE "'(keywords|channels).yaml', 'ok': True"; then "$run" sync.py --full; fi
new=""
if echo "$out" | grep -qE "'report.yaml', 'ok': True"; then "$run" dashboard.py; new=1; fi
if [ -e "$box/inbox/run" ] || [ -L "$box/inbox/run" ]; then rm -f "$box/inbox/run"; new=1; fi
if [ -n "$new" ]; then "$run" digest.py --no-mail; fi
