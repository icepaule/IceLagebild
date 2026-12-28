# Laeuft IM RansomLook-Container (per stdin), nur lesend: Meldungen der letzten argv[1] Tage als JSON.
# Land und Branche kommen aus der optionalen Klassifizierung (db14, victim-enricher), sonst leer.
import json, sys, datetime
import valkey
from ransomlook.default import get_socket_path

db = lambda n: valkey.Valkey(unix_socket_path=get_socket_path('cache'), db=n)
cut = (datetime.datetime.now() - datetime.timedelta(days=int(sys.argv[1]))).isoformat(sep=' ')
posts, enrich, out = db(2), db(14), []
for k in posts.keys():
    group = k.decode()
    for p in json.loads(posts.get(k)):
        if str(p.get('discovered', '')) < cut or p.get('private') in (True, 'True'):
            continue
        raw = enrich.get('%s|%s' % (group, p.get('post_title')))
        e = json.loads(raw) if raw else {}
        out.append({'group': group, 'title': str(p.get('post_title', ''))[:200], 'date': str(p.get('discovered'))[:10],
                    'text': str(p.get('description') or '')[:600], 'country': e.get('country') or '', 'sector': e.get('sector') or ''})
print(json.dumps(out))
