"""Zusammenfassung per Sprachmodell: provider none | ollama | bedrock. Bei Fehlern leer, die Mail geht trotzdem raus."""
import sys
import requests
from common import CFG

MAX_FAILS = 2   # danach gilt das Modell fuer diesen Lauf als ausgefallen: die Mail darf nicht daran haengen bleiben
_fails = 0
_ok = 0

def notice():
    """Hinweis fuer die Mail, wenn das Modell ausgefallen ist; sonst leer."""
    if not down():
        return ""
    return ("nur teilweise mit" if _ok else "ohne") + " KI-Auswertung"

def down():
    return _fails >= MAX_FAILS

def generate(prompt):
    global _fails, _ok
    if down():
        return ""
    c = CFG.get("llm") or {}
    provider = c.get("provider", "none")
    try:
        if provider == "ollama":
            r = requests.post(c["url"] + "/api/generate", timeout=c.get("timeout", 300), json={"model": c["model"], "prompt": prompt, "stream": False,
                              "think": False, "options": {"temperature": 0.2}})
            r.raise_for_status()
            _fails, _ok = 0, _ok + 1
            return (r.json().get("response") or "").strip()
        if provider == "bedrock":
            import boto3   # nur fuer diesen Anbieter noetig; Zugriff ueber die Instanzrolle
            r = boto3.client("bedrock-runtime", region_name=c["region"]).converse(modelId=c["model"],
                messages=[{"role": "user", "content": [{"text": prompt}]}], inferenceConfig={"maxTokens": 2000, "temperature": 0.2})
            _fails, _ok = 0, _ok + 1
            return "".join(p.get("text", "") for p in r["output"]["message"]["content"]).strip()
    except Exception as e:
        _fails += 1
        print(f"LLM ({provider}):", type(e).__name__, e, file=sys.stderr)
    return ""
