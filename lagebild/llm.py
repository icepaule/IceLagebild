"""Zusammenfassung per Sprachmodell: provider none | ollama | bedrock. Bei Fehlern leer, die Mail geht trotzdem raus."""
import sys
import requests
from common import CFG

def generate(prompt):
    c = CFG.get("llm") or {}
    provider = c.get("provider", "none")
    try:
        if provider == "ollama":
            r = requests.post(c["url"] + "/api/generate", timeout=900, json={"model": c["model"], "prompt": prompt, "stream": False,
                              "think": False, "options": {"temperature": 0.2}})
            r.raise_for_status()
            return (r.json().get("response") or "").strip()
        if provider == "bedrock":
            import boto3   # nur fuer diesen Anbieter noetig; Zugriff ueber die Instanzrolle
            r = boto3.client("bedrock-runtime", region_name=c["region"]).converse(modelId=c["model"],
                messages=[{"role": "user", "content": [{"text": prompt}]}], inferenceConfig={"maxTokens": 2000, "temperature": 0.2})
            return "".join(p.get("text", "") for p in r["output"]["message"]["content"]).strip()
    except Exception as e:
        print(f"LLM ({provider}):", type(e).__name__, e, file=sys.stderr)
    return ""
