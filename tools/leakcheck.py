#!/usr/bin/env python3
"""Vor jedem Push: sucht private Begriffe im Repo. Die Sperrliste liegt AUSSERHALB des Repos (eine Zeile je Begriff).
Aufruf: leakcheck.py /pfad/sperrliste.txt   (Rueckgabe 1 = Treffer)"""
import re, subprocess, sys
terms = [t.strip().lower() for t in open(sys.argv[1]) if t.strip() and not t.startswith("#")]
generic = [("E-Mail-Adresse", re.compile(r"[\w.+-]+@(?!(?:[\w-]+\.)*(?:example\.(?:com|org)|example-bank\.de)\b)[\w-]+(?:\.[\w-]+)*\.(?:de|com|net|org|io)\b")),
           ("private IP", re.compile(r"\b(?:10\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+\b")),
           ("Schluessel/Token", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:AKIA|ghp_|github_pat_)[A-Za-z0-9_]{12,}"))]
files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"], text=True).split("\0")
bad = 0
for f in filter(None, files):
    if f.endswith(".png"):
        continue
    for n, line in enumerate(open(f, errors="replace"), 1):
        for t in terms:
            if re.search(r"(?<![a-z0-9])" + re.escape(t), line.lower()):
                print(f"{f}:{n}: Sperrbegriff #{terms.index(t) + 1}"); bad += 1
        for label, rx in generic:
            if rx.search(line):
                print(f"{f}:{n}: {label}"); bad += 1
print("Treffer:", bad)
sys.exit(1 if bad else 0)
