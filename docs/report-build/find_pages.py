#!/usr/bin/env python3
import json
import subprocess
import sys
import unicodedata

pdf = sys.argv[1]
targets = json.load(open("targets.json"))
txt = subprocess.run(["pdftotext", "-enc", "UTF-8", pdf, "-"], capture_output=True, text=True).stdout
pages = [unicodedata.normalize("NFC", p) for p in txt.split("\f")]


def norm(s):
    return unicodedata.normalize("NFC", s)


def find(needle, start=0):
    nn = norm(needle)
    for i in range(start, len(pages)):
        if nn in pages[i]:
            return i + 1  # physical 1-indexed
    # loose: first 24 chars
    nn2 = nn[:24]
    for i in range(start, len(pages)):
        if nn2 in pages[i]:
            return i + 1
    return None


front_last = find("BẢNG PHÂN CÔNG CÔNG VIỆC") or 2
chuong1 = front_last + 1
out = {}
miss = []
for t in targets:
    key = f"{t['kind']}:{t['label']}"
    phys = find(t["label"], chuong1 - 1)
    if phys:
        out[key] = str(phys - chuong1 + 1)
    else:
        miss.append(t["label"])
json.dump(out, open("pages.json", "w"), ensure_ascii=False, indent=1)
print(f"front_last(phys)={front_last} chuong1(phys)={chuong1} resolved={len(out)} missed={len(miss)}")
if miss:
    print("MISS:", miss[:8])
