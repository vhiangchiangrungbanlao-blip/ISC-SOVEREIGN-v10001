#!/usr/bin/env python3
"""
Pre-Push Scan - FAIL-CLOSED
รัน: python3 pre_push_scan.py
ถ้าพบ pattern ใด = exit 2 + BLOCKED ห้าม push
ตรวจ: PRIVATE KEY, ghp_, github_pat_, sk-, -----BEGIN, token=, password=
สแกนทุกไฟล์ ยกเว้น .git/
"""
import pathlib, re, sys
PATTERNS = [
    (r"-----BEGIN .*PRIVATE KEY-----", "PRIVATE KEY BLOCK"),
    (r"PRIVATE KEY", "PRIVATE KEY"),
    (r"ghp_[A-Za-z0-9]{20,}", "GITHUB PAT ghp_"),
    (r"github_pat_[A-Za-z0-9_]{20,}", "GITHUB PAT github_pat_"),
    (r"sk-[A-Za-z0-9]{10,}", "SECRET KEY sk-"),
    (r"(?i)token\s*=\s*['\"][^'\"]+['\"]", "TOKEN ASSIGNMENT"),
    (r"(?i)password\s*=\s*['\"][^'\"]+['\"]", "PASSWORD ASSIGNMENT"),
    (r"AKIA[A-Z0-9]{16}", "AWS ACCESS KEY"),
]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv"}
found = []
root = pathlib.Path(".")
for p in root.rglob("*"):
    if not p.is_file():
        continue
    if any(part in SKIP_DIRS for part in p.parts):
        continue
    if p.name == "pre_push_scan.py":
        continue  # สแกนต้องไม่สแกนตัวเอง ไม่งั้น pattern ในโค้ดจะ false positive
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        continue
    for pat, name in PATTERNS:
        if re.search(pat, text):
            found.append((str(p), name))
            print(f"FOUND {name} in {p}")
if found:
    print(f"PRE-PUSH SCAN FAIL: {len(found)} hits - BLOCKED, DO NOT PUSH")
    sys.exit(2)
print("PRE-PUSH SCAN PASS - CLEAN, safe to push (still delete token after push)")
