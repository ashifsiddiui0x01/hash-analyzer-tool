#!/usr/bin/env python3
"""Hash type identification and optional wordlist comparison."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

HASH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("MD5", re.compile(r"^[a-fA-F0-9]{32}$")),
    ("SHA-1", re.compile(r"^[a-fA-F0-9]{40}$")),
    ("SHA-256", re.compile(r"^[a-fA-F0-9]{64}$")),
    ("SHA-512", re.compile(r"^[a-fA-F0-9]{128}$")),
    ("NTLM", re.compile(r"^[a-fA-F0-9]{32}$")),
    ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
]


def identify_hash(value: str) -> list[str]:
    matches = [name for name, pattern in HASH_PATTERNS if pattern.match(value.strip())]
    if "MD5" in matches and len(value) == 32:
        return ["MD5 or NTLM (same length — context needed)"]
    return matches or ["Unknown"]


def crack_md5(target: str, wordlist: Path) -> str | None:
    target = target.lower()
    for line in wordlist.read_text(encoding="utf-8", errors="ignore").splitlines():
        word = line.strip()
        if not word:
            continue
        if hashlib.md5(word.encode()).hexdigest() == target:
            return word
    return None


def analyze_one(value: str, wordlist: Path | None) -> dict:
    types = identify_hash(value)
    result = {"hash": value, "possible_types": types}
    if wordlist and re.fullmatch(r"[a-fA-F0-9]{32}", value):
        found = crack_md5(value, wordlist)
        if found:
            result["cracked"] = found
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Hash analyzer and identifier")
    parser.add_argument("hash", nargs="?", help="Single hash to analyze")
    parser.add_argument("--file", type=Path, help="File with one hash per line")
    parser.add_argument("--wordlist", type=Path, help="Wordlist for MD5 comparison")
    args = parser.parse_args()

    values: list[str] = []
    if args.hash:
        values.append(args.hash)
    if args.file:
        values.extend(line.strip() for line in args.file.read_text(encoding="utf-8").splitlines() if line.strip())

    if not values:
        parser.error("Provide a hash or --file")

    for item in values:
        report = analyze_one(item, args.wordlist)
        print(f"[+] Hash: {report['hash']}")
        print(f"    Types: {', '.join(report['possible_types'])}")
        if "cracked" in report:
            print(f"    Match: {report['cracked']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
