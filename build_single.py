#!/usr/bin/env python3
"""Build a single self-contained executable `dist/zipia` (Python zipapp); also copies the `dist/ffuf-ai` compatibility alias.

Includes ONLY the fuzzing tool + AI brain + auth + agent definition.
The benchmark harness, OWASP Juice Shop code, and local lab are NOT bundled.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipapp

ROOT = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(ROOT, "dist")
OUT = os.path.join(DIST, "zipia")
ALIAS = os.path.join(DIST, "ffuf-ai")
FILES = [
    "ffuf_ai.py",
    "ffuf_ai_brain.py",
    "ffuf_ai_auth.py",
    "ffuf_ai_frameworks.py",
    "ffuf_ai_wordlists.py",
    "ffuf_ai_discovery.py",
    "ffuf_ai_input.py",
    "agents/ffuf-brain.md",
]
MAIN = "from ffuf_ai import main\nraise SystemExit(main())\n"


def main() -> int:
    os.makedirs(DIST, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for rel in FILES:
            src = os.path.join(ROOT, rel)
            dst = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        with open(os.path.join(tmp, "__main__.py"), "w", encoding="utf-8") as fh:
            fh.write(MAIN)
        zipapp.create_archive(tmp, target=OUT, interpreter="/usr/bin/env python3", compressed=True)
    os.chmod(OUT, os.stat(OUT).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    shutil.copy2(OUT, ALIAS)
    os.chmod(ALIAS, os.stat(ALIAS).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Built single executable: {OUT} ({os.path.getsize(OUT):,} bytes)")
    print(f"Compatibility alias: {ALIAS}")
    print("Install with: ./install.sh   (installs zipia + ffuf-ai alias)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
