#!/usr/bin/env python3
"""Build a single self-contained executable `dist/zipia` (Python zipapp).

Includes ONLY the fuzzing tool + AI brain + auth. The benchmark harness,
OWASP Juice Shop code, and local lab are NOT bundled.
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
FILES = [
    "zipia.py",
    "zipia_v7.py",
    "zipia_brain.py",
    "zipia_auth.py",
    "zipia_frameworks.py",
    "zipia_wordlists.py",
    "zipia_mapping.py",
    "zipia_discovery.py",
    "zipia_web.py",
    "zipia_coverage.py",
    "zipia_evidence.py",
    "zipia_state.py",
    "zipia_frontier.py",
    "zipia_input.py",
    "zipia_egress.py",
]
PACKAGES = ["agent"]
MAIN = "from zipia import main\nraise SystemExit(main())\n"


def main() -> int:
    os.makedirs(DIST, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for rel in FILES:
            src = os.path.join(ROOT, rel)
            dst = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
        for pkg in PACKAGES:
            src_dir = os.path.join(ROOT, pkg)
            if not os.path.isdir(src_dir):
                continue
            for name in os.listdir(src_dir):
                if not name.endswith(".py"):
                    continue
                dst_dir = os.path.join(tmp, pkg)
                os.makedirs(dst_dir, exist_ok=True)
                shutil.copy2(os.path.join(src_dir, name), os.path.join(dst_dir, name))
        with open(os.path.join(tmp, "__main__.py"), "w", encoding="utf-8") as fh:
            fh.write(MAIN)
        zipapp.create_archive(tmp, target=OUT, interpreter="/usr/bin/env python3", compressed=True)
    os.chmod(OUT, os.stat(OUT).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Built single executable: {OUT} ({os.path.getsize(OUT):,} bytes)")
    print("Install with: ./install.sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
