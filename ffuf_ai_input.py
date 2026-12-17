#!/usr/bin/env python3
"""ffuf input provider that feeds AI-generated payloads into ffuf.

Used via ffuf's `-input-cmd`:
    ffuf -u https://target/FUZZ \
         -input-cmd 'python3 ffuf_ai_input.py --plan plan.json --num $FFUF_NUM' \
         -input-num 40

IMPORTANT: writes the payload without a trailing newline, because ffuf uses the
command output verbatim and a newline breaks URL parsing.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List


def load_plan(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as fh:
        head = fh.read(1)
        fh.seek(0)
        if head in "[{":
            data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("payloads"), list):
                data = data["payloads"]
            if not isinstance(data, list):
                raise SystemExit(f"invalid plan format in {path}")
            out = []
            for item in data:
                if isinstance(item, dict):
                    payload = item.get("payload", "")
                else:
                    payload = str(item)
                out.append(str(payload))
            return out
        return [line.rstrip("\r\n") for line in fh if line.rstrip("\r\n")]


def main() -> None:
    ap = argparse.ArgumentParser(description="ffuf-ai AI payload input provider")
    ap.add_argument("--plan", required=True, help="JSON plan or plain wordlist")
    ap.add_argument(
        "--num",
        type=int,
        default=None,
        help="Payload index (0-based). Defaults to $FFUF_NUM from ffuf.",
    )
    args = ap.parse_args()

    num = args.num
    if num is None:
        raw = os.environ.get("FFUF_NUM")
        if raw is None:
            print("missing --num and FFUF_NUM", file=sys.stderr)
            raise SystemExit(2)
        num = int(raw)

    payloads = load_plan(args.plan)
    if num < 0 or num >= len(payloads):
        print(f"payload index {num} out of range (0..{len(payloads)-1})", file=sys.stderr)
        raise SystemExit(3)
    payload = payloads[num].replace("\r", "").replace("\n", "")
    sys.stdout.write(payload)
    sys.stdout.flush()


if __name__ == "__main__":
    main()
