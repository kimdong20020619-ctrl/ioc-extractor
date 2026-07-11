# -*- coding: utf-8 -*-
"""CLI: 텍스트/파일에서 IOC를 추출.

  python -m ioc_extractor report.txt
  python -m ioc_extractor report.txt --json
  python -m ioc_extractor report.txt --defang   # 출력 IOC를 defang 처리
  cat report.txt | python -m ioc_extractor -
"""

import argparse
import json
import sys
from pathlib import Path

from .extractor import extract, defang_ioc


def _force_utf8_output():
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="replace")


def _text_report(iocs, defang=False):
    lines = []
    total = sum(len(v) for v in iocs.values())
    lines.append(f"추출된 IOC: {total}건")
    for name, values in iocs.items():
        if not values:
            continue
        lines.append(f"\n[{name}] {len(values)}")
        for v in values:
            lines.append(f"  {defang_ioc(v) if defang else v}")
    return "\n".join(lines) if total else "IOC 없음."


def main(argv=None):
    _force_utf8_output()
    parser = argparse.ArgumentParser(
        prog="ioc_extractor",
        description="텍스트에서 침해지표(IOC)를 추출하는 방어 도구.")
    parser.add_argument("file", help="입력 파일 경로 ('-'는 표준입력)")
    parser.add_argument("--json", action="store_true", help="JSON 출력")
    parser.add_argument("--defang", action="store_true", help="출력 IOC를 defang 처리")
    args = parser.parse_args(argv)

    try:
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(
            encoding="utf-8", errors="replace")
    except FileNotFoundError:
        print(f"[오류] 파일 없음: {args.file}", file=sys.stderr)
        return 2

    iocs = extract(raw)
    if args.defang:
        iocs = {k: [defang_ioc(v) for v in vals] for k, vals in iocs.items()}
    print(json.dumps(iocs, ensure_ascii=False, indent=2) if args.json
          else _text_report(iocs, defang=False))
    return 0 if any(iocs.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
