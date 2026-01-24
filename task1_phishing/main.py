import argparse
import json
import os
import sys
from typing import Any, Dict

from phishing_detector import PhishingDetector


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("file_path", help="Path to a text file containing the email content")
    p.add_argument("--format", choices=("text", "json"), default="text",
                   help="Output format (default: text)")
    return p.parse_args()


def read_file(path: str) -> str:
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def print_text_report(result: Dict[str, Any]) -> None:
    verdict = "LIKELY PHISHING" if result.get("is_phishing") else "NO PHISHING INDICATORS"
    score = result.get("score", 0)
    indicators = result.get("indicators") or []

    print("PHISHING SCAN REPORT")
    print(f"Verdict: {verdict}")
    print(f"Risk score: {score}")

    if indicators:
        print("Indicators:")
        for ind in indicators:
            print(f" - {ind}")
    else:
        print("Indicators: none")


def main() -> int:
    args = parse_args()

    try:
        content = read_file(args.file_path)
    except FileNotFoundError:
        print(f"error: file not found: {args.file_path}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"error: cannot read file: {e}", file=sys.stderr)
        return 2

    result = PhishingDetector(content).analyze()

    if args.format == "json":
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_text_report(result)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
