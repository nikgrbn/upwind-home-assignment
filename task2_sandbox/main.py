import argparse
import json
import sys
import logging
from typing import Dict, Any

from sandbox_service import SandboxService

logging.basicConfig(level=logging.ERROR)

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Malware Sandbox Analyzer")
    p.add_argument("file_path", help="Path to the file to scan")
    p.add_argument("--format", choices=("text", "json"), default="text",
                   help="Output format (default: text)")
    return p.parse_args()

def read_file_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read()
    except Exception as e:
        print(f"Error reading file: {e}", file=sys.stderr)
        sys.exit(1)

def print_text_report(result: Dict[str, Any]) -> None:
    """
    Same logic as in phishing print_text_report, adapted for Sandbox fields.
    """
    verdict = result.get("verdict", "UNKNOWN")
    score = result.get("score", 0)
    indicators = result.get("indicators", [])

    print("========================================")
    print(" SANDBOX SCAN REPORT")
    print("========================================")
    print(f" File:    {result.get('filename')}")
    print(f" Verdict: {verdict}")
    print(f" Score:   {score}/100")
    print("----------------------------------------")

    if indicators:
        print(" Indicators:")
        for ind in indicators:
            print(f" - {ind}")
    else:
        print(" Indicators: None")
    
    # Print details if available
    details = result.get("details", {})
    if details:
        print("----------------------------------------")
        print(f" FS Changes: {details.get('fs_changes_count', 0)}")
        print(f" Exit Code:  {details.get('exit_code', 'N/A')}")
    print("========================================")

def main() -> int:
    args = parse_args()
    
    # Read File
    content = read_file_bytes(args.file_path)
    filename = args.file_path.split("/")[-1]

    # Initialize Service
    service = SandboxService()

    # Run Scan (We wait for the result here because it's CLI)
    # Since CLI is synchronous by nature, we get the result immediately
    future = service.scan_file_async(filename, content)
    result = future.result()

    # Output
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print_text_report(result)

    return 0

if __name__ == "__main__":
    raise SystemExit(main())