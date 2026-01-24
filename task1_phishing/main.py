import argparse
import sys
import os
import json
from phishing_detector import PhishingDetector

def main():
    # 1. Professional Argument Parsing
    parser = argparse.ArgumentParser(description="Scan an email file for phishing indicators.")
    parser.add_argument("file_path", help="Path to the .txt file containing the email")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    # 2. Robust File Handling
    if not os.path.exists(args.file_path):
        print(f"Error: The file '{args.file_path}' does not exist.")
        sys.exit(1)

    try:
        with open(args.file_path, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        print(f"Error reading file: {e}")
        sys.exit(1)

    # 3. Execution
    detector = PhishingDetector(content)
    result = detector.analyze()

    # 4. Flexible Output (Human vs Machine)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_human_report(result)

def print_human_report(result):
    """Helper to make the CLI output look nice."""
    print("\n" + "="*40)
    print(" 🕵️‍♂️  PHISHING SCAN REPORT")
    print("="*40)
    
    verdict = "PHISHING DETECTED ⚠️" if result["is_phishing"] else "SAFE ✅"
    print(f"Verdict:    {verdict}")
    print(f"Risk Score: {result['score']}")
    
    if result["indicators"]:
        print("\n🚩 Triggers:")
        for ind in result["indicators"]:
            print(f"  • {ind}")
    else:
        print("\nNo suspicious indicators found.")
    print("="*40 + "\n")

if __name__ == "__main__":
    main()