import sys
import os
from phishing_detector import PhishingDetector

def main():
    # 1. Input Handling
    if len(sys.argv) < 2:
        print("Usage: python main.py <path_to_email_file>")
        return

    file_path = sys.argv[1]

    if not os.path.exists(file_path):
        print(f"Error: File '{file_path}' not found.")
        return

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()

        # 2. Run Analysis
        detector = PhishingDetector(content)
        result = detector.analyze()

        # 3. Output (Summary Print)
        print("-" * 40)
        print("PHISHING SCAN REPORT")
        print("-" * 40)
        
        if result["is_phishing"]:
            print(f"⚠️  VERDICT: PHISHING DETECTED")
        else:
            print(f"✅ VERDICT: SAFE")
            
        print(f"Risk Score: {result['score']}")
        
        if result["indicators"]:
            print("\nDetected Indicators:")
            for ind in result["indicators"]:
                print(f" - {ind}")
        else:
            print("\nNo suspicious indicators found.")
            
        print("-" * 40)

    except Exception as e:
        print(f"An error occurred during scanning: {e}")

if __name__ == "__main__":
    main()