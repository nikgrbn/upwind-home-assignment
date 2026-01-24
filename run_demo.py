import sys
import os
from ui.app import app

# Reveal sibling modules to import
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    print("Starting Unified Security Dashboard...")
    print("Loading modules from: task1_phishing, task2_sandbox, task3_sqli")
    app.run(debug=True, port=5000)