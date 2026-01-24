import sys
import os
from ui.app import app

if __name__ == "__main__":
    print("Starting Unified Security Dashboard...")
    print("Loading modules from: task1_phishing, task2_sandbox, task3_sqli")
    app.run(debug=True, port=5000)