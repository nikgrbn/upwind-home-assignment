"""
BENIGN SAMPLE: Simple Logger
Behavior: Writes a log file to the safe /sandbox directory.
"""
import time
import os

print("--- APP STARTING ---")

# 1. legitimate file operation
log_file = "/sandbox/app.log"
with open(log_file, "w") as f:
    f.write("Application started successfully.\n")
    f.write("Performing routine check...\n")

# 2. legitimate processing
time.sleep(1)
print(f"Log saved to {log_file}")

print("--- APP FINISHED ---")