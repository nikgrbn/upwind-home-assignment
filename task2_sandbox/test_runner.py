import logging
# Import your modules
from docker_driver import DockerSandbox
from monitor import SandboxMonitor

# Setup basic logging to see what happens
logging.basicConfig(level=logging.INFO)

# Load the dummy malware code
with open("task2_sandbox/malware_samples/file_creator.py", "r") as f:
    malware_code = f.read()

print(">>> Starting Analysis...")

# 1. Initialize Infrastructure
with DockerSandbox() as sandbox:
    # 2. Execute Malware
    raw_results = sandbox.execute_file(malware_code, "file_creator.py")
    
    # 3. Analyze Results
    report = SandboxMonitor.analyze(raw_results)

# 4. Print Report
import json
print("\n>>> FINAL REPORT:")
print(json.dumps(report, indent=4))