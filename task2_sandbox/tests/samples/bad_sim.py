"""
MALWARE SAMPLE: Ransomware Simulator
Behavior: 
1. Tries to modify system paths (/bin)
2. 'Downloads' a payload (simulated via socket keywords)
3. Creates an executable
"""
import os
import sys
import time

print("Sending requests to http://evil-server.com/payload...")
try:
    with open("/bin/hack_tool", "w") as f:
        f.write("hacked")
except PermissionError:
    print("Permission denied")

# TRIGGER 3: Suspicious Extension (FS_SUSPICIOUS_EXT: 20pts)
payload_path = "/sandbox/virus.exe"
with open(payload_path, "w") as f:
    f.write("This is a binary payload")