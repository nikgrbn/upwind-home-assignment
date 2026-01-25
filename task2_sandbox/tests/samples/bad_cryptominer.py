"""
1. Creates executable file (.exe)
2. Prints 'socket connect' 
3. Sleep for 2s (Timeout)
"""
import time
import os

payload_path = "/sandbox/miner.exe"
try:
    with open(payload_path, "w") as f:
        f.write("MOCK BINARY CONTENT")
    print(f"dropped payload: {payload_path}")
except Exception:
    pass

# Simulate Network Activity (Keywords trigger the monitor)
print("Initializing socket connection to mining pool...")
print("connect: 192.168.1.105:3333") 

# Stall
time.sleep(2)