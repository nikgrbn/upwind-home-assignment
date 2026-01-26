THRESHOLD = 60  # Score needed to mark as "Malicious"

CAPS = {
    "FILESYSTEM": 50,   
    "NETWORK": 50, 
    "EXECUTION": 40
}

WEIGHTS = {
    # Filesystem
    "FS_CRITICAL_LOCATION": 40,  # /bin, /etc, /boot
    "FS_SUSPICIOUS_EXT": 20, # .exe, .sh, .py (created at runtime)
    "FS_HIGH_VOLUME": 10, # Mass file creation

    # Network (Inferred from logs/diffs)
    "NET_CONNECTION_ATTEMPT": 30, # "Connect", "Socket"
    "NET_HIGH_RISK_PORT": 20, # 22 (SSH), 443 (HTTPS C2)

    # Execution State
    "EXEC_TIMEOUT": 30, # Script ran forever (C2 beaconing or infinite loop)
    "EXEC_CRASH": 10, # Non-zero exit code
    "LOG_KEYWORD": 5  # Generic suspicious keywords
}

# Lists for Pattern Matching
CRITICAL_PATHS = ["/bin", "/etc", "/boot", "/usr", "/root"]
SUSPICIOUS_EXTENSIONS = [".exe", ".sh", ".py", ".elf", ".bat"]
SUSPICIOUS_KEYWORDS = ["socket", "connect", "requests", "urllib", "subprocess", "eval", "exec"]