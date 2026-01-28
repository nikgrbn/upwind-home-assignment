import logging
from typing import Dict, List, Any
import sandbox_config as sandbox_config

logger = logging.getLogger(__name__)

class SandboxMonitor:
    def __init__(self, raw_result: Dict[str, Any]):
        """raw_result: The dictionary returned by DockerSandbox.execute_file"""
        self.raw_result = raw_result
        self.score = 0
        self.indicators = []
        
        # Track category scores for capping
        self.category_scores = {k: 0 for k in sandbox_config.CAPS}


    def analyze(self) -> Dict[str, Any]:
        """Runs all heuristic checks and returns the final report."""
        
        self._analyze_filesystem()
        self._analyze_execution_state()
        self._analyze_logs_and_network()

        is_malicious = self.score >= sandbox_config.THRESHOLD
        
        return {
            "verdict": "Malicious" if is_malicious else "Benign",
            "score": self.score,
            "is_malicious": is_malicious,
            "indicators": self.indicators,
            "details": {
                "exit_code": self.raw_result.get("exit_code"),
                "fs_changes_count": len(self.raw_result.get("fs_changes", []))
            }
        }


    def _add_points(self, category: str, points: int, reason: str):
        """Adds points respecting the Caps defined in config. (Same as in PhishingDetector)"""
        if category in sandbox_config.CAPS:
            cap = sandbox_config.CAPS[category]
            current = self.category_scores[category]
            remaining = cap - current
            
            if remaining <= 0:
                return 
            
            # Add the min to not overexceed the cap
            points = min(points, remaining)
            self.category_scores[category] += points

        self.score += points
        self.indicators.append(f"[{category}] {reason} (+{points})")


    def _analyze_filesystem(self):
        """Analyzes file changes (diffs) for suspicious behavior."""
        changes = self.raw_result.get("fs_changes", [])
        
        if not changes:
            return

        # Check for mass file creation
        # 0: Modified, 1: Added, 2: Deleted
        created_files = [c for c in changes if c.get("Kind") == 1]
        if len(created_files) > 5:
            self._add_points(
                "FILESYSTEM",
                sandbox_config.WEIGHTS["FS_HIGH_VOLUME"],
                f"Mass file creation detected ({len(created_files)} files)"
            )
        
        # Check each change for critical paths or suspicious extensions
        for change in changes:
            path = change.get("Path", "")
            
            # check for critical system paths
            if any(path.startswith(crit) for crit in sandbox_config.CRITICAL_PATHS):
                self._add_points(
                    "FILESYSTEM",
                    sandbox_config.WEIGHTS["FS_CRITICAL_LOCATION"],
                    f"Modification in system directory: {path}"
                )
            
            # check for executable creation or suspicious extensions
            # (pathlib suffix logic manually)
            if "." in path:
                ext = "." + path.split(".")[-1]
                if ext in sandbox_config.SUSPICIOUS_EXTENSIONS:
                     self._add_points(
                        "FILESYSTEM",
                        sandbox_config.WEIGHTS["FS_SUSPICIOUS_EXT"],
                        f"Executable/Script created: {path}"
                    )


    def _analyze_execution_state(self):
        """Checks exit codes and timeouts."""
        # Check Timeout
        if self.raw_result.get("timed_out", False):
            self._add_points(
                "EXECUTION",
                sandbox_config.WEIGHTS["EXEC_TIMEOUT"],
                "Process timed out (Possible infinite loop or C2 beaconing)"
            )
        
        # Check Crash/Error Exit
        exit_code = self.raw_result.get("exit_code", 0)
        if exit_code != 0 and exit_code != 124: # 124 is timeout
            self._add_points(
                "EXECUTION",
                sandbox_config.WEIGHTS["EXEC_CRASH"],
                f"Process terminated with error code: {exit_code}"
            )


    def _analyze_logs_and_network(self):
        """
        Scans stdout/stderr for keywords and network indicators.
        In reality some PCAP tool had to be used, but we infer network from logs.
        """
        logs = self.raw_result.get("logs", "").lower()
        
        # Check for generic suspicious keywords
        for keyword in sandbox_config.SUSPICIOUS_KEYWORDS:
            if keyword in logs:
                # We determine context by checking if it looks like a network call
                category = "NETWORK" if keyword in ["socket", "connect", "requests"] else "EXECUTION"
                weight = sandbox_config.WEIGHTS["NET_CONNECTION_ATTEMPT"] if category == "NETWORK" else sandbox_config.WEIGHTS["LOG_KEYWORD"]
                
                self._add_points(
                    category,
                    weight,
                    f"Suspicious keyword found in logs: '{keyword}'"
                )