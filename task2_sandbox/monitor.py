# takes the raw output from docker_driver and converts it into the "Report" required by the assignment.
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class SandboxMonitor:
    """
    Analyzes raw execution data from the DockerSandbox to produce 
    a meaningful security report.
    """
    
    FS_MAP = {0: "MODIFIED", 1: "CREATED", 2: "DELETED"}

    @staticmethod
    def analyze(raw_result: Dict[str, Any]) -> Dict[str, Any]:
        """
        Input: Raw dict from DockerSandbox.execute_file()
        Output: Cleaned summary dictionary for the report
        """
        logger.info("Analyzing sandbox execution results...")

        # 1. Parse Filesystem Changes
        fs_activity = []
        raw_changes = raw_result.get("fs_changes", [])
        
        if raw_changes:
            for change in raw_changes:
                path = change.get("Path", "")
                kind = change.get("Kind")
                
                # Filter out noise (e.g., python cache)
                if "__pycache__" in path or ".pyc" in path:
                    continue
                    
                fs_activity.append({
                    "action": SandboxMonitor.FS_MAP.get(kind, "UNKNOWN"),
                    "path": path
                })

        # 2. Analyze Logs for pattern matching (Basic heuristics)
        logs = raw_result.get("logs", "")
        suspicious_keywords = ["error", "exception", "socket", "connect", "http"]
        alerts = [
            f"Keyword found: '{kw}'" for kw in suspicious_keywords 
            if kw in logs.lower()
        ]

        # 3. Compile Final Assessment
        analysis_report = {
            "verdict": "Malicious" if fs_activity or alerts else "Benign",
            "exit_code": raw_result.get("exit_code"),
            "timed_out": raw_result.get("timed_out"),
            "filesystem_activity": fs_activity,
            "detected_alerts": alerts,
            "raw_logs": logs.strip()
        }
        
        return analysis_report