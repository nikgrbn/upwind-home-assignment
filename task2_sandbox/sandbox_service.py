import logging
import concurrent.futures
from typing import Dict, Any, Optional

from docker_driver import DockerSandbox
from monitor import SandboxMonitor

logger = logging.getLogger(__name__)

class SandboxService:
    def __init__(self, max_workers: int = 4):
        # Create a thread pool
        self.executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers)


    def scan_file_async(self, filename: str, content: bytes):
        """Non-blocking call that returns a Future object."""
        logger.info(f"Queueing analysis for: {filename}")
        return self.executor.submit(self._run_analysis_pipeline,
                                     filename, content)


    def _run_analysis_pipeline(self, filename: str, 
                               content: bytes) -> Dict[str, Any]:
        """
        Worker thread logic:
        Start Docker -> Execute Malware -> Analyze Results
        """
        logger.info(f"Starting analysis thread for {filename}")
        
        try:
            with DockerSandbox() as sandbox:
                # Execute the file
                logger.info("Container started. Executing script...")
                raw_data = sandbox.execute_file(content, filename)
                
            # Analyze
            monitor = SandboxMonitor(raw_data)
            analysis_result = monitor.analyze()
            
            # Tag with filename for UI convenience
            analysis_result["filename"] = filename
            return analysis_result

        except Exception as e:
            logger.error(f"Scan failed: {e}")
            return {"error": str(e), "filename": filename, "verdict": "ERROR"}