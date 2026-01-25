import logging
import json
import os
from docker_driver import DockerSandbox
from monitor import SandboxMonitor

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def run_test(filename, file_path):
    print(f"\n{'='*60}")
    print(f"TESTING: {filename}")
    print(f"{'='*60}")
    
    # 1. Load the script content
    try:
        with open(file_path, "r") as f:
            content = f.read()
    except FileNotFoundError:
        logger.error(f"Could not find {file_path}")
        return

    # 2. Execute in Sandbox
    try:
        with DockerSandbox() as sandbox:
            logger.info(f"Container started. Executing {filename}...")
            
            raw_result = sandbox.execute_file(content, filename)
            
            # 3. Analyze Results
            monitor = SandboxMonitor(raw_result)
            report = monitor.analyze()
            
            # 4. Print Summary
            print("\n--- ANALYSIS REPORT ---")
            print(f"Verdict:   {report['verdict'].upper()}")
            print(f"Score:     {report['score']} / 60")
            print(f"Indicators:")
            for ind in report['indicators']:
                print(f"  - {ind}")
            
            print("\n(Raw Logs snippet):")
            print(raw_result['logs'][:200] + "..." if len(raw_result['logs']) > 200 else raw_result['logs'])

    except Exception as e:
        logger.error(f"Test failed: {e}")

if __name__ == "__main__":
    # Define paths to your samples
    base_path = "task2_sandbox/malware_samples"
    
    # Run Benign Test
    run_test("benign_logger.py", os.path.join(base_path, "benign_logger.py"))
    
    # Run Malicious Test
    run_test("ransomware_sim.py", os.path.join(base_path, "ransomware_sim.py"))