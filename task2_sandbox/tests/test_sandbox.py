import unittest
import os
import sys
import logging

# Add parent directory to path so we can import 'task2_sandbox'
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from sandbox_service import SandboxService
import sandbox_config as sandbox_config

logging.basicConfig(level=logging.CRITICAL)

class TestSandboxIntegration(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        """Initialize the service once for all tests."""
        cls.service = SandboxService()

    def test_all_samples_dynamically(self):
        """
        Scans 'tests/samples' folder.
        - good_*.py -> BENIGN
        - bad_*.py  -> MALICIOUS
        """
        samples_dir = os.path.join(os.path.dirname(__file__), 'samples')
        if not os.path.exists(samples_dir):
            self.fail(f"Samples directory not found at: {samples_dir}")
        files = [f for f in os.listdir(samples_dir) if f.endswith('.py')]
        
        # For each sample file
        for filename in sorted(files):
            with self.subTest(filename=filename):
                filepath = os.path.join(samples_dir, filename)
                
                # Read the file bytes
                with open(filepath, 'rb') as f:
                    content = f.read()

                # Run Analysis
                future = self.service.scan_file_async(filename, content)
                result = future.result() # Wait for completion
                
                score = result['score']
                verdict = result['verdict']
                
                # Verify Expectations
                if filename.startswith("bad_"):
                    self.assertTrue(
                        result['is_malicious'],
                        f"Missed Malware: {filename} (Score: {score}). Verdict: {verdict}"
                    )
                    # Check score exceeds threshold
                    self.assertGreater(score, sandbox_config.THRESHOLD, "Score did not exceed threshold")

                elif filename.startswith("good_"):
                    self.assertFalse(
                        result['is_malicious'],
                        f"False Positive: {filename} (Score: {score}). Verdict: {verdict}"
                    )

if __name__ == '__main__':
    unittest.main()