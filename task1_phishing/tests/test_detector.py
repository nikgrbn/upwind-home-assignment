import unittest
import os
import sys
import logging

# Add parent directory to path to import the main logic
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from phishing_detector import PhishingDetector

# Configure logging to show only critical errors during testing
logging.basicConfig(level=logging.CRITICAL)

class TestPhishingDetector(unittest.TestCase):
    
    def test_all_samples_dynamically(self):
        """
        Scans 'samples' folder.
        - good_*.txt -> Must be SAFE
        - bad_*.txt  -> Must be PHISHING
        """
        samples_dir = os.path.join(os.path.dirname(__file__), 'samples')
        
        if not os.path.exists(samples_dir):
            self.fail(f"Samples directory not found at: {samples_dir}")

        files = [f for f in os.listdir(samples_dir) if f.endswith('.txt')]
        
        # Sort files so output is consistent
        for filename in sorted(files):
            with self.subTest(filename=filename):
                filepath = os.path.join(samples_dir, filename)
                
                with open(filepath, 'r', encoding='utf-8') as f:
                    content = f.read()

                detector = PhishingDetector(content)
                result = detector.analyze()
                
                score = result['score']
                is_phishing = result['is_phishing']
                
                # Determine expectation
                if filename.startswith("bad_"):
                    self.assertTrue(
                        is_phishing, 
                        f"Missed Phishing: {filename} (Score: {score}). Expected >= 40."
                    )
                elif filename.startswith("good_"):
                    self.assertFalse(
                        is_phishing, 
                        f"False Positive: {filename} (Score: {score}). Expected < 40."
                    )

if __name__ == '__main__':
    # Verbosity 2 gives you the detailed "test_name ... OK" output you want
    unittest.main(verbosity=2)