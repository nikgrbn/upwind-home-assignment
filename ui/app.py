from flask import Flask, render_template, request
import sys
import os
import logging

# Get the absolute path to the 'Upwind' root folder
current_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(current_dir)
sys.path.append(os.path.join(root_dir, 'task1_phishing')) # Add 'task1_phishing' to sys.path
from phishing_detector import PhishingDetector # type: ignore

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/phishing', methods=['GET', 'POST'])
def phishing():
    result = None
    email_text = ""
    
    if request.method == 'POST':
        email_text = request.form.get('email_text', '')
        logger.info(f"Received email for scanning. Length: {len(email_text)} chars")
        if email_text:
            detector = PhishingDetector(email_text)
            result = detector.analyze()
        
    return render_template('phishing.html', result=result, email_text=email_text)


if __name__ == "__main__":
    logger.info(f"Starting Unified Security Dashboard...")
    logger.info(f"Loading modules from: task1_phishing, task2_sandbox, task3_sqli")
    app.run(debug=True, port=5000)