from flask import Flask, render_template, request, redirect, url_for, jsonify
import sys
import os
import logging

# Get the absolute path to the 'Upwind' root folder
current_dir = os.path.dirname(os.path.abspath(__file__))
root_dir = os.path.dirname(current_dir)

# Add task folders to sys.path so we can import them
sys.path.append(os.path.join(root_dir, 'task1_phishing'))
sys.path.append(os.path.join(root_dir, 'task2_sandbox'))
sys.path.append(os.path.join(root_dir, 'task3_sqli'))

from phishing_detector import PhishingDetector # type: ignore
from sandbox_service import SandboxService     # type: ignore
from auth_manager import auth_manager           # type: ignore
sandbox_service = SandboxService()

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

@app.route('/phishing/api', methods=['POST'])
def phishing_api():
    data = request.get_json(silent=True) or {}

    logger.info(f"[API] Received email for scanning. Length: {len(data)} chars")

    if not data or 'raw_content' not in data:
        return jsonify({"error": "No email content provided"}), 400

    detector = PhishingDetector(data['raw_content'])
    result = detector.analyze()
    
    # Return pure JSON for the Add-on to render
    return jsonify(result)

@app.route('/sandbox', methods=['GET', 'POST'])
def sandbox():
    result = None
    filename = ""

    if request.method == 'POST':
        # Check if file is present in request
        if 'file' not in request.files:
            return redirect(request.url)
            
        file = request.files['file']
        
        if file.filename == '':
            return redirect(request.url)

        if file:
            filename = file.filename
            logger.info(f"Received file for sandbox analysis: {filename}")
            
            # Read file bytes for the Docker driver
            file_content = file.read()
            
            # Run the scan. AJAX might be better for large files, but keeping it simple here.
            future = sandbox_service.scan_file_async(filename, file_content)
            result = future.result()

    return render_template('sandbox.html', result=result, filename=filename)

@app.route('/sqli', methods=['GET', 'POST'])
def sqli():
    vuln_result = None
    secure_result = None
    username_input = ""
    password_input = ""
    
    if request.method == 'POST':
        username_input = request.form.get('username', '')
        password_input = request.form.get('password', '')
        
        logger.info(f"Testing SQLi Payload: {username_input}")
        
        # Run against Vulnerable Backend
        vuln_result = auth_manager.login(
            username=username_input, 
            password=password_input, 
            mode="vulnerable"
        )
        
        # Run against Secure Backend
        secure_result = auth_manager.login(
            username=username_input, 
            password=password_input, 
            mode="secure"
        )
        
    return render_template(
        'sqli.html', 
        vuln_result=vuln_result, 
        secure_result=secure_result,
        username_input=username_input
    )


if __name__ == "__main__":
    logger.info(f"Starting Unified Security Dashboard...")
    logger.info(f"Loading modules from: task1_phishing, task2_sandbox, task3_sqli")
    app.run(debug=True, port=5000)