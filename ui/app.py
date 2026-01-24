from flask import Flask, render_template, request
import sys
import os


# Get the absolute path to the 'Upwind' root folder
current_dir = os.path.dirname(os.path.abspath(__file__))  # .../Upwind/ui
root_dir = os.path.dirname(current_dir)                   # .../Upwind
# Add 'task1_phishing' to sys.path
sys.path.append(os.path.join(root_dir, 'task1_phishing'))
from phishing_detector import PhishingDetector # type: ignore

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
        if email_text:
            detector = PhishingDetector(email_text)
            result = detector.analyze()
        
    return render_template('phishing.html', result=result, email_text=email_text)