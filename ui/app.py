from flask import Flask, render_template, request
import sys
import os

from task1_phishing.phishing_detector import PhishingDetector 

app = Flask(__name__)

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/phishing', methods=['GET', 'POST'])
def phishing():
    result = None
    if request.method == 'POST':
        email_text = request.form.get('email_text', '')
        
        detector = PhishingDetector(email_text)
        result = detector.analyze()
        
    return render_template('phishing.html', result=result)