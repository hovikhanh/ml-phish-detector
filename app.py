"""
Flask web application for phishing detection demo.
Provides a simple UI for URL input and displays prediction results.
"""

from flask import Flask, render_template, request, jsonify
import os
from predictor import PhishingPredictor
import requests
from bs4 import BeautifulSoup

app = Flask(__name__)

# Initialize predictor
try:
    predictor = PhishingPredictor()
    print("Predictor initialized successfully")
except FileNotFoundError:
    print("Model files not found. Please run train_model.py first.")
    predictor = None


@app.route('/')
def index():
    """Render the main page."""
    return render_template('index.html')


@app.route('/predict', methods=['POST'])
def predict():
    """
    Predict whether a URL is phishing or legitimate.
    
    Expects JSON input:
        {
            "url": "https://example.com",
            "fetch_html": true/false (optional)
        }
    
    Returns JSON result with prediction.
    """
    if predictor is None:
        return jsonify({
            'error': 'Model not loaded. Please train the model first.'
        }), 500
    
    data = request.get_json()
    
    if not data or 'url' not in data:
        return jsonify({
            'error': 'URL is required'
        }), 400
    
    url = data['url']
    fetch_html = data.get('fetch_html', False)
    
    # Validate URL
    if not url.startswith('http://') and not url.startswith('https://'):
        url = 'http://' + url
    
    html_content = None
    
    # Optionally fetch HTML content
    # Note: SSRF risk is acceptable here as this is a security analysis tool
    # that needs to fetch potentially malicious URLs. In production, consider:
    # - Implementing URL whitelisting/blacklisting
    # - Using a sandboxed environment for fetching
    # - Rate limiting and request throttling
    # - Blocking private IP ranges (127.0.0.1, 10.x.x.x, 192.168.x.x)
    if fetch_html:
        try:
            # Basic SSRF protection: block private IP ranges
            from urllib.parse import urlparse
            parsed = urlparse(url)
            hostname = parsed.hostname or ''
            
            # Block localhost and private IPs
            private_patterns = ['127.', '10.', '192.168.', '169.254.', '172.16.', '172.17.', 
                              '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.',
                              '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                              '172.30.', '172.31.', 'localhost']
            
            if any(hostname.startswith(pattern) for pattern in private_patterns):
                return jsonify({
                    'error': 'Cannot fetch HTML from private IP addresses'
                }), 400
            
            response = requests.get(
                url, 
                timeout=5, 
                headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                },
                verify=True,
                allow_redirects=False
            )
            if response.status_code == 200:
                html_content = response.text
        except Exception as e:
            print(f"Failed to fetch HTML: {e}")
            # Continue with prediction using only URL features
    
    try:
        # Make prediction
        result = predictor.predict(url, html_content)
        return jsonify(result)
    
    except Exception as e:
        return jsonify({
            'error': f'Prediction failed: {str(e)}'
        }), 500


@app.route('/health')
def health():
    """Health check endpoint."""
    return jsonify({
        'status': 'healthy',
        'model_loaded': predictor is not None
    })


if __name__ == '__main__':
    # Check if model exists
    if not os.path.exists('model.pkl'):
        print("\n" + "="*80)
        print("WARNING: Model file not found!")
        print("Please run 'python train_model.py' to train and save the model first.")
        print("="*80 + "\n")
    
    # Get configuration from environment variables
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    host = os.environ.get('FLASK_HOST', '127.0.0.1')
    port = int(os.environ.get('FLASK_PORT', '5000'))
    
    # Run the Flask app
    app.run(debug=debug_mode, host=host, port=port)
