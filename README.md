# ML Phishing Detector 🔒

A lightweight phishing detection tool that analyzes URL patterns and HTML structure to identify malicious websites using Machine Learning.

## Demo Screenshots

### Main Interface
![Phishing Detector UI](https://github.com/user-attachments/assets/d6243831-508c-44a0-9d21-8e62a683868a)

### Legitimate URL Detection
![Legitimate Result](https://github.com/user-attachments/assets/81e18794-8231-4ae1-9617-98c386d8dd7a)

### Phishing URL Detection
![Phishing Result](https://github.com/user-attachments/assets/3ccc133d-bb50-4925-a91d-8ca6186aa690)

## Features

- **URL Analysis**: Examines URL patterns, length, special characters, and suspicious keywords
- **Domain Intelligence**: Analyzes domain structure, subdomains, protocols, and IP addresses
- **HTML Content Analysis**: Inspects forms, input fields, links, scripts, and other HTML elements
- **Machine Learning**: Uses Random Forest classifier trained to detect phishing patterns
- **Web Interface**: Clean, responsive UI for easy URL testing
- **Real-time Predictions**: Instant analysis with confidence scores
- **Feature Visualization**: View all extracted features used for prediction

## Quick Start

### Installation

1. Clone the repository:
```bash
git clone https://github.com/hovikhanh/ml-phish-detector.git
cd ml-phish-detector
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Train the model (first time only):
```bash
python train_model.py
```

4. Run the web application:
```bash
python app.py
```

5. Open your browser and navigate to:
```
http://localhost:5000
```

## Usage

### Web Interface

1. Enter a URL in the input field
2. Optionally enable "Fetch and analyze HTML content" for deeper analysis
3. Click "Analyze" to get results
4. View prediction, confidence score, and extracted features

### Programmatic Usage

```python
from predictor import PhishingPredictor

# Initialize predictor
predictor = PhishingPredictor()

# Analyze a URL
result = predictor.predict('https://example.com')

print(f"Prediction: {result['prediction']}")
print(f"Confidence: {result['confidence']:.2%}")
print(f"Phishing Probability: {result['phishing_probability']:.2%}")
```

## Technical Details

### Feature Extraction

The system extracts 27 features from URLs and HTML content:

**URL Features:**
- Length metrics (URL, domain, subdomain, path, query)
- Special character counts (dots, hyphens, slashes, etc.)
- Protocol analysis (HTTP vs HTTPS)
- Suspicious keyword detection
- IP address detection
- URL shortener detection

**HTML Features:**
- Form count
- Input field count
- Password field presence
- External vs internal link ratio
- Image count
- Script count

### Machine Learning Model

- **Algorithm**: Random Forest Classifier
- **Training**: Synthetic data generation with realistic phishing/legitimate patterns
- **Features**: 27 extracted features
- **Preprocessing**: Standard scaling for feature normalization
- **Output**: Binary classification (Phishing/Legitimate) with probability scores

## Project Structure

```
ml-phish-detector/
├── app.py                 # Flask web application
├── features.py            # Feature extraction module
├── predictor.py           # ML prediction logic
├── train_model.py         # Model training script
├── requirements.txt       # Python dependencies
├── model.pkl             # Trained model (generated)
├── scaler.pkl            # Feature scaler (generated)
├── templates/
│   └── index.html        # Web UI template
└── static/
    ├── css/
    │   └── style.css     # Styling
    └── js/
        └── script.js     # Frontend logic
```

## API Endpoints

### POST /predict
Analyzes a URL and returns prediction results.

**Request:**
```json
{
  "url": "https://example.com",
  "fetch_html": true
}
```

**Response:**
```json
{
  "url": "https://example.com",
  "prediction": "Legitimate",
  "is_phishing": false,
  "confidence": 0.90,
  "phishing_probability": 0.10,
  "legitimate_probability": 0.90,
  "features": { ... }
}
```

### GET /health
Health check endpoint.

**Response:**
```json
{
  "status": "healthy",
  "model_loaded": true
}
```

## Dependencies

- Flask: Web framework
- scikit-learn: Machine learning library
- NumPy: Numerical computations
- BeautifulSoup4: HTML parsing
- requests: HTTP client
- tldextract: Domain parsing

## Disclaimer

⚠️ **Important**: This is a demonstration project using a model trained on synthetic data. For production use, the model should be trained on real-world phishing datasets such as:

- PhishTank database
- OpenPhish feeds
- Anti-Phishing Working Group (APWG) datasets

The current model provides a proof-of-concept for the detection approach and feature engineering.

## Future Enhancements

- [ ] Train on real-world phishing datasets
- [ ] Add WHOIS data analysis
- [ ] Implement SSL certificate verification
- [ ] Add URL reputation checking (VirusTotal, Google Safe Browsing)
- [ ] Support batch URL analysis
- [ ] Add API authentication
- [ ] Implement model versioning and A/B testing
- [ ] Add more advanced ML models (Deep Learning, ensemble methods)

## License

MIT License - feel free to use this project for learning and development purposes.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
