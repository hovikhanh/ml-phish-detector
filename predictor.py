"""
Predictor module for phishing detection.
Loads the trained model and makes predictions on URLs.
"""

import pickle
import os
import numpy as np
from features import FeatureExtractor


class PhishingPredictor:
    """Phishing detection predictor using trained ML model."""
    
    def __init__(self, model_path='model.pkl', scaler_path='scaler.pkl'):
        """
        Initialize predictor with trained model and scaler.
        
        Args:
            model_path (str): Path to trained model file
            scaler_path (str): Path to scaler file
        """
        self.model_path = model_path
        self.scaler_path = scaler_path
        self.model = None
        self.scaler = None
        self.feature_extractor = FeatureExtractor()
        
        # Feature names in the correct order
        self.feature_names = [
            'url_length', 'num_dots', 'num_hyphens', 'num_underscores', 
            'num_slashes', 'num_questionmarks', 'num_equals', 'num_ats',
            'num_ampersands', 'num_percent', 'has_https', 'has_http',
            'domain_length', 'subdomain_length', 'has_subdomain',
            'path_length', 'query_length', 'has_ip', 'has_suspicious_keywords',
            'is_shortened', 'num_forms', 'num_input_fields', 'num_external_links',
            'num_internal_links', 'has_password_field', 'num_images', 'num_scripts'
        ]
        
        self.load_model()
    
    def load_model(self):
        """Load the trained model and scaler from disk."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(f"Model file not found: {self.model_path}")
        
        if not os.path.exists(self.scaler_path):
            raise FileNotFoundError(f"Scaler file not found: {self.scaler_path}")
        
        with open(self.model_path, 'rb') as f:
            self.model = pickle.load(f)
        
        with open(self.scaler_path, 'rb') as f:
            self.scaler = pickle.load(f)
        
        print("Model and scaler loaded successfully")
    
    def predict(self, url, html_content=None):
        """
        Predict whether a URL is phishing or legitimate.
        
        Args:
            url (str): The URL to analyze
            html_content (str, optional): HTML content of the page
            
        Returns:
            dict: Prediction results with label, probability, and features
        """
        # Extract features
        features = self.feature_extractor.extract_all_features(url, html_content)
        
        # Convert features to array in correct order
        feature_vector = np.array([features[name] for name in self.feature_names]).reshape(1, -1)
        
        # Scale features
        feature_vector_scaled = self.scaler.transform(feature_vector)
        
        # Make prediction
        prediction = self.model.predict(feature_vector_scaled)[0]
        probabilities = self.model.predict_proba(feature_vector_scaled)[0]
        
        # Prepare result
        result = {
            'url': url,
            'prediction': 'Phishing' if prediction == 1 else 'Legitimate',
            'is_phishing': bool(prediction == 1),
            'confidence': float(max(probabilities)),
            'phishing_probability': float(probabilities[1]),
            'legitimate_probability': float(probabilities[0]),
            'features': features
        }
        
        return result
    
    def predict_batch(self, urls):
        """
        Predict multiple URLs at once.
        
        Args:
            urls (list): List of URLs to analyze
            
        Returns:
            list: List of prediction results
        """
        results = []
        for url in urls:
            try:
                result = self.predict(url)
                results.append(result)
            except Exception as e:
                results.append({
                    'url': url,
                    'error': str(e),
                    'prediction': 'Error'
                })
        
        return results


if __name__ == '__main__':
    # Test the predictor
    predictor = PhishingPredictor()
    
    # Test URLs
    test_urls = [
        'https://www.google.com',
        'http://verify-account-login-update.suspicious-domain.com/secure/update.php?id=12345',
        'https://github.com',
        'http://192.168.1.1/login.php?user=admin&pass=123'
    ]
    
    print("\nTesting predictor with sample URLs:\n")
    for url in test_urls:
        result = predictor.predict(url)
        print(f"URL: {result['url']}")
        print(f"Prediction: {result['prediction']}")
        print(f"Confidence: {result['confidence']:.2%}")
        print(f"Phishing Probability: {result['phishing_probability']:.2%}")
        print("-" * 80)
