"""
Simple model training for phishing detection.
Creates a basic Random Forest classifier with synthetic data for demonstration.
"""

import numpy as np
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler


def create_synthetic_training_data():
    """
    Create synthetic training data for demonstration purposes.
    In a real application, this would use actual phishing/legitimate datasets.
    
    Note: The dataset size is intentionally small (200 samples) for demo purposes.
    Production models should use thousands of samples from real-world datasets.
    
    Returns:
        tuple: (X_train, y_train) - features and labels
    """
    np.random.seed(42)
    
    # Create synthetic legitimate URLs (label 0)
    num_legitimate = 100
    legitimate_features = []
    
    for _ in range(num_legitimate):
        features = {
            'url_length': np.random.randint(20, 60),
            'num_dots': np.random.randint(1, 3),
            'num_hyphens': np.random.randint(0, 2),
            'num_underscores': np.random.randint(0, 1),
            'num_slashes': np.random.randint(2, 5),
            'num_questionmarks': np.random.randint(0, 2),
            'num_equals': np.random.randint(0, 2),
            'num_ats': 0,
            'num_ampersands': np.random.randint(0, 2),
            'num_percent': np.random.randint(0, 1),
            'has_https': 1,
            'has_http': 0,
            'domain_length': np.random.randint(10, 25),
            'subdomain_length': np.random.randint(0, 10),
            'has_subdomain': np.random.randint(0, 2),
            'path_length': np.random.randint(0, 20),
            'query_length': np.random.randint(0, 30),
            'has_ip': 0,
            'has_suspicious_keywords': 0,
            'is_shortened': 0,
            'num_forms': np.random.randint(0, 3),
            'num_input_fields': np.random.randint(0, 5),
            'num_external_links': np.random.randint(5, 20),
            'num_internal_links': np.random.randint(10, 30),
            'has_password_field': np.random.randint(0, 2),
            'num_images': np.random.randint(5, 30),
            'num_scripts': np.random.randint(2, 10),
        }
        legitimate_features.append(list(features.values()))
    
    # Create synthetic phishing URLs (label 1)
    num_phishing = 100
    phishing_features = []
    
    for _ in range(num_phishing):
        features = {
            'url_length': np.random.randint(40, 120),
            'num_dots': np.random.randint(3, 8),
            'num_hyphens': np.random.randint(2, 6),
            'num_underscores': np.random.randint(1, 4),
            'num_slashes': np.random.randint(3, 8),
            'num_questionmarks': np.random.randint(1, 4),
            'num_equals': np.random.randint(1, 5),
            'num_ats': np.random.randint(0, 2),
            'num_ampersands': np.random.randint(1, 4),
            'num_percent': np.random.randint(1, 4),
            'has_https': np.random.randint(0, 2),
            'has_http': 1,
            'domain_length': np.random.randint(25, 50),
            'subdomain_length': np.random.randint(10, 30),
            'has_subdomain': 1,
            'path_length': np.random.randint(20, 50),
            'query_length': np.random.randint(30, 80),
            'has_ip': np.random.randint(0, 2),
            'has_suspicious_keywords': 1,
            'is_shortened': np.random.randint(0, 2),
            'num_forms': np.random.randint(1, 5),
            'num_input_fields': np.random.randint(3, 10),
            'num_external_links': np.random.randint(1, 10),
            'num_internal_links': np.random.randint(0, 5),
            'has_password_field': 1,
            'num_images': np.random.randint(0, 10),
            'num_scripts': np.random.randint(0, 5),
        }
        phishing_features.append(list(features.values()))
    
    # Combine data
    X = np.array(legitimate_features + phishing_features)
    y = np.array([0] * num_legitimate + [1] * num_phishing)
    
    return X, y


def train_model():
    """
    Train a Random Forest classifier for phishing detection.
    
    Returns:
        tuple: (model, scaler) - trained model and feature scaler
    """
    print("Creating synthetic training data...")
    X_train, y_train = create_synthetic_training_data()
    
    print("Training model...")
    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    # Train Random Forest
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=10,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train_scaled, y_train)
    
    # Calculate training accuracy
    train_accuracy = model.score(X_train_scaled, y_train)
    print(f"Training accuracy: {train_accuracy:.2%}")
    
    return model, scaler


def save_model(model, scaler, model_path='model.pkl', scaler_path='scaler.pkl'):
    """
    Save trained model and scaler to disk.
    
    Args:
        model: Trained classifier
        scaler: Fitted scaler
        model_path (str): Path to save model
        scaler_path (str): Path to save scaler
    """
    with open(model_path, 'wb') as f:
        pickle.dump(model, f)
    print(f"Model saved to {model_path}")
    
    with open(scaler_path, 'wb') as f:
        pickle.dump(scaler, f)
    print(f"Scaler saved to {scaler_path}")


if __name__ == '__main__':
    # Train and save model
    model, scaler = train_model()
    save_model(model, scaler)
