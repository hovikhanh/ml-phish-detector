"""
Feature extraction module for phishing detection.
Extracts features from URLs and HTML content.
"""

import re
from urllib.parse import urlparse
import tldextract
from bs4 import BeautifulSoup


class FeatureExtractor:
    """Extract features from URLs and HTML content for phishing detection."""
    
    @staticmethod
    def extract_url_features(url):
        """
        Extract features from a URL.
        
        Args:
            url (str): The URL to analyze
            
        Returns:
            dict: Dictionary of extracted features
        """
        features = {}
        
        # Basic URL properties
        features['url_length'] = len(url)
        features['num_dots'] = url.count('.')
        features['num_hyphens'] = url.count('-')
        features['num_underscores'] = url.count('_')
        features['num_slashes'] = url.count('/')
        features['num_questionmarks'] = url.count('?')
        features['num_equals'] = url.count('=')
        features['num_ats'] = url.count('@')
        features['num_ampersands'] = url.count('&')
        features['num_percent'] = url.count('%')
        
        # Parse URL
        parsed = urlparse(url)
        
        # Protocol features
        features['has_https'] = 1 if parsed.scheme == 'https' else 0
        features['has_http'] = 1 if parsed.scheme == 'http' else 0
        
        # Domain features
        domain = parsed.netloc
        features['domain_length'] = len(domain)
        
        # Extract TLD info
        extracted = tldextract.extract(url)
        features['subdomain_length'] = len(extracted.subdomain)
        features['has_subdomain'] = 1 if extracted.subdomain else 0
        
        # Path features
        features['path_length'] = len(parsed.path)
        
        # Query features
        features['query_length'] = len(parsed.query)
        
        # Check for IP address in URL
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        features['has_ip'] = 1 if re.search(ip_pattern, domain) else 0
        
        # Check for suspicious keywords
        # Note: In production, this should be more sophisticated and check for
        # keywords in context (e.g., in subdomains with typos, not in main domains)
        suspicious_keywords = ['login', 'verify', 'account', 'update', 'secure', 'banking', 'confirm']
        features['has_suspicious_keywords'] = 1 if any(keyword in url.lower() for keyword in suspicious_keywords) else 0
        
        # Check for shortened URL patterns
        shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly']
        features['is_shortened'] = 1 if any(shortener in domain.lower() for shortener in shorteners) else 0
        
        return features
    
    @staticmethod
    def extract_html_features(html_content):
        """
        Extract features from HTML content.
        
        Args:
            html_content (str): The HTML content to analyze
            
        Returns:
            dict: Dictionary of extracted features
        """
        features = {}
        
        if not html_content:
            # Return default features if no HTML
            features['num_forms'] = 0
            features['num_input_fields'] = 0
            features['num_external_links'] = 0
            features['num_internal_links'] = 0
            features['has_password_field'] = 0
            features['num_images'] = 0
            features['num_scripts'] = 0
            return features
        
        soup = BeautifulSoup(html_content, 'html.parser')
        
        # Form features
        forms = soup.find_all('form')
        features['num_forms'] = len(forms)
        
        # Input field features
        inputs = soup.find_all('input')
        features['num_input_fields'] = len(inputs)
        
        # Check for password fields
        password_fields = [inp for inp in inputs if inp.get('type') == 'password']
        features['has_password_field'] = 1 if password_fields else 0
        
        # Link features
        links = soup.find_all('a', href=True)
        external_links = 0
        internal_links = 0
        
        for link in links:
            href = link['href']
            if href.startswith('http://') or href.startswith('https://'):
                external_links += 1
            else:
                internal_links += 1
        
        features['num_external_links'] = external_links
        features['num_internal_links'] = internal_links
        
        # Media features
        features['num_images'] = len(soup.find_all('img'))
        features['num_scripts'] = len(soup.find_all('script'))
        
        return features
    
    @staticmethod
    def extract_all_features(url, html_content=None):
        """
        Extract all features from URL and optional HTML content.
        
        Args:
            url (str): The URL to analyze
            html_content (str, optional): The HTML content to analyze
            
        Returns:
            dict: Dictionary of all extracted features
        """
        features = {}
        
        # Extract URL features
        url_features = FeatureExtractor.extract_url_features(url)
        features.update(url_features)
        
        # Extract HTML features if provided
        if html_content:
            html_features = FeatureExtractor.extract_html_features(html_content)
            features.update(html_features)
        else:
            # Add default HTML features
            html_features = FeatureExtractor.extract_html_features(None)
            features.update(html_features)
        
        return features
