// Main script for phishing detector demo
document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('phishing-form');
    const urlInput = document.getElementById('url-input');
    const analyzeBtn = document.getElementById('analyze-btn');
    const fetchHtmlCheckbox = document.getElementById('fetch-html');
    const resultsSection = document.getElementById('results-section');
    const errorSection = document.getElementById('error-section');
    
    form.addEventListener('submit', async function(e) {
        e.preventDefault();
        
        const url = urlInput.value.trim();
        if (!url) {
            showError('Please enter a URL');
            return;
        }
        
        // Show loading state
        setLoading(true);
        hideResults();
        hideError();
        
        try {
            // Make prediction request
            const response = await fetch('/predict', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    url: url,
                    fetch_html: fetchHtmlCheckbox.checked
                })
            });
            
            const data = await response.json();
            
            if (response.ok) {
                displayResults(data);
            } else {
                showError(data.error || 'An error occurred during analysis');
            }
            
        } catch (error) {
            showError('Failed to connect to the server: ' + error.message);
        } finally {
            setLoading(false);
        }
    });
    
    function setLoading(loading) {
        analyzeBtn.disabled = loading;
        const btnText = analyzeBtn.querySelector('.btn-text');
        const btnLoading = analyzeBtn.querySelector('.btn-loading');
        
        if (loading) {
            btnText.style.display = 'none';
            btnLoading.style.display = 'inline';
        } else {
            btnText.style.display = 'inline';
            btnLoading.style.display = 'none';
        }
    }
    
    function displayResults(data) {
        // Hide error section
        errorSection.style.display = 'none';
        
        // Update URL
        document.getElementById('analyzed-url').textContent = data.url;
        
        // Update badge
        const badge = document.getElementById('result-badge');
        badge.textContent = data.prediction;
        badge.className = 'result-badge ' + (data.is_phishing ? 'phishing' : 'legitimate');
        
        // Update confidence bar
        const phishingProb = data.phishing_probability * 100;
        const confidenceFill = document.getElementById('confidence-fill');
        confidenceFill.style.width = phishingProb + '%';
        
        // Update confidence text
        document.getElementById('confidence-text').textContent = 
            `${data.confidence * 100}% Confidence`;
        
        // Update probabilities
        document.getElementById('legitimate-prob').textContent = 
            (data.legitimate_probability * 100).toFixed(1) + '%';
        document.getElementById('phishing-prob').textContent = 
            (data.phishing_probability * 100).toFixed(1) + '%';
        
        // Display features
        displayFeatures(data.features);
        
        // Show results
        resultsSection.style.display = 'block';
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    
    function displayFeatures(features) {
        const featuresList = document.getElementById('features-list');
        featuresList.innerHTML = '';
        
        // Convert feature names to readable format
        const featureNames = {
            'url_length': 'URL Length',
            'num_dots': 'Number of Dots',
            'num_hyphens': 'Number of Hyphens',
            'num_underscores': 'Number of Underscores',
            'num_slashes': 'Number of Slashes',
            'num_questionmarks': 'Number of Question Marks',
            'num_equals': 'Number of Equals Signs',
            'num_ats': 'Number of @ Signs',
            'num_ampersands': 'Number of Ampersands',
            'num_percent': 'Number of % Signs',
            'has_https': 'Has HTTPS',
            'has_http': 'Has HTTP',
            'domain_length': 'Domain Length',
            'subdomain_length': 'Subdomain Length',
            'has_subdomain': 'Has Subdomain',
            'path_length': 'Path Length',
            'query_length': 'Query Length',
            'has_ip': 'Has IP Address',
            'has_suspicious_keywords': 'Has Suspicious Keywords',
            'is_shortened': 'Is Shortened URL',
            'num_forms': 'Number of Forms',
            'num_input_fields': 'Number of Input Fields',
            'num_external_links': 'Number of External Links',
            'num_internal_links': 'Number of Internal Links',
            'has_password_field': 'Has Password Field',
            'num_images': 'Number of Images',
            'num_scripts': 'Number of Scripts'
        };
        
        for (const [key, value] of Object.entries(features)) {
            const featureItem = document.createElement('div');
            featureItem.className = 'feature-item';
            
            const name = featureNames[key] || key;
            const displayValue = typeof value === 'boolean' ? (value ? 'Yes' : 'No') : value;
            
            const nameSpan = document.createElement('span');
            nameSpan.className = 'feature-name';
            nameSpan.textContent = name + ': ';
            
            const valueText = document.createTextNode(displayValue);
            
            featureItem.appendChild(nameSpan);
            featureItem.appendChild(valueText);
            
            featuresList.appendChild(featureItem);
        }
    }
    
    function showError(message) {
        document.getElementById('error-message').textContent = message;
        errorSection.style.display = 'block';
        resultsSection.style.display = 'none';
        errorSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    
    function hideError() {
        errorSection.style.display = 'none';
    }
    
    function hideResults() {
        resultsSection.style.display = 'none';
    }
    
    // Add some example URLs for testing
    const examples = [
        'https://www.google.com',
        'http://verify-account-update.suspicious-domain.com/login.php',
        'https://github.com'
    ];
    
    // Add a subtle placeholder rotation
    let exampleIndex = 0;
    urlInput.placeholder = examples[0];
    
    setInterval(() => {
        exampleIndex = (exampleIndex + 1) % examples.length;
        urlInput.placeholder = examples[exampleIndex];
    }, 3000);
});
