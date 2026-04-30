# PhishGuard — URL Threat Detection System

PhishGuard is a machine learning-based web application that analyzes URLs and predicts whether they are **legitimate or potentially phishing/malicious**. It focuses on URL structure and pattern-based feature extraction to provide fast, real-time security feedback.

---

## Overview

Phishing attacks often rely on deceptive URLs that appear legitimate at first glance. PhishGuard helps identify such threats by analyzing structural characteristics of URLs using a trained machine learning model.

The system extracts meaningful features from a given URL and classifies it as:
- ✅ Legitimate
- ⚠️ Phishing

Each prediction includes a confidence score and basic feature-level explanation to improve interpretability.

---

## How It Works

PhishGuard does not inspect website content. Instead, it uses **URL-based feature engineering**.

### Extracted Features:
- Length of URL
- Number of dots in domain
- Presence of IP address in URL
- Count of special characters
- Digit-to-character ratio
- Suspicious keyword patterns (e.g., login, verify, secure)

These features are passed into a trained ML model which outputs:
- Prediction label (Safe / Phishing)
- Confidence score (%)
- Feature-based indicators

---

## Tech Stack

**Frontend:**
- HTML
- CSS
- JavaScript

**Backend:**
- Python
- Flask

**Machine Learning:**
- scikit-learn
- pandas
- numpy

**Model Type:**
- Supervised classification model trained on URL feature dataset

---

**Example Results**

https://google.com                            Legitimate	        95%

http://paypal-secure-login.tk/verify           Phishing	          87%

http://192.168.1.1/login                       Phishing	          91%
	


**Limitations**

Only analyzes URL structure (not website content)
Performance depends on dataset quality
May misclassify highly obfuscated or new attack patterns
