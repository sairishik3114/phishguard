# PhishGuard — ML-Powered Phishing URL Detector

A machine learning web application that detects phishing URLs in real time by analysing structural features of the URL itself — no need to visit the site.

**Live demo:** *(add your Render URL here after deployment)*

---

## What It Does

Users paste any URL into the interface and receive:
- A **Phishing / Legitimate** verdict
- A **confidence percentage** from the ML model
- A list of **specific threat indicators** that triggered the flag (e.g. suspicious keywords, IP address usage, suspicious TLD)
- Raw feature stats (URL length, dot count, digit ratio)

---

## How It Works

Traditional phishing detection relies on blocklists — a URL must be reported before it's flagged. This tool is **proactive**: it analyses the structure of the URL using 15 hand-crafted features and a trained Random Forest classifier, meaning it can detect **zero-day phishing URLs** that have never been seen before.

### Feature Set

| Feature | Description |
|---|---|
| `url_length` | Long URLs are common in phishing |
| `has_ip_address` | Legitimate sites use domain names, not raw IPs |
| `has_at_symbol` | `@` causes browsers to ignore everything before it |
| `has_prefix_suffix` | Hyphens in domains (e.g. `paypal-secure.com`) |
| `num_dots` | Excessive dots indicate subdomain abuse |
| `has_suspicious_keywords` | login, verify, secure, confirm, etc. |
| `digit_ratio` | High ratio of digits in URL |
| `special_char_count` | Excessive `%`, `=`, `?`, `&` |
| `is_shortened` | bit.ly, tinyurl etc. hide the real destination |
| `suspicious_tld` | `.tk`, `.ml`, `.xyz` are heavily abused |
| `path_length` | Very long paths after the domain |
| `has_https` | Basic HTTPS check |
| `domain_length` | Very long domains are suspicious |
| `num_subdomains` | Many subdomains indicate abuse |
| `has_double_slash` | Double-slash redirect trick |

### Model

- **Algorithm:** Random Forest (100 trees)
- **Accuracy:** ~93–95% on test set
- **Dataset:** PhiUSIIL / ISCX-URL-2016 (235k+ URLs)

---

## Tech Stack

- **Backend:** Python, Flask
- **ML:** scikit-learn (Random Forest), pandas, joblib
- **Feature Extraction:** tldextract, re
- **Frontend:** HTML, CSS, JavaScript (no framework)
- **Deployment:** Render (free tier)

---

## Setup & Run Locally

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/phishing-detector
cd phishing-detector

# 2. Install dependencies
pip install -r requirements.txt

# 3. Add dataset
# Download from Kaggle and place CSV in data/dataset.csv

# 4. Train the model (run once)
python train_model.py

# 5. Start the app
python app.py
# Open http://localhost:5000
```

---

## Deploy to Render (Free)

1. Push this repo to GitHub
2. Go to [render.com](https://render.com) → New Web Service
3. Connect your GitHub repo
4. Set **Build command:** `pip install -r requirements.txt`
5. Set **Start command:** `gunicorn app:app`
6. Deploy — you'll get a live URL

---

## Project Structure

```
phishing-detector/
├── app.py              # Flask backend + API routes
├── features.py         # URL feature extraction logic
├── train_model.py      # Model training script (run once)
├── phishing_model.pkl  # Saved trained model (generated)
├── requirements.txt
├── data/
│   └── dataset.csv     # Training dataset (download from Kaggle)
└── templates/
    └── index.html      # Frontend UI
```

---

## Author

**Kolla Sai Rishik**  
Master of IT (Cybersecurity) — University of Adelaide  
Bachelor of Technology (AI & Data Science) — KL University  
AWS Certified Cloud Practitioner | Salesforce AI Associate
