"""
app.py
------
Run with:
    python app.py          (development)
    gunicorn app:app       (production / Render)
"""

from flask import Flask, request, jsonify, render_template
import joblib
import pandas as pd
import os
from features import extract_features, get_triggered_reasons

app = Flask(__name__)

# ── Load model + feature list ──────────────────────────────────────────────────
MODEL_PATH   = "phishing_model.pkl"
FEATURE_PATH = "feature_cols.pkl"
model        = None
FEATURE_COLS = None

if os.path.exists(MODEL_PATH) and os.path.exists(FEATURE_PATH):
    model        = joblib.load(MODEL_PATH)
    FEATURE_COLS = joblib.load(FEATURE_PATH)
    print(f"Model loaded. Using {len(FEATURE_COLS)} features.")
else:
    print("WARNING: phishing_model.pkl or feature_cols.pkl not found.")
    print("Run 'python train_model.py' first.")


# ── Routes ─────────────────────────────────────────────────────────────────────
@app.route('/')
def home():
    return render_template('index.html')


@app.route('/predict', methods=['POST'])
def predict():
    if model is None:
        return jsonify({'error': 'Model not loaded. Run train_model.py first.'}), 503

    data = request.get_json()
    url  = (data or {}).get('url', '').strip()

    if not url:
        return jsonify({'error': 'No URL provided.'}), 400

    if len(url) > 2000:
        return jsonify({'error': 'URL too long.'}), 400

    # Extract our hand-crafted features (for UI display + reasons)
    raw_features = extract_features(url)

    # Build a row using the dataset's feature columns the model was trained on
    # Map our extracted features to dataset column names where possible
    row = {col: 0 for col in FEATURE_COLS}

    # Direct mappings from our features to dataset columns
    mappings = {
        'url_length':              'length_url',
        'domain_length':           'length_hostname',
        'has_ip_address':          'ip',
        'has_at_symbol':           'nb_at',
        'num_dots':                'nb_dots',
        'has_prefix_suffix':       'prefix_suffix',
        'num_subdomains':          'nb_subdomains',
        'digit_ratio':             'ratio_digits_url',
        'special_char_count':      'nb_percent',
        'is_shortened':            'shortening_service',
        'suspicious_tld':          'suspecious_tld',
        'has_suspicious_keywords': 'phish_hints',
        'has_double_slash':        'nb_dslash',
        'path_length':             'length_words_raw',
    }

    for our_key, dataset_key in mappings.items():
        if dataset_key in row and our_key in raw_features:
            row[dataset_key] = raw_features[our_key]

    df_row = pd.DataFrame([row])[FEATURE_COLS]

    # Predict
    prediction = int(model.predict(df_row)[0])
    proba      = model.predict_proba(df_row)[0]
    confidence = round(float(proba[prediction]) * 100, 1)

    # Human-readable reasons from our feature extractor
    reasons = get_triggered_reasons(raw_features)

    return jsonify({
        'url':        url,
        'result':     'phishing' if prediction == 1 else 'legitimate',
        'confidence': confidence,
        'reasons':    reasons,
        'features':   raw_features,
    })


@app.route('/health')
def health():
    return jsonify({'status': 'ok', 'model_loaded': model is not None})


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
