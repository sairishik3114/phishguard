"""
train_model.py
--------------
Run this ONCE to train and save the model:
    python train_model.py

Uses the pre-extracted features from the dataset directly.
Label column: 'status' (legitimate / phishing)
"""

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os

DATA_PATH = os.path.join("data", "dataset.csv")

# ── These are the columns we'll use from the dataset ──────────────────────────
FEATURE_COLS = [
    'length_url', 'length_hostname', 'ip', 'nb_dots', 'nb_hyphens',
    'nb_at', 'nb_qm', 'nb_and', 'nb_eq', 'nb_underscore',
    'nb_percent', 'nb_slash', 'nb_colon', 'nb_www', 'nb_com',
    'nb_dslash', 'http_in_path', 'https_token', 'ratio_digits_url',
    'ratio_digits_host', 'punycode', 'port', 'tld_in_path',
    'tld_in_subdomain', 'abnormal_subdomain', 'nb_subdomains',
    'prefix_suffix', 'shortening_service', 'nb_redirection',
    'length_words_raw', 'shortest_words_raw', 'longest_words_raw',
    'avg_words_raw', 'phish_hints', 'domain_in_brand',
    'suspecious_tld', 'login_form', 'external_favicon',
    'submit_email', 'sfh', 'iframe', 'popup_window',
    'onmouseover', 'right_clic', 'empty_title', 'domain_in_title',
    'whois_registered_domain', 'domain_registration_length',
    'domain_age', 'web_traffic', 'dns_record', 'google_index', 'page_rank'
]

# ── Load ───────────────────────────────────────────────────────────────────────
print("Loading dataset...")
df = pd.read_csv(DATA_PATH)
print(f"  Rows: {len(df)}")

# Keep only columns that actually exist in this CSV
available = [c for c in FEATURE_COLS if c in df.columns]
print(f"  Using {len(available)} feature columns")

X = df[available].fillna(0)
y = df['status'].str.lower().map({'phishing': 1, 'legitimate': 0}).fillna(0).astype(int)

print(f"\nClass distribution:")
print(f"  Legitimate: {(y == 0).sum()}")
print(f"  Phishing:   {(y == 1).sum()}")

# ── Split ──────────────────────────────────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# ── Train ──────────────────────────────────────────────────────────────────────
print("\nTraining Random Forest...")
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_split=5,
    random_state=42,
    n_jobs=-1
)
model.fit(X_train, y_train)

# ── Evaluate ───────────────────────────────────────────────────────────────────
predictions = model.predict(X_test)
acc = accuracy_score(y_test, predictions)
print(f"\nAccuracy: {acc * 100:.2f}%")
print("\nClassification Report:")
print(classification_report(y_test, predictions, target_names=['Legitimate', 'Phishing']))

print("\nTop 10 most important features:")
importances = sorted(
    zip(available, model.feature_importances_),
    key=lambda x: x[1], reverse=True
)
for feat, imp in importances[:10]:
    print(f"  {feat:<35} {imp:.4f}")

# ── Save model + feature list ──────────────────────────────────────────────────
joblib.dump(model, "phishing_model.pkl")
joblib.dump(available, "feature_cols.pkl")   # app.py needs to know which columns to use
print("\nSaved: phishing_model.pkl")
print("Saved: feature_cols.pkl")
print("\nDone! Now run: python app.py")
