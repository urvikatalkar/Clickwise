"""
SVM Phishing URL Detection — Raw URL Features Only
Dataset : PhiUSIIL Phishing URL Dataset
Features: 17 hand-crafted features extracted from raw URL string
Model   : LinearSVC (SVM)
Author  : Urvi (KJSIT Sem 3 Mini Project — Clickwise / TrustLens AI)
"""

import re
import math
import pandas as pd
import numpy as np
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score, classification_report,
    confusion_matrix, ConfusionMatrixDisplay
)
import matplotlib.pyplot as plt
import joblib
import time

# ─────────────────────────────────────────────────────────
# FEATURE EXTRACTION — all computed from raw URL string
# ─────────────────────────────────────────────────────────

SUSPICIOUS_KEYWORDS = [
    'login', 'verify', 'secure', 'update', 'account',
    'bank', 'confirm', 'password', 'signin', 'webscr',
    'ebayisapi', 'paypal', 'submit', 'redirect', 'free'
]

SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq', '.ws', '.xyz',
    '.top', '.click', '.loan', '.online', '.site',
    '.win', '.bid', '.racing', '.stream'
]

FREE_HOSTING = [
    '000webhostapp', 'weebly', 'wix', 'web.app',
    'myqcloud', 'weeblysite', 'blogspot', 'wordpress',
    'netlify', 'github.io', 'glitch.me'
]


def get_entropy(s):
    """Shannon entropy of a string — high entropy = more random = suspicious."""
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    length = len(s)
    return -sum((f / length) * math.log2(f / length) for f in freq.values())


def extract_features(url):
    """
    Extract 17 features from a raw URL string.
    Returns a dict of feature_name → value.
    """
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path   = parsed.path.lower()
        query  = parsed.query.lower()
        url_lc = url.lower()

        # Remove www. prefix for cleaner domain analysis
        domain_clean = re.sub(r'^www\.', '', domain)

        # 1. Total URL length
        url_length = len(url)

        # 2. Domain length
        domain_length = len(domain_clean)

        # 3. Is domain an IP address?
        is_ip = 1 if re.match(
            r'^\d{1,3}(\.\d{1,3}){3}(:\d+)?$', domain_clean
        ) else 0

        # 4. HTTPS or not
        has_https = 1 if parsed.scheme == 'https' else 0

        # 5. Number of subdomains (dots in domain - 1)
        subdomain_count = domain_clean.count('.') - 1
        subdomain_count = max(subdomain_count, 0)

        # 6. Ratio of digits in full URL
        digit_count_url = sum(c.isdigit() for c in url)
        digit_ratio = digit_count_url / max(len(url), 1)

        # 7. Count of special characters in URL
        special_chars = re.findall(r'[@\-_%~!*\(\),]', url)
        special_char_count = len(special_chars)

        # 8. Has @ symbol (used to obscure real domain)
        has_at = 1 if '@' in url else 0

        # 9. Has double slash in path (redirect trick)
        has_double_slash = 1 if '//' in parsed.path else 0

        # 10. Hyphen count in domain
        hyphen_count = domain_clean.count('-')

        # 11. Total dot count in URL
        dot_count = url.count('.')

        # 12. Has suspicious keyword anywhere in URL
        has_suspicious_kw = 1 if any(
            kw in url_lc for kw in SUSPICIOUS_KEYWORDS
        ) else 0

        # 13. Entropy of the full URL (randomness measure)
        url_entropy = get_entropy(url)

        # 14. Length of the path component
        path_length = len(path)

        # 15. Length of query string
        query_length = len(query)

        # 16. TLD is in known suspicious list
        has_suspicious_tld = 1 if any(
            domain_clean.endswith(tld) for tld in SUSPICIOUS_TLDS
        ) else 0

        # 17. Domain uses free hosting provider
        uses_free_hosting = 1 if any(
            h in domain_clean for h in FREE_HOSTING
        ) else 0

        return {
            'url_length'          : url_length,
            'domain_length'       : domain_length,
            'is_ip_address'       : is_ip,
            'has_https'           : has_https,
            'subdomain_count'     : subdomain_count,
            'digit_ratio'         : digit_ratio,
            'special_char_count'  : special_char_count,
            'has_at_symbol'       : has_at,
            'has_double_slash'    : has_double_slash,
            'hyphen_count'        : hyphen_count,
            'dot_count'           : dot_count,
            'has_suspicious_kw'   : has_suspicious_kw,
            'url_entropy'         : url_entropy,
            'path_length'         : path_length,
            'query_length'        : query_length,
            'has_suspicious_tld'  : has_suspicious_tld,
            'uses_free_hosting'   : uses_free_hosting,
        }

    except Exception:
        # If URL is malformed, return all zeros
        return {k: 0 for k in [
            'url_length', 'domain_length', 'is_ip_address', 'has_https',
            'subdomain_count', 'digit_ratio', 'special_char_count',
            'has_at_symbol', 'has_double_slash', 'hyphen_count',
            'dot_count', 'has_suspicious_kw', 'url_entropy',
            'path_length', 'query_length', 'has_suspicious_tld',
            'uses_free_hosting'
        ]}


# ─────────────────────────────────────────────────────────
# STEP 1: Load Dataset
# ─────────────────────────────────────────────────────────
print("=" * 58)
print("STEP 1: Loading dataset...")
print("=" * 58)

df = pd.read_csv("PhiUSIIL_Phishing_URL_Dataset.csv")
print(f"Total rows    : {len(df)}")
print(f"Legitimate    : {(df['label'] == 1).sum()}")
print(f"Phishing      : {(df['label'] == 0).sum()}")

# Keep only what we need — raw URL and label
df = df[['URL', 'label']].dropna()

# ─────────────────────────────────────────────────────────
# STEP 2: Sample 20,000 rows (balanced)
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 2: Sampling 20,000 rows (balanced)...")
print("=" * 58)

legit    = df[df['label'] == 1].sample(n=10000, random_state=42)
phishing = df[df['label'] == 0].sample(n=10000, random_state=42)
df_sample = pd.concat([legit, phishing]).sample(frac=1, random_state=42)

print(f"Sample size   : {len(df_sample)}")
print(f"Legitimate    : {(df_sample['label'] == 1).sum()}")
print(f"Phishing      : {(df_sample['label'] == 0).sum()}")

# ─────────────────────────────────────────────────────────
# STEP 3: Extract features from raw URLs
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 3: Extracting features from raw URLs...")
print("=" * 58)

start = time.time()
features_list = [extract_features(url) for url in df_sample['URL']]
X = pd.DataFrame(features_list)
y = df_sample['label'].values
end = time.time()

print(f"Features extracted : {X.shape[1]}")
print(f"Feature names      : {list(X.columns)}")
print(f"Time taken         : {end - start:.2f} seconds")

# ─────────────────────────────────────────────────────────
# STEP 4: Train / Test Split
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 4: Train/Test split (80/20)...")
print("=" * 58)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print(f"Training rows : {len(X_train)}")
print(f"Testing rows  : {len(X_test)}")

# ─────────────────────────────────────────────────────────
# STEP 5: Scale features
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 5: Scaling features (StandardScaler)...")
print("=" * 58)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled  = scaler.transform(X_test)
print("Scaling complete.")

# ─────────────────────────────────────────────────────────
# STEP 6: Train SVM
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 6: Training LinearSVC (SVM)...")
print("=" * 58)

svm = LinearSVC(C=1.0, max_iter=3000, random_state=42)
start = time.time()
svm.fit(X_train_scaled, y_train)
end = time.time()
print(f"Training time : {end - start:.2f} seconds")

# ─────────────────────────────────────────────────────────
# STEP 7: Evaluate
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 7: Evaluation on test set...")
print("=" * 58)

y_pred   = svm.predict(X_test_scaled)
accuracy = accuracy_score(y_test, y_pred)

print(f"\nAccuracy : {accuracy * 100:.2f}%")
print("\nClassification Report:")
print(classification_report(
    y_test, y_pred,
    target_names=["Phishing (0)", "Legitimate (1)"]
))

# ─────────────────────────────────────────────────────────
# STEP 8: Confusion Matrix
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 8: Confusion matrix...")
print("=" * 58)

cm = confusion_matrix(y_test, y_pred)
disp = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=["Phishing", "Legitimate"]
)
fig, ax = plt.subplots(figsize=(6, 5))
disp.plot(ax=ax, cmap="Blues", colorbar=False)
ax.set_title(
    "SVM Confusion Matrix\nRaw URL Features — PhiUSIIL Dataset",
    fontsize=12
)
plt.tight_layout()
plt.savefig("svm_raw_confusion_matrix.png", dpi=150)
plt.close()
print("Saved: svm_raw_confusion_matrix.png")

# ─────────────────────────────────────────────────────────
# STEP 9: Feature Importance
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 9: Feature importance (SVM weights)...")
print("=" * 58)

importance = pd.Series(
    np.abs(svm.coef_[0]),
    index=X.columns
).sort_values(ascending=False)

print(importance.to_string())

fig, ax = plt.subplots(figsize=(8, 5))
importance.sort_values().plot(kind='barh', ax=ax, color='steelblue')
ax.set_title("Feature Importance — SVM (Raw URL Features)", fontsize=12)
ax.set_xlabel("Absolute SVM Weight")
plt.tight_layout()
plt.savefig("svm_raw_feature_importance.png", dpi=150)
plt.close()
print("Saved: svm_raw_feature_importance.png")

# ─────────────────────────────────────────────────────────
# STEP 10: Save model
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("STEP 10: Saving model and scaler...")
print("=" * 58)

joblib.dump(svm,    "svm_raw_model.pkl")
joblib.dump(scaler, "svm_raw_scaler.pkl")
print("Saved: svm_raw_model.pkl")
print("Saved: svm_raw_scaler.pkl")

# ─────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────
print("\n" + "=" * 58)
print("DONE — Summary")
print("=" * 58)
print(f"  Model      : LinearSVC (SVM)")
print(f"  Input      : Raw URL string only")
print(f"  Features   : {X.shape[1]} (hand-crafted)")
print(f"  Sample     : 20,000 (10k legit + 10k phishing)")
print(f"  Accuracy   : {accuracy * 100:.2f}%")
print(f"  Saved      : svm_raw_model.pkl, svm_raw_scaler.pkl")
print("=" * 58)
