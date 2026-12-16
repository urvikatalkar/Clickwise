# ClickWise: URL Phishing Detection and Risk Assessment

ClickWise is a Flask web app that scores a submitted URL as **LOW / MEDIUM / HIGH** risk. It combines three classical ML models with a rule engine, and explains its verdict (model votes, estimated attack type, triggered signals, extracted features).

Built as a Second Year Mini Project (Project Based Learning: Mini Project Lab-I, Sem III, 2026-27), Department of Computer Engineering, K. J. Somaiya Institute of Technology, Sion, Mumbai.

## How it works

1. The URL is normalised and **14 lexical features** (scheme and hostname structure) are extracted.
2. Three models score it: **Random Forest**, **Linear SVM** and **Gaussian Naive Bayes**, combined with weights **2 : 2 : 1**.
3. A **rule engine** can raise the final risk. It checks trusted domains, raw IPs, Punycode, brand impersonation, typosquatting, URL shorteners, open redirects, cheap hosting and risky path keywords.
4. The result page shows the risk label, model votes, attack category and a recent scan history (stored in SQLite).

## Results

Domain-grouped train/test split (no domain appears in both), duplicate URLs removed, hand-picked legitimate URLs added to training only. Test set: 4,050 URLs.

| Model | Accuracy | F1 (legit class) | Phishing precision | Phishing recall |
| --- | --- | --- | --- | --- |
| Random Forest | 0.8820 | 0.8874 | 0.9580 | 0.8069 |
| Naive Bayes | 0.8719 | 0.8817 | 0.9858 | 0.7629 |
| Linear SVM | 0.8867 | 0.8936 | 0.9823 | 0.7949 |
| **Weighted ensemble** | **0.8894** | **0.8961** | 0.9841 | 0.7988 |

Real-world check: the full system (models + rules) flagged **291 / 300 (97.0%)** of URLs from the public OpenPhish feed (`test_feed.py`).

These are dataset-specific results. They do not guarantee that any URL is safe or malicious.

## Project structure

```
app.py                Flask app and API
features.py           URL normalisation, feature extraction, rule engine
train_ensemble.py     Trains the three models and saves them to models/
test_feed.py          Checks detection rate on a list of URLs
models/               Saved models, scaler, weights, comparison CSV
figures/              Performance, confusion matrix, feature importance plots
templates/, static/   Frontend
data/                 Dataset goes here (not tracked) + earlier SVM experiment
openphish.txt         300 OpenPhish URLs used for testing
legit.txt             Legitimate URLs used for false-alarm testing
```

## Run it

```bash
git clone https://github.com/urvikatalkar/Clickwise.git
cd Clickwise
python -m venv venv
venv\Scripts\activate        # Windows  (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. The scan history database is created automatically on first run.

**Endpoints:** `/` home, `/scanner`, `/history`, `/privacy`, `POST /api/check`, `GET /api/history`.

> The bundled `.pkl` models were saved with a specific scikit-learn version. If you see an unpickling error or version warning, retrain with the steps below.

## Retrain the models

Download the **PhiUSIIL Phishing URL Dataset** from the [UCI Machine Learning Repository](https://archive.ics.uci.edu/) and place `PhiUSIIL_Phishing_URL_Dataset.csv` in `data/`. Then:

```bash
python train_ensemble.py
```

This rewrites `models/`, `figures/` and `models/ensemble_comparison.csv`.

## Test detection on a URL list

```bash
python test_feed.py openphish.txt phish    # prints the detection rate
python test_feed.py legit.txt legit        # prints the false-alarm rate
```

## Limitations

- Models use URL-structure features only, with no page content, WHOIS or live reputation lookups, so newly crafted phishing links can slip through (phishing recall is about 80% on the grouped test set).
- Trusted-domain handling is a hand-maintained list.
- This is a student prototype, not a production security tool.

## Dataset and references

- A. Prasad and S. Chandra (2024), *PhiUSIIL Phishing URL Dataset*, UCI Machine Learning Repository.
- Live phishing URLs for testing from the public [OpenPhish](https://openphish.com/) feed.

## Authors
Urvi Katalkar
Bhumika Bane
Sara Khatri
Krisha Hingu 

Guide: Prof. Vandana Salve


<img width="962" height="501" alt="Screenshot 2026-12-05 200230" src="https://github.com/user-attachments/assets/33f0a935-76fd-45ba-8cd2-220a638304f4" />
