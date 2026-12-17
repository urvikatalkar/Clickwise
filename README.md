# ClickWise: URL Phishing Detection and Risk Assessment

A Flask web app that scores a submitted URL as **SAFE / CAUTION / DANGER** (LOW / MEDIUM / HIGH risk) and explains the verdict: model votes, estimated attack type and the signals that triggered it. It analyses the URL text only and never opens the destination site.

<!-- TODO: add a screenshot at docs/screenshot.png (or change this path) -->
![ClickWise result page]
<img width="961" height="513" alt="Screenshot 2026-12-05 200501" src="https://github.com/user-attachments/assets/d89ba29b-c258-433d-ada3-12a1850faf23" />


**Stack:** Python · Flask · scikit-learn · SQLite · HTML/CSS/JavaScript

Built as a Second Year Mini Project (Project Based Learning: Mini Project Lab-I, Sem III, 2026–27), Department of Computer Engineering, K. J. Somaiya Institute of Technology, Mumbai.

---

## Problem

People often receive links with no easy way to judge whether they are safe. Phishing URLs hide behind deceptive subdomains, unusual characters and brand-like wording, and many checkers return only "safe" or "unsafe". ClickWise combines machine-learning models with a rule engine and explains *why* a link is risky, in plain language.

## Features

- Risk verdict with plain-language advice (SAFE / CAUTION / DANGER)
- Check **one link** or paste a **whole SMS/WhatsApp message** (up to three links are extracted; the riskiest result is shown)
- Weighted ensemble of three classical ML models, plus a rule engine that can raise the risk
- Estimated attack type (e.g. IP-based phishing, homograph spoofing, prize/urgency scam) and the exact signals that fired
- "Technical details" view with individual model votes, risk score and the 14 extracted features
- Interface in **English, Hindi and Marathi**, adjustable text size, and a simple in-browser helper chat
- One-tap pointers to report cybercrime (cybercrime.gov.in / helpline 1930)
- Recent-checks history kept **in the user's browser** (can be turned off or cleared) and a privacy page explaining what is stored
- JSON API (`POST /api/check`)

## How it works

1. The URL is normalised and **14 lexical features** are extracted from its scheme and hostname.
2. Three models score it: Random Forest, Linear SVM and Gaussian Naive Bayes, combined with weights **2 : 2 : 1**. All three run on every URL.
3. A rule engine can raise the score. It checks trusted domains, raw IP addresses, Punycode, brand impersonation, typosquatting, URL shorteners, embedded redirect hints, risky path keywords, high-risk site categories and cheap/free hosting.
4. The final score maps to a risk level: **LOW** (SAFE) below 40, **MEDIUM** (CAUTION) 40 to below 70, **HIGH** (DANGER) 70 and above.
5. The result page shows the verdict, reasons, attack-type estimate and technical details.

## Dataset

[PhiUSIIL Phishing URL Dataset]: 235,795 records (about 57% legitimate, 43% phishing). Only the URL and label columns are used. After removing duplicate URLs, a balanced sample of 20,000 URLs (10,000 per class) is split **by domain**, so no domain appears in both training and test data. A hand-picked list of legitimate URLs is added to training only. Held-out test set: 4,050 URLs.

## Results

| Model | Accuracy | F1 (legit class) | Phishing precision | Phishing recall |
|---|---|---|---|---|
| Random Forest | 0.8820 | 0.8874 | 0.9580 | 0.8069 |
| Naive Bayes | 0.8719 | 0.8817 | 0.9858 | 0.7629 |
| Linear SVM | 0.8867 | 0.8936 | 0.9823 | 0.7949 |
| **Weighted ensemble** | **0.8894** | **0.8961** | **0.9841** | **0.7988** |

**Ensemble confusion matrix** (phishing = positive class): 1,671 true positives, 421 false negatives, 27 false positives, 1,931 true negatives. The system rarely flags a legitimate URL, but it misses about one in five phishing URLs on this split.

**Live-feed check:** the final system was run on fresh batches of 300 URLs from the public OpenPhish feed, collected after development was finished and with no rule or model changes afterwards. The most recent run detected **291 of 300 (97.0%)** (`test_feed.py`; a URL counts as detected if labelled MEDIUM or HIGH).

> **How to read this.** This measures phishing detection only, not false alarms, and 300 URLs is a small sample. It also measures the full system (models + rules) on known phishing URLs, while the table above measures the ML ensemble alone on a held-out test set, so the two figures are not directly comparable. The misses were mostly ordinary-looking hostnames or legitimate hosting platforms, which a URL-only classifier cannot reliably catch. All figures are dataset-specific and do not guarantee that any URL is safe or malicious.

## What we learned

- **A dataset quirk caused false alarms.** The first model flagged 11 of 25 legitimate test sites (44%). None of the dataset's legitimate URLs contain a path or query, while about 28% of its phishing URLs do, so the models had learned that "has a path = phishing". We restricted model features to scheme and hostname and moved path/query checks into the rule engine.
- **Evaluation was too optimistic at first.** Repeated URLs and domains appeared on both sides of a random split. We removed duplicates, split by domain and kept the augmentation list in training only.
- **Rules were hiding the models.** Early rules returned fixed results without running the models. Now all three models run for every URL and rules only add evidence or raise the score.
- **The trusted-domain list needed hardening.** Pages anyone can publish on a trusted host, and redirects from trusted domains to untrusted sites, no longer inherit "trusted" status.

## Project structure

```
app.py              Flask app, model loading, risk scoring and API
features.py         URL normalisation, feature extraction, rule engine
train_ensemble.py   Trains the three models and saves them to models/
test_feed.py        Checks detection rate on a list of URLs
models/             Saved models, scaler, weights, comparison CSV
figures/            Performance, confusion matrix, feature importance plots
templates/, static/ Frontend
data/               Dataset goes here (not tracked) + earlier SVM experiment
openphish.txt       300 OpenPhish URLs used for testing
logit.txt           Legitimate URLs used for false-alarm testing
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

Open http://127.0.0.1:5000. The scan database is created automatically on first run.

**Pages:** `/home`, `/scanner`, `/history`, `/privacy`
**API:** `POST /api/check`, `GET /api/history`

> **Local use only.** The development entry point runs Flask with `debug=True`. Turn debug mode off and harden the app before any public hosting.

> The bundled `.pkl` models were saved with a specific scikit-learn version. If you see an unpickling error or version warning, retrain with the steps below.

**Privacy note:** the checked URL is never visited. The user-facing history stays in the browser. The server also logs each checked URL, score and result in a local SQLite table for testing the detector.

## Retrain the models

Download the PhiUSIIL Phishing URL Dataset from the [UCI Machine Learning Repository](https://archive.ics.uci.edu/) and place `PhiUSIIL_Phishing_URL_dataset.csv` in `data/`. Then:

```bash
python train_ensemble.py
```

This rewrites `models/`, `figures/` and `models/ensemble_comparison.csv`.

## Test detection on a URL list

```bash
python test_feed.py openphish.txt phish   # prints the detection rate
python test_feed.py logit.txt legit       # prints the false-alarm rate
```

## Limitations

- Analyses the URL string only: no page content, WHOIS/domain age, certificate checks or live reputation lookups. Newly crafted phishing links with ordinary-looking hostnames can be rated LOW.
- Phishing recall is about 80% on the grouped test set.
- Random Forest relies heavily on HTTPS (about 44% feature importance), a pattern of this dataset that may not hold for newer phishing sites.
- Trusted domains and brand mappings are a hand-maintained list in the code, so they can go out of date.
- SVM output is a transformed score, not a calibrated probability. The attack-type label is an estimate from URL patterns.
- URL normalisation lowercases the whole URL, which can alter case-sensitive paths.
- Technical explanations are in English only (the rest of the interface supports English, Hindi and Marathi).
- Student prototype, not a production security tool.

## Future work

- Test on independent, time-separated URL data
- Add threat-intelligence lookups and sandboxed page analysis (redirects, certificates)
- Version the trusted-domain list outside the code and keep it auditable
- Lowercase only the hostname during normalisation
- Add automated tests and security hardening; turn off debug mode
- Export scan reports and richer history filtering; explore a browser extension

## Team

ClickWise was built by a group of four. Everyone worked across the project (feature design, modelling, evaluation, web app and documentation) and the design changed many times as we iterated together, so there is no clean split of "who did which part."

| Name | GitHub |
|---|---|
| Urvi Katalkar | [@urvikatalkar](https://github.com/urvikatalkar) |
| Bhumika Bane | [@BhumikaB-6]() |
| Sara Khatri | [@Sarakhxx]() |
| Krisha Hingu | [@hingukrisha25-alt]() |

**Guide:** Prof. Vandana Salve

The repository is hosted on one account, so GitHub's contributor graph shows a single committer. The other three members are repository collaborators.

## Dataset and references

- A. Prasad and S. Chandra (2024), *PhiUSIIL Phishing URL Dataset*, UCI Machine Learning Repository.
- D. Sahoo, C. Liu and S. C. H. Hoi, "Malicious URL Detection using Machine Learning: A Survey," arXiv:1701.07179, 2019.
- Live phishing URLs for testing come from the public [OpenPhish](https://openphish.com/) feed.
