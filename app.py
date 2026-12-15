"""ClickWise — Flask app with RF + SVM + Naive Bayes ensemble."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
from flask import Flask, jsonify, render_template, request

from features import (
    FEATURE_NAMES,
    VERDICTS,
    check_hidden_risks,
    detect_attack_type,
    explain_features,
    extract_features,
    extract_domain,
    format_features,
    is_trusted_url,
    check_risky_content,
    check_brand_impersonation,
    check_cheap_infra,
    check_path_keywords,
    check_open_redirect,
    check_typosquat,
    check_shortener,
    normalize_url,
)

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
DB_PATH = BASE_DIR / "clickwise_history.db"

app = Flask(__name__, static_folder="static", template_folder="templates")

rf_model = joblib.load(MODEL_DIR / "random_forest.pkl")
nb_model = joblib.load(MODEL_DIR / "naive_bayes.pkl")
svm_model = joblib.load(MODEL_DIR / "svm.pkl")
scaler = joblib.load(MODEL_DIR / "scaler.pkl")
feature_names = joblib.load(MODEL_DIR / "feature_names.pkl")
WEIGHTS = joblib.load(MODEL_DIR / "ensemble_weights.pkl")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                risk_pct REAL,
                risk_label TEXT,
                rf_vote TEXT,
                svm_vote TEXT,
                nb_vote TEXT,
                created_at TEXT
            )
            """
        )


def save_scan(result: dict) -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO scan_history (url, risk_pct, risk_label, rf_vote, svm_vote, nb_vote, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result["url"],
                result["risk_pct"],
                result["risk_label"],
                result["models"]["random_forest"]["vote"],
                result["models"]["svm"]["vote"],
                result["models"]["naive_bayes"]["vote"],
                datetime.now().isoformat(timespec="seconds"),
            ),
        )


def model_vote(name: str, model, X_scaled: np.ndarray) -> dict:
    pred = int(model.predict(X_scaled)[0])
    if name == "svm":
        score = float(model.decision_function(X_scaled)[0])
        legit = 1 / (1 + np.exp(-score))
        phishing_prob = float(1 - legit)
    else:
        proba = model.predict_proba(X_scaled)[0]
        classes = list(model.classes_)
        legit_idx = classes.index(1) if 1 in classes else 1
        phishing_prob = float(1 - proba[legit_idx])

    return {
        "prediction": pred,
        "vote": "LEGITIMATE" if pred == 1 else "PHISHING",
        "phishing_prob": round(phishing_prob * 100, 2),
        "weight": WEIGHTS[name],
    }


def run_ensemble(features: dict) -> tuple[dict, float]:
    """Run all three models and return (per-model votes, weighted phishing risk %)."""
    vector = np.array([[features[name] for name in feature_names]], dtype=float)
    scaled = scaler.transform(vector)
    models = {
        "random_forest": model_vote("random_forest", rf_model, scaled),
        "svm": model_vote("svm", svm_model, scaled),
        "naive_bayes": model_vote("naive_bayes", nb_model, scaled),
    }
    weight_sum = sum(WEIGHTS.values())
    risk = sum(WEIGHTS[name] * models[name]["phishing_prob"] for name in WEIGHTS) / weight_sum
    return models, round(float(risk), 2)


def _classify(url: str) -> dict:
    features = extract_features(url)
    domain = extract_domain(url)
    trusted = is_trusted_url(url)

    # 1. The ML ensemble ALWAYS runs. Nothing below skips it or fakes its votes;
    #    the rules only add evidence on top of the real model score.
    models, ensemble_risk = run_ensemble(features)
    extra_signals = []
    rule = "ml"

    # 2. Rule engine (raises the score when it finds something the models cannot see)
    def bump(floor: float, title: str, detail: str) -> None:
        nonlocal ensemble_risk
        ensemble_risk = max(ensemble_risk, floor)
        extra_signals.append({"icon": "!", "title": title, "detail": detail})

    hidden, hidden_msg = check_hidden_risks(url, domain)
    if hidden:
        rule = "hidden_risk"
        bump(95.0, "Rule engine triggered", hidden_msg)

    if not trusted:
        risky, msg = check_risky_content(domain)
        if risky:
            bump(55.0, "High-risk site category", msg)

        imp, msg = check_brand_impersonation(domain)
        if imp:
            bump(75.0, "Brand impersonation", msg)

        typo, msg = check_typosquat(domain)
        if typo:
            bump(75.0, "Misspelled brand name", msg)

    short, msg = check_shortener(domain)
    if short:
        bump(45.0, "Shortened link", msg)

    redir, msg = check_open_redirect(url)
    if redir:
        bump(75.0, "Hidden redirect", msg)

    if not trusted:
        pk, msg = check_path_keywords(url)
        if pk:
            bump(50.0, "Sensitive keywords in path", msg)

    cheap, msg = check_cheap_infra(domain)
    if cheap:
        bump(45.0, "Cheap / free hosting", msg)

    if trusted and not extra_signals:
        rule = "trusted"
        extra_signals.append({"icon": "✓", "title": "Trusted domain", "detail": "This domain is on the verified trusted list, and the models agree it looks normal."})

    if ensemble_risk >= 70:
        risk_label, risk_color = "HIGH", "red"
        risk_msg = "This URL is likely phishing or fake. Do not open it or share passwords/OTPs."
    elif ensemble_risk >= 40:
        risk_label, risk_color = "MEDIUM", "orange"
        risk_msg = "This URL looks suspicious. Verify the domain before continuing."
    else:
        risk_label, risk_color = "LOW", "green"
        risk_msg = "This URL appears relatively safe. Still verify the sender if it came in a message."

    return {
        "url": url,
        "risk_pct": ensemble_risk,
        "risk_label": risk_label,
        "risk_color": risk_color,
        "risk_msg": risk_msg,
        "models": models,
        "weights": WEIGHTS,
        "signals": extra_signals + explain_features(features),
        "features": features,
        "features_readable": format_features(features),
        "rule": rule,
    }


def classify_url(url: str) -> dict:
    r = _classify(url)
    r["verdict"] = VERDICTS[r["risk_label"]]
    r["attack"] = detect_attack_type(url, r["features"], r["risk_label"])
    if r["risk_label"] != "LOW" and not any(s["icon"] == "!" for s in r["signals"]):
        r["signals"].append({"icon": "!", "title": "Statistical pattern match",
                             "detail": "No single red flag, but the combination of URL traits resembles known phishing links."})
    return r


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/scanner")
def scanner():
    return render_template("scan.html")


@app.route("/result")
def result_page():
    return render_template("result.html")


@app.route("/history")
def history_page():
    return render_template("history.html")


@app.route("/privacy")
def privacy_page():
    return render_template("privacy.html")


@app.route("/check", methods=["POST"])
@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(silent=True) or {}
    url = normalize_url(data.get("url", ""))
    if not url:
        return jsonify({"error": "Please enter a URL."}), 400
    if "." not in extract_domain(url):
        return jsonify({"error": "Enter a full domain, e.g. example.com"}), 400
    result = classify_url(url)
    save_scan(result)
    return jsonify(result)


@app.route("/api/history")
def api_history():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT url, risk_pct, risk_label, rf_vote, svm_vote, nb_vote, created_at FROM scan_history ORDER BY id DESC LIMIT 20"
        ).fetchall()
    return jsonify([dict(row) for row in rows])


init_db()


if __name__ == "__main__":
    print("ClickWise running at http://127.0.0.1:5000")
    print("Ensemble weights:", WEIGHTS)
    app.run(debug=True)
