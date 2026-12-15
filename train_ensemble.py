"""
Train Random Forest, SVM and Naive Bayes on the SAME raw-URL features.
Save models for the ClickWise website ensemble.
"""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.naive_bayes import GaussianNB
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC

from features import AUGMENTED_LEGIT_URLS, FEATURE_NAMES, extract_domain, extract_features, normalize_url

BASE_DIR = Path(__file__).resolve().parent
_CSV = "PhiUSIIL_Phishing_URL_Dataset.csv"
DATA_PATH = next((p for p in (BASE_DIR / "data" / _CSV, BASE_DIR.parent / "data" / _CSV) if p.exists()),
                 BASE_DIR / "data" / _CSV)
FIG_DIR = BASE_DIR / "figures"
FIG_DIR.mkdir(exist_ok=True)
MODEL_DIR = BASE_DIR / "models"
MODEL_DIR.mkdir(exist_ok=True)

SAMPLE_SIZE = 20000
RANDOM_STATE = 42
AUGMENT_REPEAT = 20
WEIGHTS = {"random_forest": 2, "svm": 2, "naive_bayes": 1}


def load_dataset_sample() -> pd.DataFrame:
    """Balanced sample of PhiUSIIL, with duplicate URLs removed BEFORE any splitting."""
    df = pd.read_csv(DATA_PATH, usecols=["URL", "label"]).dropna().drop_duplicates(subset="URL")
    half = SAMPLE_SIZE // 2
    legit = df[df["label"] == 1].sample(n=half, random_state=RANDOM_STATE)
    phish = df[df["label"] == 0].sample(n=half, random_state=RANDOM_STATE)
    return pd.concat([legit, phish], ignore_index=True)


def augmentation_frame() -> pd.DataFrame:
    """Hand-picked legitimate URLs. Used for TRAINING only, never for testing."""
    return pd.DataFrame({"URL": AUGMENTED_LEGIT_URLS * AUGMENT_REPEAT, "label": [1] * (len(AUGMENTED_LEGIT_URLS) * AUGMENT_REPEAT)})


def build_xy(df: pd.DataFrame):
    rows = [extract_features(url) for url in df["URL"]]
    X = pd.DataFrame(rows)[FEATURE_NAMES]
    y = df["label"].astype(int).values
    return X, y


def phishing_prob(model_name, model, scaler, X):
    X_scaled = scaler.transform(X)
    if model_name == "svm":
        score = model.decision_function(X_scaled)
        legit = 1 / (1 + np.exp(-score))
        return 1 - legit
    proba = model.predict_proba(X_scaled)
    classes = list(model.classes_)
    legit_idx = classes.index(1) if 1 in classes else 1
    return 1 - proba[:, legit_idx]


def main():
    print("Loading balanced PhiUSIIL sample (duplicates removed)...")
    df = load_dataset_sample()
    print(f"Rows: {len(df):,} | phishing={(df['label']==0).sum():,} | legit={(df['label']==1).sum():,}")

    # Leakage-free split: all URLs of one website (domain) go to the SAME side, so the test set
    # contains only websites the models have never seen. Augmentation is added to training only.
    domains = df["URL"].map(lambda u: extract_domain(normalize_url(u)))
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=RANDOM_STATE)
    train_idx, test_idx = next(splitter.split(df, df["label"], groups=domains))
    train_df = pd.concat([df.iloc[train_idx], augmentation_frame()], ignore_index=True)
    test_df = df.iloc[test_idx]
    assert not (set(domains.iloc[train_idx]) & set(domains.iloc[test_idx])), "domain leakage"
    print(f"Train: {len(train_df):,} (incl. augmentation) | Test: {len(test_df):,} (unseen websites only)")

    print("Extracting URL features...")
    X_train, y_train = build_xy(train_df)
    X_test, y_test = build_xy(test_df)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    models = {
        "random_forest": RandomForestClassifier(n_estimators=120, random_state=RANDOM_STATE, n_jobs=-1),
        "naive_bayes": GaussianNB(),
        "svm": LinearSVC(C=1.0, max_iter=4000, random_state=RANDOM_STATE),
    }

    rows = []
    trained = {}
    test_probs = {}

    for name, model in models.items():
        print(f"\nTraining {name}...")
        model.fit(X_train_scaled, y_train)
        preds = model.predict(X_test_scaled)
        acc = accuracy_score(y_test, preds)
        f1 = f1_score(y_test, preds, zero_division=0)
        print(classification_report(y_test, preds, target_names=["Phishing", "Legitimate"]))
        rows.append({"Model": name, "Accuracy": round(acc, 4), "F1": round(f1, 4),
                     "Phishing_precision": round(precision_score(y_test, preds, pos_label=0, zero_division=0), 4),
                     "Phishing_recall": round(recall_score(y_test, preds, pos_label=0, zero_division=0), 4)})
        trained[name] = model
        test_probs[name] = phishing_prob(name, model, scaler, X_test)

    weight_sum = sum(WEIGHTS.values())
    ensemble_risk = sum(WEIGHTS[name] * test_probs[name] for name in WEIGHTS) / weight_sum
    ensemble_pred = np.where(ensemble_risk >= 0.5, 0, 1)
    ens_acc = accuracy_score(y_test, ensemble_pred)
    ens_f1 = f1_score(y_test, ensemble_pred, zero_division=0)
    rows.append({"Model": "ensemble_weighted", "Accuracy": round(ens_acc, 4), "F1": round(ens_f1, 4),
                 "Phishing_precision": round(precision_score(y_test, ensemble_pred, pos_label=0, zero_division=0), 4),
                 "Phishing_recall": round(recall_score(y_test, ensemble_pred, pos_label=0, zero_division=0), 4)})

    comparison = pd.DataFrame(rows)
    print("\n=== MODEL + ENSEMBLE COMPARISON ===")
    print(comparison.to_string(index=False))

    # ---- Results for the report / poster ----
    cm = confusion_matrix(y_test, ensemble_pred, labels=[0, 1])
    print(f"\nTest set size: {len(y_test):,}")
    print("Ensemble confusion matrix (rows = actual, cols = predicted; order: Phishing, Legitimate)")
    print(cm)
    tn_p, fn_l, fp_l, tp_l = cm[0, 0], cm[0, 1], cm[1, 0], cm[1, 1]
    prec_p = tn_p / max(tn_p + fp_l, 1)
    rec_p = tn_p / max(tn_p + fn_l, 1)
    print(f"Phishing class: precision={prec_p:.4f} recall={rec_p:.4f} F1={2*prec_p*rec_p/max(prec_p+rec_p,1e-9):.4f}")
    print(f"Missed phishing: {fn_l} of {cm[0].sum()} | False alarms: {fp_l} of {cm[1].sum()}")

    rf = trained["random_forest"]
    top = sorted(zip(rf.feature_importances_, FEATURE_NAMES), reverse=True)[:8]
    print("Top 8 Random Forest features:")
    for v, n in top:
        print(f"  {n:20s}{v*100:5.1f}%")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = ["Naive\nBayes", "SVM", "Random\nForest", "Ensemble"]
    order = ["naive_bayes", "svm", "random_forest", "ensemble_weighted"]
    acc = [comparison.set_index("Model").loc[m, "Accuracy"] * 100 for m in order]
    f1s = [comparison.set_index("Model").loc[m, "F1"] * 100 for m in order]
    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    xs = np.arange(4); w = 0.38
    b1 = ax.bar(xs - w/2, acc, w, label="Accuracy", color="#4f5bd5")
    b2 = ax.bar(xs + w/2, f1s, w, label="F1-score", color="#14a89a")
    for b in list(b1) + list(b2):
        ax.text(b.get_x() + b.get_width()/2, b.get_height() + 0.05, f"{b.get_height():.2f}", ha="center", fontsize=8)
    ax.set_xticks(xs); ax.set_xticklabels(names)
    ax.set_ylim(min(acc + f1s) - 2, 100.5); ax.set_ylabel("Score (%)")
    ax.set_title(f"Model performance on test set ({len(y_test):,} URLs)", fontweight="bold", fontsize=11)
    ax.legend(loc="upper left"); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(FIG_DIR / "fig1_model_performance.png", dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(4.6, 4.0))
    ax.imshow(cm, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=16, fontweight="bold",
                    color="white" if cm[i, j] > cm.max() / 2 else "#0b2545")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Phishing", "Legitimate"])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["Phishing", "Legitimate"])
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    ax.set_title("Ensemble confusion matrix", fontweight="bold", fontsize=11)
    fig.tight_layout(); fig.savefig(FIG_DIR / "fig2_confusion_matrix.png", dpi=200); plt.close(fig)

    fig, ax = plt.subplots(figsize=(6.0, 4.0))
    labels = [n.replace("_", " ") for _, n in top][::-1]
    vals = [v * 100 for v, _ in top][::-1]
    bars = ax.barh(labels, vals, color="#14a89a")
    for b, v in zip(bars, vals):
        ax.text(v + 0.3, b.get_y() + b.get_height()/2, f"{v:.1f}%", va="center", fontsize=8)
    ax.set_xlabel("Importance (%)"); ax.set_title("Top 8 URL features (Random Forest)", fontweight="bold", fontsize=11)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(FIG_DIR / "fig3_feature_importance.png", dpi=200); plt.close(fig)
    print(f"Figures saved in {FIG_DIR}")

    joblib.dump(trained["random_forest"], MODEL_DIR / "random_forest.pkl")
    joblib.dump(trained["naive_bayes"], MODEL_DIR / "naive_bayes.pkl")
    joblib.dump(trained["svm"], MODEL_DIR / "svm.pkl")
    joblib.dump(scaler, MODEL_DIR / "scaler.pkl")
    joblib.dump(FEATURE_NAMES, MODEL_DIR / "feature_names.pkl")
    joblib.dump(WEIGHTS, MODEL_DIR / "ensemble_weights.pkl")
    comparison.to_csv(MODEL_DIR / "ensemble_comparison.csv", index=False)
    print(f"\nSaved models in {MODEL_DIR}")


if __name__ == "__main__":
    main()
