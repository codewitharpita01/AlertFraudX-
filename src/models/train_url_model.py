"""Train and evaluate the lexical URL phishing classifier for AlertFraudX."""

from __future__ import annotations

import json
from typing import Any, Dict, List

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.config import (
    EVAL_PLOTS_DIR,
    MODEL_COMPARISON_PATH,
    MODELS_DIR,
    PROCESSED_DATA_DIR,
    URL_MODEL_PATH,
)
from src.features.url_features import URL_FEATURE_NAMES, extract_url_lexical_features


def _urls_to_matrix(urls: pd.Series) -> np.ndarray:
    """Convert URL strings into a fixed-order lexical feature matrix."""
    rows: List[List[float]] = []
    for u in urls.astype(str):
        feats = extract_url_lexical_features(u)
        rows.append([feats[name] for name in URL_FEATURE_NAMES])
    return np.asarray(rows, dtype=np.float32)


def train_and_evaluate_url_model(seed: int = 42) -> Dict[str, Any]:
    """Train Random Forest & Logistic Regression on lexical URL features and save the winner."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    EVAL_PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_csv(PROCESSED_DATA_DIR / "url_train.csv")
    val_df = pd.read_csv(PROCESSED_DATA_DIR / "url_val.csv")
    test_df = pd.read_csv(PROCESSED_DATA_DIR / "url_test.csv")

    X_train = _urls_to_matrix(train_df["url"])
    X_val = _urls_to_matrix(val_df["url"])
    X_test = _urls_to_matrix(test_df["url"])

    y_train = train_df["label"].astype(int).to_numpy()
    y_val = val_df["label"].astype(int).to_numpy()
    y_test = test_df["label"].astype(int).to_numpy()

    candidates = {
        "URL Random Forest": RandomForestClassifier(
            n_estimators=200,
            max_depth=16,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        ),
        "URL Logistic Regression": Pipeline(
            [
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1500, class_weight="balanced", random_state=seed)),
            ]
        ),
    }

    best_name = ""
    best_val_f1 = -1.0
    best_model = None
    url_results: Dict[str, Any] = {}

    for name, model in candidates.items():
        model.fit(X_train, y_train)
        val_pred = model.predict(X_val)
        val_f1 = float(f1_score(y_val, val_pred))

        test_pred = model.predict(X_test)
        test_proba = model.predict_proba(X_test)[:, 1]
        url_results[name] = {
            "val_f1": round(val_f1, 4),
            "test_accuracy": round(float(accuracy_score(y_test, test_pred)), 4),
            "test_f1": round(float(f1_score(y_test, test_pred)), 4),
            "test_recall_phishing": round(float(recall_score(y_test, test_pred)), 4),
            "test_roc_auc": round(float(roc_auc_score(y_test, test_proba)), 4),
            "classification_report": classification_report(y_test, test_pred, output_dict=True, zero_division=0),
            "confusion_matrix": confusion_matrix(y_test, test_pred).tolist(),
        }
        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            best_name = name
            best_model = model

    joblib.dump(
        {"model": best_model, "feature_names": URL_FEATURE_NAMES, "model_name": best_name},
        URL_MODEL_PATH,
    )
    print(f"[Saved] Best URL model ({best_name}) -> {URL_MODEL_PATH}")

    # Save URL confusion matrix plot
    cm = np.array(url_results[best_name]["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Greens",
        xticklabels=["Benign (0)", "Phishing (1)"],
        yticklabels=["Benign (0)", "Phishing (1)"],
        ax=ax,
    )
    ax.set_title(f"URL Lexical Model Confusion Matrix — {best_name}", fontsize=11, fontweight="bold")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    plt.tight_layout()
    fig.savefig(EVAL_PLOTS_DIR / "url_confusion_matrix.png", dpi=150)
    plt.close(fig)

    summary = {"best_url_model": best_name, "candidates": url_results}
    if MODEL_COMPARISON_PATH.exists():
        try:
            payload = json.loads(MODEL_COMPARISON_PATH.read_text(encoding="utf-8"))
        except Exception:
            payload = {}
    else:
        payload = {}
    payload["url_model"] = summary
    MODEL_COMPARISON_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    res = train_and_evaluate_url_model()
    print("\n=== Lexical URL Model Results ===")
    for k, v in res["candidates"].items():
        print(
            f"{k:24s} | Val F1={v['val_f1']:.4f} | Test Acc={v['test_accuracy']:.4f} "
            f"| Test F1={v['test_f1']:.4f} | Phish Recall={v['test_recall_phishing']:.4f} "
            f"| ROC-AUC={v['test_roc_auc']:.4f}"
        )
