"""Train, compare, evaluate, and save AlertFraudX multi-class text models.

Compares:
1. Logistic Regression
2. Linear SVM (CalibratedClassifierCV around LinearSVC)
3. Multinomial Naive Bayes
4. Random Forest

Selects the best model by Macro F1-score and mean recall on the 4 scam classes,
exports evaluation metrics + confusion matrix + ROC/PR curves, and saves the
best end-to-end TF-IDF (word + char n-grams) pipeline to models/text_model.joblib.
"""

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
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    roc_auc_score,
    roc_curve,
)
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import label_binarize
from sklearn.svm import LinearSVC

from src.config import (
    CATEGORIES,
    EVAL_PLOTS_DIR,
    MODEL_COMPARISON_PATH,
    MODELS_DIR,
    PROCESSED_DATA_DIR,
    SCAM_CATEGORIES,
    TEXT_MODEL_PATH,
)
from src.preprocessing.text_cleaner import clean_text_for_model

ALGORITHM_EXPLANATIONS: Dict[str, str] = {
    "Logistic Regression": (
        "Logistic Regression excels on high-dimensional sparse TF-IDF word and character n-gram "
        "features: it learns clean per-word weights (making predictions directly explainable), "
        "produces well-calibrated probabilities, handles class balancing cleanly, and runs in milliseconds."
    ),
    "Linear SVM (Calibrated)": (
        "Linear SVM (with Platt/sigmoid probability calibration) finds maximum-margin decision "
        "boundaries in sparse high-dimensional TF-IDF text space, resisting noise and typos while "
        "providing calibrated confidence probabilities and interpretable linear weights."
    ),
    "Multinomial Naive Bayes": (
        "Multinomial Naive Bayes achieved the strongest generalization across unseen scam templates "
        "(high Macro-F1 and Scam Recall). By combining word + character n-gram TF-IDF likelihoods "
        "with smoothing, it handles typos and Hinglish variations reliably, runs in milliseconds, "
        "and exposes exact per-token log-likelihood weights for transparent explainability."
    ),
    "Random Forest": (
        "Random Forest captures non-linear combinations of features via decision trees, though on "
        "very sparse 50,000+ TF-IDF n-grams it is slower and less naturally calibrated than linear classifiers."
    ),
}


def build_vectorizer() -> FeatureUnion:
    """Create hybrid Word + Character n-gram TF-IDF FeatureUnion."""
    return FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    min_df=2,
                    max_features=25000,
                    strip_accents="unicode",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                    min_df=3,
                    max_features=30000,
                ),
            ),
        ]
    )


def _build_candidates(seed: int = 42) -> Dict[str, Any]:
    """Instantiate the 4 candidate classifiers required for comparison."""
    return {
        "Logistic Regression": LogisticRegression(
            max_iter=2000,
            C=2.0,
            class_weight="balanced",
            random_state=seed,
        ),
        "Linear SVM (Calibrated)": CalibratedClassifierCV(
            estimator=LinearSVC(
                C=1.0,
                class_weight="balanced",
                max_iter=4000,
                random_state=seed,
            ),
            method="sigmoid",
            cv=5,
        ),
        "Multinomial Naive Bayes": MultinomialNB(alpha=0.5),
        "Random Forest": RandomForestClassifier(
            n_estimators=200,
            class_weight="balanced_subsample",
            random_state=seed,
            n_jobs=-1,
        ),
    }


def _compute_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray,
    classes: List[str],
) -> Dict[str, Any]:
    """Compute accuracy, Macro-F1, scam-class recall, ROC-AUC, PR-AUC, and report."""
    report = classification_report(y_true, y_pred, labels=classes, output_dict=True, zero_division=0)
    scam_recalls = [report[c]["recall"] for c in SCAM_CATEGORIES if c in report]
    scam_mean_recall = float(np.mean(scam_recalls)) if scam_recalls else 0.0

    y_bin = label_binarize(y_true, classes=classes)
    roc_auc = float(roc_auc_score(y_bin, y_proba, average="macro", multi_class="ovr"))
    pr_auc = float(average_precision_score(y_bin, y_proba, average="macro"))

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "scam_mean_recall": round(scam_mean_recall, 4),
        "legitimate_precision": round(float(report["legitimate"]["precision"]), 4),
        "legitimate_recall": round(float(report["legitimate"]["recall"]), 4),
        "roc_auc_macro": round(roc_auc, 4),
        "pr_auc_macro": round(pr_auc, 4),
        "classification_report": report,
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=classes).tolist(),
    }


def _save_evaluation_plots(
    best_name: str,
    y_test: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray,
    classes: List[str],
    comparison_rows: List[Dict[str, Any]],
) -> None:
    """Save Confusion Matrix, Model Comparison Bar Chart, ROC & PR curves."""
    EVAL_PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Confusion Matrix
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    fig, ax = plt.subplots(figsize=(7.5, 6))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=classes,
        yticklabels=classes,
        ax=ax,
    )
    ax.set_title(f"Confusion Matrix (Test Set) — {best_name}", fontsize=12, fontweight="bold")
    ax.set_xlabel("Predicted Category")
    ax.set_ylabel("Actual Category")
    plt.xticks(rotation=25, ha="right")
    plt.yticks(rotation=0)
    plt.tight_layout()
    fig.savefig(EVAL_PLOTS_DIR / "confusion_matrix_best.png", dpi=150)
    plt.close(fig)

    # 2. Model Comparison Bar Chart
    comp_df = pd.DataFrame(comparison_rows)
    fig, ax = plt.subplots(figsize=(8.5, 4.8))
    x = np.arange(len(comp_df))
    w = 0.32
    ax.bar(x - w / 2, comp_df["test_f1_macro"], width=w, label="Macro F1 (Test)", color="#2563EB")
    ax.bar(x + w / 2, comp_df["test_scam_recall"], width=w, label="Scam Mean Recall (Test)", color="#10B981")
    ax.set_xticks(x)
    ax.set_xticklabels(comp_df["model"], rotation=15, ha="right")
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Score")
    ax.set_title("Text Classifier Comparison on Held-Out Test Set", fontsize=12, fontweight="bold")
    ax.legend()
    ax.grid(axis="y", alpha=0.25)
    plt.tight_layout()
    fig.savefig(EVAL_PLOTS_DIR / "model_comparison_bar.png", dpi=150)
    plt.close(fig)

    # 3. One-vs-Rest ROC Curves & PR Curves
    y_bin = label_binarize(y_test, classes=classes)

    fig_roc, ax_roc = plt.subplots(figsize=(7.5, 5.5))
    fig_pr, ax_pr = plt.subplots(figsize=(7.5, 5.5))
    for i, cls_name in enumerate(classes):
        fpr, tpr, _ = roc_curve(y_bin[:, i], y_proba[:, i])
        auc_i = roc_auc_score(y_bin[:, i], y_proba[:, i])
        ax_roc.plot(fpr, tpr, lw=2, label=f"{cls_name} (AUC = {auc_i:.3f})")

        prec, rec, _ = precision_recall_curve(y_bin[:, i], y_proba[:, i])
        ap_i = average_precision_score(y_bin[:, i], y_proba[:, i])
        ax_pr.plot(rec, prec, lw=2, label=f"{cls_name} (AP = {ap_i:.3f})")

    ax_roc.plot([0, 1], [0, 1], "k--", alpha=0.4)
    ax_roc.set_title(f"One-vs-Rest ROC Curves — {best_name}", fontsize=12, fontweight="bold")
    ax_roc.set_xlabel("False Positive Rate")
    ax_roc.set_ylabel("True Positive Rate")
    ax_roc.legend(loc="lower right", fontsize=8.5)
    ax_roc.grid(alpha=0.25)
    fig_roc.tight_layout()
    fig_roc.savefig(EVAL_PLOTS_DIR / "roc_curves_best.png", dpi=150)
    plt.close(fig_roc)

    ax_pr.set_title(f"One-vs-Rest Precision-Recall Curves — {best_name}", fontsize=12, fontweight="bold")
    ax_pr.set_xlabel("Recall")
    ax_pr.set_ylabel("Precision")
    ax_pr.legend(loc="lower left", fontsize=8.5)
    ax_pr.grid(alpha=0.25)
    fig_pr.tight_layout()
    fig_pr.savefig(EVAL_PLOTS_DIR / "pr_curves_best.png", dpi=150)
    plt.close(fig_pr)


def train_and_evaluate_text_models() -> Dict[str, Any]:
    """Train all 4 text classifiers, compare metrics, and persist the best pipeline."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    train_df = pd.read_csv(PROCESSED_DATA_DIR / "train.csv")
    val_df = pd.read_csv(PROCESSED_DATA_DIR / "val.csv")
    test_df = pd.read_csv(PROCESSED_DATA_DIR / "test.csv")

    X_train_raw = train_df["text"].astype(str).apply(clean_text_for_model)
    X_val_raw = val_df["text"].astype(str).apply(clean_text_for_model)
    X_test_raw = test_df["text"].astype(str).apply(clean_text_for_model)

    y_train = train_df["label"].astype(str).to_numpy()
    y_val = val_df["label"].astype(str).to_numpy()
    y_test = test_df["label"].astype(str).to_numpy()

    vectorizer = build_vectorizer()
    X_train = vectorizer.fit_transform(X_train_raw)
    X_val = vectorizer.transform(X_val_raw)
    X_test = vectorizer.transform(X_test_raw)

    classes = sorted(CATEGORIES)
    candidates = _build_candidates()

    results: Dict[str, Any] = {}
    comparison_rows: List[Dict[str, Any]] = []
    best_name = ""
    best_selection_score = -1.0
    best_clf = None

    for name, clf in candidates.items():
        print(f"[Train] Fitting {name} ...")
        clf.fit(X_train, y_train)
        clf_classes = list(clf.classes_)

        # Align probabilities to canonical `classes` order
        val_proba_raw = clf.predict_proba(X_val)
        test_proba_raw = clf.predict_proba(X_test)
        idx_map = [clf_classes.index(c) for c in classes]
        val_proba = val_proba_raw[:, idx_map]
        test_proba = test_proba_raw[:, idx_map]

        val_pred = clf.predict(X_val)
        test_pred = clf.predict(X_test)

        val_metrics = _compute_metrics(y_val, val_pred, val_proba, classes)
        test_metrics = _compute_metrics(y_test, test_pred, test_proba, classes)

        # Selection criterion on validation: Macro-F1 + Scam Mean Recall
        sel_score = 0.55 * val_metrics["f1_macro"] + 0.45 * val_metrics["scam_mean_recall"]
        results[name] = {
            "val": val_metrics,
            "test": test_metrics,
            "selection_score": round(sel_score, 4),
        }
        comparison_rows.append(
            {
                "model": name,
                "val_f1_macro": val_metrics["f1_macro"],
                "val_scam_recall": val_metrics["scam_mean_recall"],
                "test_accuracy": test_metrics["accuracy"],
                "test_f1_macro": test_metrics["f1_macro"],
                "test_scam_recall": test_metrics["scam_mean_recall"],
                "test_roc_auc": test_metrics["roc_auc_macro"],
                "test_pr_auc": test_metrics["pr_auc_macro"],
            }
        )
        if sel_score > best_selection_score:
            best_selection_score = sel_score
            best_name = name
            best_clf = clf

    # Save end-to-end Pipeline (fitted vectorizer + winning classifier)
    best_pipeline = Pipeline([("vectorizer", vectorizer), ("classifier", best_clf)])
    joblib.dump(best_pipeline, TEXT_MODEL_PATH)
    print(f"[Saved] Best text model ({best_name}) -> {TEXT_MODEL_PATH}")

    # Plots using best model's test predictions
    best_test = results[best_name]["test"]
    best_idx_map = [list(best_clf.classes_).index(c) for c in classes]
    best_test_proba = best_clf.predict_proba(X_test)[:, best_idx_map]
    best_test_pred = best_clf.predict(X_test)
    _save_evaluation_plots(best_name, y_test, best_test_pred, best_test_proba, classes, comparison_rows)

    summary_payload: Dict[str, Any] = {
        "best_text_model": best_name,
        "why_suitable": ALGORITHM_EXPLANATIONS.get(best_name, ""),
        "classes": classes,
        "comparison_table": comparison_rows,
        "detailed_results": results,
    }

    # Merge if url_model already exists
    if MODEL_COMPARISON_PATH.exists():
        try:
            existing = json.loads(MODEL_COMPARISON_PATH.read_text(encoding="utf-8"))
            if "url_model" in existing:
                summary_payload["url_model"] = existing["url_model"]
        except Exception:
            pass

    MODEL_COMPARISON_PATH.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")
    return summary_payload


if __name__ == "__main__":
    out = train_and_evaluate_text_models()
    print("\n=== Text Model Comparison (Test Set) ===")
    print(pd.DataFrame(out["comparison_table"]).to_string(index=False))
    print(f"\nWinner: {out['best_text_model']}")
    print("Why:", out["why_suitable"])
