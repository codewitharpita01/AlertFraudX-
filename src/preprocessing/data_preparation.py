"""Data preparation pipeline for AlertFraudX.

Downloads public labelled datasets (UCI SMS Spam Collection, EMSCAD Fake Job
Postings mirror, public malicious/phishing URL dataset), generates clearly
labelled synthetic + augmented data for uncovered Indian/Hinglish/task/
scholarship scam categories, deduplicates BEFORE splitting, performs stratified
and group-aware (zero template leakage) train/val/test splits, and exports
dataset statistics.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import requests
from sklearn.model_selection import train_test_split

from src.config import (
    CATEGORIES,
    PROCESSED_DATA_DIR,
    RAW_DATA_DIR,
    SYNTHETIC_DATA_DIR,
)
from src.preprocessing.synthetic_generator import (
    generate_synthetic_messages,
    generate_synthetic_urls,
)

REQUEST_TIMEOUT = 30


def _normalize_for_dedup(text: str) -> str:
    """Normalize whitespace and case solely for exact/near-duplicate removal."""
    return re.sub(r"\s+", " ", str(text).strip().lower())


def _download_bytes(urls: List[str], dest_path: Path) -> Optional[Path]:
    """Download from the first reachable mirror into dest_path, or reuse cached file."""
    if dest_path.exists() and dest_path.stat().st_size > 0:
        print(f"[Cache] Using existing file: {dest_path}")
        return dest_path

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    for url in urls:
        try:
            print(f"[Download] Fetching {url} ...")
            resp = requests.get(url, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
            dest_path.write_bytes(resp.content)
            print(f"[Download] Saved -> {dest_path} ({len(resp.content):,} bytes)")
            return dest_path
        except Exception as exc:
            print(f"[Warn] Failed {url}: {exc}")
    return None


def load_uci_sms_spam(max_ham: int = 450, max_spam: int = 450, seed: int = 42) -> pd.DataFrame:
    """Load UCI SMS Spam Collection and map into AlertFraudX schema."""
    zip_path = _download_bytes(
        ["https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"],
        RAW_DATA_DIR / "uci_sms_spam.zip",
    )

    df: Optional[pd.DataFrame] = None
    if zip_path is not None:
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                with zf.open("SMSSpamCollection") as f:
                    df = pd.read_csv(f, sep="\t", header=None, names=["raw_label", "text"], encoding="utf-8")
        except Exception as exc:
            print(f"[Warn] Could not extract UCI zip ({exc}), trying TSV mirror...")

    if df is None:
        tsv_path = _download_bytes(
            ["https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv"],
            RAW_DATA_DIR / "uci_sms.tsv",
        )
        if tsv_path is not None:
            df = pd.read_csv(tsv_path, sep="\t", header=None, names=["raw_label", "text"], encoding="utf-8")

    if df is None or df.empty:
        print("[Warn] UCI SMS dataset unavailable; continuing without it.")
        return pd.DataFrame(columns=["text", "label", "source", "channel", "is_synthetic", "template_group"])

    job_kw = re.compile(r"\b(job|vacancy|hiring|salary|work from home|recruit|career)\b", re.I)

    ham_df = df[df["raw_label"] == "ham"].sample(
        n=min(max_ham, int((df["raw_label"] == "ham").sum())), random_state=seed
    ).copy()
    ham_df["label"] = "legitimate"

    spam_pool = df[df["raw_label"] == "spam"]
    spam_df = spam_pool.sample(
        n=min(max_spam, len(spam_pool)), random_state=seed
    ).copy()
    spam_df["label"] = spam_df["text"].apply(
        lambda t: "fake_job" if job_kw.search(str(t)) else "phishing_url"
    )

    combined = pd.concat([ham_df, spam_df], ignore_index=True)
    combined["source"] = "uci_sms_spam"
    combined["channel"] = "sms"
    combined["is_synthetic"] = 0
    combined["template_group"] = [f"uci_{i}" for i in range(len(combined))]
    return combined[["text", "label", "source", "channel", "is_synthetic", "template_group"]]


def _fetch_emscad_huggingface(dest_path: Path) -> Optional[Path]:
    """Fetch balanced EMSCAD English subset via Hugging Face Datasets Server API."""
    if dest_path.exists() and dest_path.stat().st_size > 0:
        print(f"[Cache] Using existing file: {dest_path}")
        return dest_path

    base_url = "https://datasets-server.huggingface.co/rows"
    all_rows: List[Dict[str, object]] = []
    offset = 0
    batch_size = 100
    print("[Download] Fetching EMSCAD (gplsi/fake_job_postings_balanced_en) from Hugging Face...")
    try:
        while True:
            resp = requests.get(
                base_url,
                params={
                    "dataset": "gplsi/fake_job_postings_balanced_en",
                    "config": "default",
                    "split": "train",
                    "offset": offset,
                    "length": batch_size,
                },
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            payload = resp.json()
            batch = [item["row"] for item in payload.get("rows", [])]
            if not batch:
                break
            all_rows.extend(batch)
            num_total = payload.get("num_rows_total", 0)
            offset += len(batch)
            if num_total and offset >= num_total:
                break
        if all_rows:
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            pd.DataFrame(all_rows).to_csv(dest_path, index=False, encoding="utf-8")
            print(f"[Download] Saved -> {dest_path} ({len(all_rows)} rows)")
            return dest_path
    except Exception as exc:
        print(f"[Warn] Hugging Face EMSCAD fetch failed: {exc}")
    return None


def load_emscad_fake_jobs(max_fraud: int = 450, max_legit: int = 250, seed: int = 42) -> pd.DataFrame:
    """Load EMSCAD Fake Job Postings dataset from open Hugging Face mirror."""
    csv_path = _fetch_emscad_huggingface(RAW_DATA_DIR / "emscad_fake_job_postings.csv")
    if csv_path is None:
        print("[Warn] EMSCAD Fake Job Postings unavailable; continuing without it.")
        return pd.DataFrame(columns=["text", "label", "source", "channel", "is_synthetic", "template_group"])

    df = pd.read_csv(csv_path, low_memory=False)
    df["fraudulent"] = pd.to_numeric(df["fraudulent"], errors="coerce")
    required_cols = {"title", "description", "fraudulent"}
    if not required_cols.issubset(df.columns):
        print(f"[Warn] Unexpected EMSCAD schema: {list(df.columns)}")
        return pd.DataFrame(columns=["text", "label", "source", "channel", "is_synthetic", "template_group"])

    def _format_job(row: pd.Series) -> str:
        title = str(row.get("title") or "").strip()
        salary = str(row.get("salary_range") or "").strip()
        desc = str(row.get("description") or "").strip()[:360]
        req = str(row.get("requirements") or "").strip()[:180]
        parts = [f"Job Title: {title}"]
        if salary and salary.lower() not in {"nan", "none"}:
            parts.append(f"Salary: {salary}")
        if desc and desc.lower() not in {"nan", "none"}:
            parts.append(desc)
        if req and req.lower() not in {"nan", "none"}:
            parts.append(f"Requirements: {req}")
        return " | ".join(parts)

    fraud_pool = df[df["fraudulent"] == 1]
    fraud_df = fraud_pool.sample(n=min(max_fraud, len(fraud_pool)), random_state=seed).copy()
    legit_pool = df[df["fraudulent"] == 0]
    legit_df = legit_pool.sample(n=min(max_legit, len(legit_pool)), random_state=seed).copy()

    fraud_df["label"] = "fake_job"
    legit_df["label"] = "legitimate"

    combined = pd.concat([fraud_df, legit_df], ignore_index=True)
    combined["text"] = combined.apply(_format_job, axis=1)
    combined = combined[combined["text"].str.len() > 25].copy()
    combined["source"] = "emscad_fake_jobs"
    combined["channel"] = "email"
    combined["is_synthetic"] = 0
    combined["template_group"] = [f"emscad_{i}" for i in range(len(combined))]
    return combined[["text", "label", "source", "channel", "is_synthetic", "template_group"]]


def prepare_url_dataset(max_per_class: int = 3500, seed: int = 42) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Prepare deduplicated, stratified URL dataset from public + Indian-context URLs."""
    public_frames: List[pd.DataFrame] = []

    url_csv = _download_bytes(
        [
            "https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv",
            "https://raw.githubusercontent.com/incertum/cyber-matrix-ai/master/Malicious-URL-Detection-Deep-Learning/data/url_data.csv",
        ],
        RAW_DATA_DIR / "public_malicious_urls.csv",
    )
    if url_csv is not None:
        try:
            raw_urls = pd.read_csv(url_csv)
            if {"url", "label"}.issubset(raw_urls.columns):
                raw_urls = raw_urls.dropna(subset=["url", "label"]).copy()
                raw_urls["binary_label"] = raw_urls["label"].astype(str).str.lower().map(
                    lambda v: 1 if v in {"bad", "1", "phishing", "malicious", "true"} else 0
                )
                bad = raw_urls[raw_urls["binary_label"] == 1].sample(
                    n=min(max_per_class, int((raw_urls["binary_label"] == 1).sum())),
                    random_state=seed,
                )
                good = raw_urls[raw_urls["binary_label"] == 0].sample(
                    n=min(max_per_class, int((raw_urls["binary_label"] == 0).sum())),
                    random_state=seed,
                )
                pub = pd.concat([bad, good], ignore_index=True)[["url", "binary_label"]].rename(
                    columns={"binary_label": "label"}
                )
                # Ensure scheme prefix for consistent URL parsing
                pub["url"] = pub["url"].astype(str).apply(
                    lambda u: u if u.startswith(("http://", "https://")) else f"http://{u}"
                )
                pub["source"] = "public_malicious_urls"
                public_frames.append(pub)
        except Exception as exc:
            print(f"[Warn] Failed parsing public URL CSV: {exc}")

    # Also include active OpenPhish community feed (public threat intel)
    openphish_txt = _download_bytes(
        ["https://openphish.com/feed.txt"],
        RAW_DATA_DIR / "openphish_feed.txt",
    )
    if openphish_txt is not None:
        try:
            lines = [
                ln.strip()
                for ln in openphish_txt.read_text(encoding="utf-8", errors="ignore").splitlines()
                if ln.strip().startswith(("http://", "https://"))
            ]
            if lines:
                op_df = pd.DataFrame({"url": lines[:500], "label": 1, "source": "openphish_feed"})
                public_frames.append(op_df)
        except Exception as exc:
            print(f"[Warn] Failed parsing OpenPhish feed: {exc}")

    # Add curated Indian-context phishing & trusted URLs
    synth_urls = generate_synthetic_urls(seed=seed)
    all_urls = pd.concat(public_frames + [synth_urls], ignore_index=True)
    all_urls["url_norm"] = all_urls["url"].astype(str).str.strip().str.lower()
    all_urls = all_urls.drop_duplicates(subset=["url_norm"]).drop(columns=["url_norm"]).reset_index(drop=True)

    train_df, temp_df = train_test_split(
        all_urls, test_size=0.30, stratify=all_urls["label"], random_state=seed
    )
    val_df, test_df = train_test_split(
        temp_df, test_size=0.50, stratify=temp_df["label"], random_state=seed
    )
    return (
        train_df.reset_index(drop=True),
        val_df.reset_index(drop=True),
        test_df.reset_index(drop=True),
    )


def _split_synthetic_by_template_group(
    synth_df: pd.DataFrame, seed: int = 42
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split synthetic records by template_group so no template leaks across splits."""
    train_parts, val_parts, test_parts = [], [], []

    for idx, label in enumerate(CATEGORIES):
        rng = np.random.default_rng(seed + idx * 101)
        sub = synth_df[synth_df["label"] == label]
        groups = sorted(sub["template_group"].unique().tolist())
        rng.shuffle(groups)
        n_groups = len(groups)
        # With 10 template groups per class: 7 train, 1-2 val, 2 test
        n_test = max(1, round(n_groups * 0.20))
        n_val = max(1, round(n_groups * 0.10))
        test_g = set(groups[:n_test])
        val_g = set(groups[n_test : n_test + n_val])
        train_g = set(groups[n_test + n_val :])

        train_parts.append(sub[sub["template_group"].isin(train_g)])
        val_parts.append(sub[sub["template_group"].isin(val_g)])
        test_parts.append(sub[sub["template_group"].isin(test_g)])

    return (
        pd.concat(train_parts, ignore_index=True),
        pd.concat(val_parts, ignore_index=True),
        pd.concat(test_parts, ignore_index=True),
    )


def prepare_all_datasets(seed: int = 42) -> Dict[str, object]:
    """Execute full data preparation pipeline and save processed datasets + stats."""
    RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
    SYNTHETIC_DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Public message datasets
    uci_df = load_uci_sms_spam(max_ham=450, max_spam=450, seed=seed)
    emscad_df = load_emscad_fake_jobs(max_fraud=450, max_legit=250, seed=seed)
    public_df = pd.concat([uci_df, emscad_df], ignore_index=True)

    # 2. Synthetic + augmented message dataset
    synth_df = generate_synthetic_messages(samples_per_template=45, seed=seed)
    synth_path = SYNTHETIC_DATA_DIR / "synthetic_messages.csv"
    synth_df.to_csv(synth_path, index=False, encoding="utf-8")

    # 3. Global deduplication BEFORE splitting (keep public rows over synthetic if clash)
    combined_all = pd.concat([public_df, synth_df], ignore_index=True)
    combined_all["norm_text"] = combined_all["text"].apply(_normalize_for_dedup)
    combined_all = combined_all[combined_all["norm_text"].str.len() >= 8].copy()
    combined_all = combined_all.drop_duplicates(subset=["norm_text"]).drop(columns=["norm_text"]).reset_index(drop=True)

    pub_clean = combined_all[combined_all["is_synthetic"] == 0].copy()
    syn_clean = combined_all[combined_all["is_synthetic"] == 1].copy()

    # 4. Split public records stratified (route ultra-rare <4 classes safely to train);
    #    split synthetic records grouped by template_group
    class_counts = pub_clean["label"].value_counts()
    rare_labels = set(class_counts[class_counts < 4].index.tolist())
    pub_rare = pub_clean[pub_clean["label"].isin(rare_labels)]
    pub_strat = pub_clean[~pub_clean["label"].isin(rare_labels)]

    if len(pub_strat) >= 12 and pub_strat["label"].nunique() >= 2:
        pub_train, pub_temp = train_test_split(
            pub_strat, test_size=0.30, stratify=pub_strat["label"], random_state=seed
        )
        # Ensure val/test split also has >=2 samples per class
        temp_counts = pub_temp["label"].value_counts()
        if (temp_counts < 2).any():
            pub_val, pub_test = train_test_split(pub_temp, test_size=0.50, random_state=seed)
        else:
            pub_val, pub_test = train_test_split(
                pub_temp, test_size=0.50, stratify=pub_temp["label"], random_state=seed
            )
        pub_train = pd.concat([pub_train, pub_rare], ignore_index=True)
    else:
        pub_train, pub_val, pub_test = pub_clean.copy(), pub_clean.iloc[0:0], pub_clean.iloc[0:0]

    syn_train, syn_val, syn_test = _split_synthetic_by_template_group(syn_clean, seed=seed)

    train_df = pd.concat([pub_train, syn_train], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    val_df = pd.concat([pub_val, syn_val], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    test_df = pd.concat([pub_test, syn_test], ignore_index=True).sample(frac=1.0, random_state=seed).reset_index(drop=True)

    # 5. Verify zero overlap across splits
    train_norms = set(train_df["text"].apply(_normalize_for_dedup))
    val_norms = set(val_df["text"].apply(_normalize_for_dedup))
    test_norms = set(test_df["text"].apply(_normalize_for_dedup))
    assert len(train_norms & val_norms) == 0, "Leakage detected between train and val!"
    assert len(train_norms & test_norms) == 0, "Leakage detected between train and test!"
    assert len(val_norms & test_norms) == 0, "Leakage detected between val and test!"

    train_df.to_csv(PROCESSED_DATA_DIR / "train.csv", index=False, encoding="utf-8")
    val_df.to_csv(PROCESSED_DATA_DIR / "val.csv", index=False, encoding="utf-8")
    test_df.to_csv(PROCESSED_DATA_DIR / "test.csv", index=False, encoding="utf-8")

    # 6. Prepare URL datasets
    url_train, url_val, url_test = prepare_url_dataset(seed=seed)
    url_train.to_csv(PROCESSED_DATA_DIR / "url_train.csv", index=False, encoding="utf-8")
    url_val.to_csv(PROCESSED_DATA_DIR / "url_val.csv", index=False, encoding="utf-8")
    url_test.to_csv(PROCESSED_DATA_DIR / "url_test.csv", index=False, encoding="utf-8")

    # 7. Export transparent statistics
    full_msg = pd.concat([train_df, val_df, test_df], ignore_index=True)
    stats = {
        "messages": {
            "total": int(len(full_msg)),
            "splits": {"train": int(len(train_df)), "val": int(len(val_df)), "test": int(len(test_df))},
            "by_class": full_msg["label"].value_counts().to_dict(),
            "train_by_class": train_df["label"].value_counts().to_dict(),
            "val_by_class": val_df["label"].value_counts().to_dict(),
            "test_by_class": test_df["label"].value_counts().to_dict(),
            "by_source": full_msg["source"].value_counts().to_dict(),
            "synthetic_ratio": round(float(full_msg["is_synthetic"].mean()), 4),
            "cross_split_overlap": 0,
        },
        "urls": {
            "total": int(len(url_train) + len(url_val) + len(url_test)),
            "splits": {"train": int(len(url_train)), "val": int(len(url_val)), "test": int(len(url_test))},
            "by_label": pd.concat([url_train, url_val, url_test])["label"].value_counts().to_dict(),
            "by_source": pd.concat([url_train, url_val, url_test])["source"].value_counts().to_dict(),
        },
    }

    stats_path = PROCESSED_DATA_DIR / "dataset_stats.json"
    stats_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    return stats


if __name__ == "__main__":
    summary = prepare_all_datasets()
    print("\n=== AlertFraudX Dataset Preparation Summary ===")
    print(json.dumps(summary, indent=2))
