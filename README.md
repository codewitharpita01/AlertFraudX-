# AlertFraudX — Real-Time Fraud & Scam Detection System

**AlertFraudX** is a real-time fraud, scam, and phishing detection web application built as a Data Science final-year project. It inspects user-submitted **messages** (SMS, WhatsApp, Email, English & Hinglish) and **URLs** (lexical analysis only — never opening or fetching links), classifies risk as **LOW (SAFE) / MEDIUM (SUSPICIOUS) / HIGH (HIGH RISK)**, explains **why** in plain language, and provides category-specific safety recommendations.

---

## 1. Key Features

- **5-Class Scam Detection:**
  1. Fake Job / Internship Offers (`fake_job`)
  2. Work-From-Home & Online Task Scams (`task_scam`)
  3. Fake Scholarship & Government Scheme Scams (`scholarship_govt`)
  4. Phishing Messages & Suspicious URLs (`phishing_url`)
  5. Legitimate / Safe Messages (`legitimate`)
- **Hybrid Risk Engine:** Combines a TF-IDF (`word (1,2)` + `char_wb (3,5)`) ML classifier, an English + Hinglish rule-based warning-sign detector, and a dedicated 18-feature lexical URL classifier with typosquatting detection.
- **Transparent Explainability:** Displays top contributing ML tokens, HTML-escaped highlighted message triggers, plain-language warning explanations, and India-specific safety guidance (`cybercrime.gov.in`, helpline `1930`).
- **Privacy & Safety by Design:**
  - Never opens, resolves, or fetches submitted URLs.
  - Masks sensitive PII (phone numbers, emails, 12-digit Aadhaar, PAN, card/bank numbers, OTPs) before saving to SQLite.
  - Offers a **Privacy Mode** toggle (*"Don't save to history"*) and uses parameterized SQL queries (`?` placeholders).

---

## 2. Project Structure

```text
AlertFraudX/
├── .streamlit/config.toml              # Dark navy enterprise UI theme
├── app/
│   ├── main.py                         # Streamlit entry point & sidebar navigation
│   ├── components/ui_helpers.py        # Shared UI components, badges & chart styling
│   └── pages_view/                     # Dashboard, Message, URL, Result, History, About
├── data/
│   ├── raw/                            # Cached public datasets
│   ├── synthetic/                      # Generated synthetic/augmented corpus
│   └── processed/                      # Deduplicated train/val/test CSVs + dataset_stats.json
├── docs/
│   ├── ARCHITECTURE.md                 # Hybrid risk formulas, thresholds, security design
│   └── DATASET.md                      # Sources, class counts, synthetic disclosure, limitations
├── models/
│   ├── text_model.joblib               # Winning text classification pipeline
│   ├── url_model.joblib                # Winning lexical URL Random Forest model
│   ├── model_comparison.json           # Validation & test metrics across all candidates
│   └── evaluation_plots/               # Confusion matrices, ROC & Precision-Recall curves
├── src/
│   ├── config.py                       # Paths, categories, thresholds, trusted domains
│   ├── preprocessing/                  # Data preparation, synthetic generator, text cleaner
│   ├── features/                       # Warning-sign rules & 18 lexical URL features
│   ├── models/                         # Training scripts & unified FraudPredictor
│   ├── explain/                        # Token attribution, HTML highlighting, safety advice
│   └── database/                       # PII masker & parameterized SQLite history store
├── tests/                              # Pytest unit & integration tests
├── TESTING.md                          # 22 sample test cases (messages + URLs)
└── requirements.txt
```

---

## 3. Dataset Transparency & Model Benchmarks

- **Message Corpus (`3,910` deduplicated rows, `0` cross-split overlap):**
  - Public: **UCI SMS Spam Collection** (`842` rows) and **EMSCAD Fake Job Postings** (`612` rows via `gplsi/fake_job_postings_balanced_en`).
  - **Synthetic & Augmented Disclosure (`62.81%` / `2,456` rows):** Because no public dataset covers Indian online task scams, fake scholarship/government scheme scams, or Hinglish lures, these classes (plus hard-negative legitimate alerts and formal offer letters) are generated via `src/preprocessing/synthetic_generator.py` and split strictly by `template_group` to prevent leakage. Full details are documented in [docs/DATASET.md](docs/DATASET.md).
- **URL Corpus (`7,508` deduplicated URLs):** Public malicious/benign URL dataset (`6,972`), OpenPhish feed (`300`), curated trusted `.gov.in`/official URLs (`146`), and Indian lookalike phishing URLs (`90`).

### Held-Out Test Set Model Comparison

| Model | Test Accuracy | Test Macro-F1 | Test Scam Recall | Test ROC-AUC |
|---|---:|---:|---:|---:|
| Logistic Regression | 0.8592 | 0.8273 | 0.7693 | 0.9864 |
| Linear SVM (Calibrated) | 0.7587 | 0.6541 | 0.5853 | 0.9773 |
| **Multinomial Naive Bayes (Selected)** | **0.8351** | **0.8283** | **0.8255** | **0.9812** |
| Random Forest | 0.7158 | 0.6523 | 0.6104 | 0.9803 |

- **Lexical URL Classifier (`URL Random Forest`):** `Test Accuracy = 0.8092`, `Test F1 = 0.8145`, `Phishing Recall = 0.8138`, `ROC-AUC = 0.8949`.

---

## 4. Setup & Run Instructions

### 1) Create / Activate Virtual Environment & Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2) Prepare Data & Train Models *(optional — pre-trained models are included in `models/`)*
```powershell
python -m src.preprocessing.data_preparation
python -m src.models.train_text_models
python -m src.models.train_url_model
```

### 3) Run the Web Application
```powershell
streamlit run app/main.py
```
Open **http://localhost:8501** in your browser.

### 4) Run Unit & Integration Tests
```powershell
pytest -v
```

---

## Disclaimer
> *This is an ML-based estimate, not a verified fact. Verify through official websites/helplines.*
