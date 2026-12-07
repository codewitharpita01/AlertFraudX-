# AlertFraudX Dataset Documentation

This document details all datasets used to train, validate, and test AlertFraudX, including public sources, synthetic/augmented data disclosure, class distributions, anti-leakage controls, and known limitations.

---

## 1. Message Classification Dataset (5 Classes)

**Total deduplicated messages:** `3,910`  
**Splits:** `train = 2,699` | `val = 465` | `test = 746`  
**Cross-split text overlap:** `0` (verified via normalized-text assertion before saving)

### Class Distribution

| Class ID | Description | Train | Val | Test | Total |
|---|---|---:|---:|---:|---:|
| `legitimate` | Safe SMS, bank alerts, genuine job offers, official portal notices | 858 | 172 | 233 | 1,263 |
| `fake_job` | Fake job/internship postings & registration-fee scams | 663 | 101 | 189 | 953 |
| `phishing_url` | Phishing messages, KYC/bank suspension lures, malicious link spam | 579 | 104 | 149 | 832 |
| `scholarship_govt` | Fake scholarship & government yojana/Aadhaar/OTP scams | 302 | 43 | 88 | 433 |
| `task_scam` | Online like/subscribe/Telegram prepaid task scams | 297 | 45 | 87 | 429 |
| **Total** | | **2,699** | **465** | **746** | **3,910** |

### Source Breakdown

| Source | Type | Count | Share | How Mapped |
|---|---|---:|---:|---|
| `uci_sms_spam` | Public (UCI SMS Spam Collection) | 842 | 21.5% | `ham` -> `legitimate`; job-related `spam` -> `fake_job`; other `spam` -> `phishing_url` |
| `emscad_fake_jobs` | Public (EMSCAD via `gplsi/fake_job_postings_balanced_en`) | 612 | 15.7% | `fraudulent=1` -> `fake_job`; `fraudulent=0` -> `legitimate` |
| `synthetic_augmented` | Synthetic + Augmented (`src/preprocessing/synthetic_generator.py`) | 2,456 | 62.8% | Parameterized EN & Hinglish templates across all 5 classes + hard-negative `legitimate` samples |

---

## 2. Lexical URL Dataset (Binary Classification)

**Total deduplicated URLs:** `7,508` (`3,862` phishing/malicious [`1`], `3,646` benign/legitimate [`0`])  
**Splits:** `train = 5,255` | `val = 1,126` | `test = 1,127`

| Source | Type | Count | Notes |
|---|---|---:|---|
| `public_malicious_urls` | Public (`faizann24/Using-machine-learning-to-detect-malicious-URLs`) | 6,972 | Balanced sample of labeled malicious and benign URLs |
| `openphish_feed` | Public Threat Feed (`openphish.com/feed.txt`) | 300 | Active community-reported phishing URLs |
| `curated_trusted_urls` | Curated Reference | 146 | Official Indian `.gov.in`, bank, job-portal, and major safe domains |
| `synthetic_indian_phish` | Synthetic | 90 | Lookalike/typosquatted Indian gov/bank/scholarship URLs (`gov-in`, `sb1`, `sch0larships`, shorteners, IP hosts) |

---

## 3. Synthetic Data Disclosure & Anti-Leakage Design

- **Why synthetic data is used:** Public datasets cover general English SMS spam and Western job postings, but lack Indian-context **online task scams** (`task_scam`), **fake scholarships/government schemes** (`scholarship_govt`), **Hinglish scam wording** (`"ghar baithe"`, `"turant"`, `"khata"`), and **hard-negative legitimate alerts** (real OTPs, official `scholarships.gov.in` notices).
- **Augmentations applied:** Controlled spelling typos, mixed casing, extra spaces, emojis, and SMS / WhatsApp / Email format wrappers.
- **Anti-leakage controls:**
  1. Exact & normalized-whitespace deduplication is executed **before** any split.
  2. Public records use stratified splitting (`70% / 15% / 15%`).
  3. Synthetic records carry a `template_group` identifier and are split **strictly by `template_group`** so variations of the same template never appear across both training and evaluation splits.

---

## 4. Known Limitations

1. **Synthetic share (58.5%):** Classes without public datasets (`task_scam`, `scholarship_govt`) rely on template-based generation, so real-world attackers using completely novel phrasing outside training vocabulary may score lower confidence unless caught by character n-grams or lexical rules.
2. **Language scope:** Covers English and Romanized Hinglish; Devanagari or regional scripts are not included in the current training corpus.
3. **Lexical URL analysis only:** URL classification inspects string structure and domain similarity only—it does not verify live DNS/WHOIS/SSL certificates or page content (by design, for user safety and zero outbound requests).
