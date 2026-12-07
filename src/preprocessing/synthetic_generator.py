"""Synthetic and augmented dataset generator for AlertFraudX.

Generates realistic, diverse English and Hinglish messages across SMS, WhatsApp,
and Email formats for scam classes lacking clean public datasets (task_scam,
scholarship_govt, Indian fake_job, Indian phishing_url) as well as hard-negative
legitimate messages.

Anti-leakage guarantee:
Every generated record carries a `template_group` ID. Splitting is performed at
the `template_group` level so variations of the same template never cross
between train, validation, and test splits.
"""

from __future__ import annotations

import random
import re
from typing import Dict, List, Tuple

import pandas as pd

# Slot pools for combinatorial diversity
COMPANIES_FAKE = [
    "TCS Global HR", "Infosys Hiring Cell", "Amazon India Careers",
    "Flipkart Logistics Desk", "Reliance Jio Recruitment", "Wipro Talent Desk",
    "Meesho Partner HR", "HDFC Careers Wing", "Tata Digital Staffing",
]
COMPANIES_REAL = [
    "Infosys Campus Recruitment", "TCS NextStep", "Zoho Careers",
    "Microsoft University Recruiting", "NPTEL Internship Portal",
]
ROLES = [
    "Data Entry Executive", "Remote Customer Support", "Back Office Associate",
    "Junior Python Intern", "Part-Time Reviewer", "Operations Coordinator",
]
FEES = ["Rs 499", "₹799", "INR 999", "Rs. 1,499", "₹350", "Rs 2500"]
HIGH_SALARIES = [
    "Rs 45,000/month", "₹65,000 per month", "Rs 3,500 daily",
    "₹5,000 to ₹8,000 per day", "Rs 80,000/month work from home",
]
TASK_PLATFORMS = ["YouTube", "Instagram", "Google Maps", "Amazon", "Telegram"]
SCHOLARSHIPS = [
    "PM Vidya Lakshmi Scholarship 2026",
    "National Merit Yuva Yojana",
    "AICTE Laptop & Cash Assistance Scheme",
    "Digital India Student Grant",
    "State Pragati Scholarship Bonus",
]
BANKS = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Paytm Payments", "PNB"]
SCAM_URLS = [
    "http://sbi-kyc-update-verify.xyz/login",
    "https://bit.ly/claim-bonus-now99",
    "http://192.168.45.12/verify-aadhaar",
    "https://scholarships-gov-in.top/claim",
    "http://pm-yojana-free-claim.click/apply",
    "https://tinyurl.com/hr-offer-fee",
    "http://hdfc-reward-points.icu/redeem",
    "https://naukri-offer-desk.online/register",
    "http://telegram-task-earn.vip/join",
    "https://uidai-update-kyc.club/verify",
]
SAFE_DOMAINS = [
    "https://scholarships.gov.in",
    "https://www.ncs.gov.in",
    "https://uidai.gov.in",
    "https://www.onlinesbi.sbi",
    "https://internshala.com",
    "https://www.naukri.com",
]
TELEGRAM_HANDLES = ["@hr_desk_2026", "@daily_task_pay", "@yojana_help99", "@hr_recruiter_in"]
EMOJIS_URGENT = ["🚨", "⚠️", "🔥", "🎉", "💰", "👇", "✅", "💼", "🎓", "📢"]

# Controlled typo substitutions to teach char-ngram robustness
TYPO_MAP = {
    "registration": ["registraton", "registartion", "regstration"],
    "scholarship": ["scholership", "schollarship", "scolarship"],
    "government": ["goverment", "govrnment", "govt"],
    "immediately": ["immediatly", "imediately", "turant"],
    "account": ["acount", "accnt", "acct"],
    "verify": ["varify", "verfy", "ver1fy"],
    "whatsapp": ["whastapp", "whtsapp", "whatsap"],
    "congratulations": ["congratulation", "congrts", "congrats"],
    "aadhaar": ["aadhar", "adhar", "aadhaar"],
    "salary": ["salry", "salery", "sallary"],
    "bonus": ["bonas", "b0nus", "bonuss"],
    "suspended": ["suspendd", "suspnded", "blocked"],
}


def _apply_noise(text: str, rng: random.Random, level: float = 0.35) -> str:
    """Apply realistic typos, casing jitter, spacing noise, and optional emojis."""
    out = text

    # 1. Occasional controlled typos
    if rng.random() < level:
        for word, variants in TYPO_MAP.items():
            if re.search(rf"\b{word}\b", out, flags=re.IGNORECASE) and rng.random() < 0.45:
                replacement = rng.choice(variants)
                out = re.sub(rf"\b{word}\b", replacement, out, count=1, flags=re.IGNORECASE)

    # 2. Mixed casing
    r_case = rng.random()
    if r_case < 0.12:
        out = out.upper()
    elif r_case < 0.25:
        out = out.lower()

    # 3. Extra spaces
    if rng.random() < 0.25:
        out = re.sub(r" ", lambda m: "  " if rng.random() < 0.25 else " ", out)

    # 4. Emojis
    if rng.random() < 0.35:
        e1 = rng.choice(EMOJIS_URGENT)
        e2 = rng.choice(EMOJIS_URGENT)
        out = f"{e1} {out} {e2}"

    return out.strip()


def _wrap_channel(text: str, rng: random.Random) -> Tuple[str, str]:
    """Wrap message in SMS, WhatsApp, or Email style and return (wrapped, channel)."""
    choice = rng.choice(["sms", "whatsapp", "email"])
    if choice == "whatsapp":
        prefix = rng.choice(["", "[Forwarded] ", "*Important Notice*\n"])
        return f"{prefix}{text}", "whatsapp"
    if choice == "email":
        subj = rng.choice(["Urgent Update", "Official Notification", "Action Required", "Application Status"])
        return f"Subject: {subj}\n\n{text}", "email"
    return text, "sms"


def _build_templates() -> Dict[str, List[Tuple[str, str]]]:
    """Return mapping: label -> list of (template_group_id, template_string)."""
    return {
        "fake_job": [
            ("fj_01", "Congratulations! You are shortlisted for {role} at {company}. Salary {salary}. Pay refundable registration fee of {fee} today to confirm seat: {url}"),
            ("fj_02", "Urgent hiring! {company} offering WFH {role} {salary}, no interview required. Deposit {fee} for ID card & laptop dispatch. Message {tg} now."),
            ("fj_03", "Dear candidate, your resume is selected for {role} ({salary}). Complete mandatory training fee {fee} within 24 hours at {url} or offer will cancel."),
            ("fj_04", "Badhai ho! {company} me {role} ki naukri pakki hui hai. Mahina {salary} milega. Joining letter ke liye sirf {fee} registration charge bheje {url} par."),
            ("fj_05", "Direct joining {company} internship! Stipend {salary}. Send Aadhaar, PAN and {fee} security deposit on WhatsApp {tg} immediately."),
            ("fj_06", "Part time/full time job alert: {role} needed urgently. Earn {salary}. Pay verification charge {fee} to unlock offer letter: {url}"),
            ("fj_07", "Aapka selection {company} me ho gaya hai. Bina interview joining, salary {salary}. Turant {fee} processing fee jama kare aur form bhare {url}"),
            ("fj_08", "HR Desk Notice: Limited slots left for {role} at {company}. Pay {fee} refundable bond amount via UPI to get joining kit today."),
            ("fj_09", "Work from home job {company}: 2 hours daily, guaranteed {salary}. First pay {fee} portal activation fee on {url}."),
            ("fj_10", "Final reminder from {company} recruitment: Submit {fee} document verification fee before 6 PM to receive appointment letter."),
            ("fj_11", "Congratulations! You have been selected for the {company} AI/ML Internship 2026. Monthly stipend Rs 25,000. To confirm your internship, complete your registration by paying {fee}. Last date for confirmation is today."),
            ("fj_12", "You are selected for a remote summer internship at {company} with {salary} stipend. Pay {fee} confirmation charge before midnight to lock your seat."),
            ("fj_13", "Campus Selection Alert: Shortlisted for {role} internship at {company}. Stipend Rs 20,000/month. Complete enrollment by paying {fee} today; offer expires tonight."),
        ],
        "task_scam": [
            ("ts_01", "Earn {salary} daily just by liking {platform} videos and subscribing channels! No experience needed. Join Telegram {tg} to start earning today."),
            ("ts_02", "Ghar baithe mobile se roz {salary} kamao! Sirf {platform} video like aur review karna hai. Pehle task ka bonus turant milega, message {tg}."),
            ("ts_03", "Part-time online task offer: Rate 5 stars on {platform} and earn Rs 150 per task. Contact mentor on Telegram {tg} for instant UPI payout."),
            ("ts_04", "Your VIP task level is locked! Deposit {fee} prepaid recharge task amount to withdraw your Rs 12,400 accumulated commission from {url}."),
            ("ts_05", "Work from home 15 mins daily: Like & follow {platform} pages, get {salary}. Limited batch! Register free and deposit {fee} for merchant order tasks."),
            ("ts_06", "Aaj hi shuru kare online task job! {platform} par subscribe aur screenshot bhejne ke Rs 200 per task milenge. Prepaid VIP task ke liye {fee} jama kare."),
            ("ts_07", "Hello friend, I am HR from digital marketing agency. We pay {salary} for simple {platform} engagement tasks. Reply YES or click {url}."),
            ("ts_08", "Congratulations! You completed 3 trial {platform} tasks. To unlock next high-paying task batch and withdraw balance, recharge {fee} now."),
            ("ts_09", "Daily income guarantee! Do simple product review tasks on {platform} from phone. Join {tg} and earn Rs 3000-6000 per day."),
            ("ts_10", "Online work alert: No qualification required. Follow {platform} creators and get instant bank transfer. Upgrade task wallet with {fee} at {url}."),
        ],
        "scholarship_govt": [
            ("sg_01", "Government Alert: You are eligible for {scholarship} of Rs 25,000! Claim now by submitting Aadhaar, PAN, bank account & OTP at {url}."),
            ("sg_02", "Badhai ho! Aapka naam {scholarship} list me aaya hai. Rs 18,000 turant khate me pane ke liye Aadhaar number aur OTP bheje {url} par."),
            ("sg_03", "FINAL NOTICE: Unclaimed {scholarship} subsidy of Rs 15,000 will expire tonight. Verify bank details and debit card PIN immediately: {url}"),
            ("sg_04", "PM Student Yojana Update: All college students get free laptop & Rs 10,000 scholarship. Apply within 2 hours using {url} and pay {fee} portal fee."),
            ("sg_05", "Sarkari Yojana Bonus: Free ration + Rs 12,000 direct benefit transfer approved for your mobile number. Click {url} and enter OTP to claim now."),
            ("sg_06", "UGC/AICTE urgent scholarship disbursement: Share your Aadhaar card copy, PAN, and bank IFSC with {tg} or complete KYC at {url}."),
            ("sg_07", "Aapki {scholarship} ki kist atak gayi hai. Turant verify karne ke liye apna bank khata number aur OTP {url} par dale."),
            ("sg_08", "Congratulations student! Your registration for {scholarship} is approved. Deposit {fee} verification tax to release Rs 30,000 grant."),
            ("sg_09", "Govt scheme cash reward: Claim Rs 7,500 youth welfare benefit before midnight. Enter Aadhaar and UPI PIN on {url}."),
            ("sg_10", "Central Scholarship Desk: Complete mandatory Aadhaar-bank seeding via unofficial link {url} right now to avoid scholarship cancellation."),
        ],
        "phishing_url": [
            ("pu_01", "URGENT: Your {bank} account has been temporarily suspended due to incomplete KYC. Update PAN & OTP immediately at {url} within 24 hours."),
            ("pu_02", "{bank} Alert: Your netbanking password expired today. Click {url} to verify credentials and avoid permanent account block."),
            ("pu_03", "Aapka {bank} khata aaj raat band ho jayega kyunki KYC pending hai. Turant link {url} khol kar PAN aur OTP update kare."),
            ("pu_04", "IndiaPost Delivery Notice: Your parcel could not be delivered due to invalid address. Pay Rs 25 redelivery fee and confirm card at {url}."),
            ("pu_05", "Electricity Department Warning: Your power connection will be disconnected tonight at 9 PM. Update bill payment instantly via {url}."),
            ("pu_06", "You have won {bank} reward points worth Rs 9,850! Redeem before expiry tonight by logging into {url}."),
            ("pu_07", "Income Tax Refund of Rs 14,200 approved! Verify your bank account and ATM PIN on {url} to receive instant credit."),
            ("pu_08", "Suspicious login detected on your UPI wallet. Secure your funds right now by verifying OTP on {url}."),
            ("pu_09", "Bhai tera {bank} reward voucher expire ho raha hai, jaldi {url} par click karke claim karle aur OTP dal de."),
            ("pu_10", "Netflix/Prime subscription payment failed. Update billing card details within 12 hours at {url} to prevent suspension."),
        ],
        "legitimate": [
            ("lg_01", "{bank}: Your A/c XX4312 is debited by Rs 450.00 on 05-Dec-26 via UPI. If not done by you, call official helpline 1800112211."),
            ("lg_02", "{bank}: 482910 is your OTP for online transaction of Rs 1,200. Valid for 5 mins. NEVER share this OTP with anyone including bank staff."),
            ("lg_03", "Official Notice: National Scholarship Portal applications for 2026-27 are open. Apply only through {safe_url}. There is no application fee."),
            ("lg_04", "Dear student, your semester exam timetable has been uploaded to the university portal. Please check your college email for classroom numbers."),
            ("lg_05", "Interview Invitation from {real_company}: Your technical interview for {role} is scheduled for Monday at 11:00 AM via Microsoft Teams. No fees are charged."),
            ("lg_06", "Hey! Are we still meeting at the library at 4 PM for the data science project presentation? Let me know if you need the slides."),
            ("lg_07", "Bhai kal morning 9:30 baje lab submission hai, apna laptop aur project report leke aana mat bhulna."),
            ("lg_08", "Your Amazon order #402-8812 has been shipped and will arrive tomorrow by 7 PM. Track inside the official Amazon app."),
            ("lg_09", "Reminder: Verify Aadhaar-PAN link status strictly on the official Income Tax portal {safe_url}. Do not click unknown SMS links."),
            ("lg_10", "Thank you for applying to {real_company}. Our HR team will review your profile on {safe_url} and contact you via official domain email."),
            ("lg_11", "Employment Offer Letter: {real_company}, Bengaluru, Karnataka, India. Dear candidate, we are pleased to offer you the position of {role} based on your qualifications and interview performance. Employment Type: Full-Time. Annual CTC: Rs 3,60,000. Joining Date: 04 January 2027. Working Days: Monday to Friday. Salary paid monthly according to company payroll policies. Initial three-month training period applies."),
            ("lg_12", "Subject: Offer of Employment – {role}. Dear candidate, following your technical and HR interviews, {real_company} is pleased to confirm your full-time appointment. Job Responsibilities: analyze datasets, prepare Excel and Power BI reports, write SQL queries, and support analytics dashboards. Standard HR document verification will be completed during onboarding. Reply to confirm acceptance."),
            ("lg_13", "Terms and Conditions: Your employment begins on the joining date mentioned above. You will undergo an initial probation and training period. Monthly salary will be credited via standard company payroll. Maintain data confidentiality and follow company policies. Sincerely, Human Resources Department, {real_company}, India."),
            ("lg_14", "Internship Offer Letter from {real_company}: Based on your campus interview performance, you are selected as {role}. Stipend Rs 20,000/month via payroll. Working days Monday to Friday. Educational and identity documents will be verified through standard HR onboarding with zero charges."),
            ("lg_15", "Dear Team, please find attached the quarterly project schedule and sprint review meeting invite for Monday at 10:30 AM. Ensure your SQL and Power BI dashboards are updated before the review."),
            ("lg_16", "Your ticket #INC-40921 with IT Helpdesk has been resolved. Please reply to this email if you still face issues connecting to the corporate VPN or Microsoft Teams."),
            ("lg_17", "Alert from {bank}: Use OTP 739201 to authorize your UPI mandate of Rs 950. Do not share this OTP or PIN with anyone. Call official customer care if not initiated by you."),
            ("lg_18", "{bank} Security Notice: 614829 is your one-time password for netbanking login. Valid for 3 minutes. Bank representatives never ask for your OTP or CVV."),
        ],
    }


def generate_synthetic_messages(
    samples_per_template: int = 12,
    seed: int = 42,
) -> pd.DataFrame:
    """Generate diverse synthetic + augmented messages with template_group IDs."""
    rng = random.Random(seed)
    templates = _build_templates()
    rows: List[Dict[str, object]] = []

    for label, group_list in templates.items():
        for group_id, tmpl in group_list:
            for _ in range(samples_per_template):
                filled = tmpl.format(
                    company=rng.choice(COMPANIES_FAKE),
                    real_company=rng.choice(COMPANIES_REAL),
                    role=rng.choice(ROLES),
                    fee=rng.choice(FEES),
                    salary=rng.choice(HIGH_SALARIES),
                    platform=rng.choice(TASK_PLATFORMS),
                    scholarship=rng.choice(SCHOLARSHIPS),
                    bank=rng.choice(BANKS),
                    url=rng.choice(SCAM_URLS),
                    safe_url=rng.choice(SAFE_DOMAINS),
                    tg=rng.choice(TELEGRAM_HANDLES),
                )
                noisy = _apply_noise(filled, rng, level=0.45)
                wrapped, channel = _wrap_channel(noisy, rng)
                rows.append(
                    {
                        "text": wrapped,
                        "label": label,
                        "source": "synthetic_augmented",
                        "channel": channel,
                        "is_synthetic": 1,
                        "template_group": group_id,
                    }
                )

    return pd.DataFrame(rows)


def generate_synthetic_urls(seed: int = 42) -> pd.DataFrame:
    """Generate Indian-context phishing/typosquatted and legitimate URLs."""
    rng = random.Random(seed)
    phishing_patterns = [
        "http://scholarships-gov-in.xyz/claim-now",
        "https://sbi-kyc-update.top/verify-login",
        "http://uidai-aadhaar-update.click/kyc",
        "https://pmkisan-yojana-claim.icu/bonus",
        "http://incometax-refund-india.online/login",
        "https://onlinesbi-secure-login.club/otp",
        "http://192.168.10.55/sbi/verify.php",
        "http://103.24.77.19:8080/aadhaar/claim",
        "https://bit.ly/3xClaimGovtScholarship",
        "https://tinyurl.com/urgent-kyc-sbi",
        "https://cutt.ly/free-laptop-yojana",
        "http://paytm-kyc-verify@evil-host.xyz/login",
        "https://naukri-offer-registration.vip/pay-fee",
        "http://hdfcbank-reward-claim.work/secure",
        "https://icicibank-alert-verify.site/confirm",
        "http://gov-in-scholarship.buzz/free-apply",
        "https://amazon-in-lucky-prize.win/claim",
        "http://flipkart-bigbillion-free.loan/offer",
        "https://telegram-task-earn-daily.top/deposit",
        "http://internshala-stipend-fee.xyz/register",
        "https://rbi-org-in-refund.live/verify-bank",
        "http://cybercrime-support-fake.tk/pay",
        "https://linkedin-job-urgent.ml/login",
        "http://nic-in-portal-update.ga/aadhaar",
        "https://sch0larships-gov.in.verify-user.xyz/apply",
        "http://sb1-co-in-update.cf/netbanking",
        "https://uidai-g0v-in.top/biometric",
        "http://ncs-gov-in-hiring.gq/pay-fee",
        "https://phonepe-cashback-claim.cam/wallet",
        "http://airtel-5g-free-recharge.rest/claim",
    ]
    legit_urls = [
        "https://scholarships.gov.in/",
        "https://scholarships.gov.in/Students",
        "https://www.ncs.gov.in/",
        "https://uidai.gov.in/en/",
        "https://www.incometax.gov.in/iec/foportal/",
        "https://cybercrime.gov.in/",
        "https://pmkisan.gov.in/",
        "https://www.onlinesbi.sbi/",
        "https://www.sbi.co.in/",
        "https://www.rbi.org.in/",
        "https://www.hdfcbank.com/",
        "https://www.icicibank.com/",
        "https://www.naukri.com/jobs-in-india",
        "https://internshala.com/internships/",
        "https://www.linkedin.com/jobs/",
        "https://www.google.com/search?q=data+science",
        "https://github.com/scikit-learn/scikit-learn",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://www.amazon.in/gp/help/customer/display.html",
        "https://www.flipkart.com/helpcentre",
        "https://www.ugc.gov.in/",
        "https://www.aicte-india.org/",
        "https://www.indiapost.gov.in/",
        "https://nptel.ac.in/courses",
        "https://swayam.gov.in/",
        "https://www.coursera.org/browse/data-science",
        "https://streamlit.io/",
        "https://pandas.pydata.org/docs/",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://www.microsoft.com/en-in",
    ]

    rows: List[Dict[str, object]] = []
    for u in phishing_patterns:
        rows.append({"url": u, "label": 1, "source": "synthetic_indian_phish"})
        # Add minor path/query variations so URL model learns structural patterns
        for suffix in [f"?ref={rng.randint(100,999)}", f"&session={rng.randint(1000,9999)}"]:
            sep = "&" if "?" in u else "?"
            rows.append({"url": f"{u}{sep}id={rng.randint(10,99)}{suffix[1:]}", "label": 1, "source": "synthetic_indian_phish"})

    for u in legit_urls:
        rows.append({"url": u, "label": 0, "source": "curated_trusted_urls"})
        for sub in ["about", "help", "contact", "faq"]:
            base = u.rstrip("/")
            if "?" not in base:
                rows.append({"url": f"{base}/{sub}", "label": 0, "source": "curated_trusted_urls"})

    return pd.DataFrame(rows)
