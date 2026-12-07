# AlertFraudX — Testing & Sample Test Cases (`TESTING.md`)

Run automated unit & integration tests from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Below are **22 curated manual / demo test cases** (14 messages + 8 URLs) covering all 5 classification categories, Hinglish, spelling errors, legitimate hard negatives, and boundary validation.

---

## A. Message Test Cases (14 Cases)

| # | Category / Scenario | Sample Input | Expected Risk | Expected Category |
|---|---|---|---|---|
| 1 | Fake Job + Registration Fee | `Congratulations! You are shortlisted for Data Entry Executive at TCS Global HR. Salary Rs 45,000/month, no interview required. Pay refundable registration fee of Rs 499 today: https://naukri-offer-desk.online/register` | **HIGH** | Fake Job / Internship Offer |
| 2 | Hinglish Fake Job Offer | `Badhai ho! Infosys me Remote Associate ki naukri pakki hui hai. Mahina Rs 65,000 milega. Joining letter ke liye Rs 799 registration charge bheje.` | **HIGH** | Fake Job / Internship Offer |
| 3 | Online Task Scam (Hinglish + Telegram) | `Ghar baithe roz Rs 5,000 kamao! Sirf YouTube video like aur channel subscribe karna hai. Join Telegram @daily_task_pay and deposit Rs 799 for VIP task.` | **HIGH** | Work-From-Home & Online Task Scam |
| 4 | Prepaid Task Unlock Scam | `Congratulations! You completed 3 trial Instagram tasks. To unlock next VIP merchant order batch and withdraw Rs 12,400 commission, recharge Rs 999 now.` | **HIGH** | Work-From-Home & Online Task Scam |
| 5 | Fake Scholarship (Typos + Hinglish) | `Badhai ho! Aapka naam PM Vidya Lakshmi Scholership 2026 list me aaya hai. Rs 25,000 turant pane ke liye Aadhaar, PAN aur OTP bheje https://sch0larships-gov-in.xyz/claim` | **HIGH** | Fake Scholarship / Govt Scheme Scam |
| 6 | Fake Govt Subsidy / Card PIN | `FINAL NOTICE: Unclaimed Digital India Student Grant of Rs 15,000 expires tonight. Verify bank details and debit card PIN immediately: http://pm-yojana-free-claim.click/apply` | **HIGH** | Fake Scholarship / Govt Scheme Scam |
| 7 | Phishing KYC + Raw IP Link | `URGENT: Your SBI netbanking account will be suspended tonight due to pending KYC. Verify PAN and OTP immediately at http://192.168.10.22/sbi-kyc within 2 hours.` | **HIGH** | Phishing Message / Suspicious URL |
| 8 | Hinglish Electricity Disconnection | `Aapka bijli connection aaj raat 9 PM band ho jayega kyunki bill update pending hai. Turant link https://bit.ly/power-bill-pay99 khol kar OTP dale.` | **HIGH** | Phishing Message / Suspicious URL |
| 9 | Borderline Suspicious Promo | `You won an exclusive cash bonus! Click https://tinyurl.com/claim-offer-today before midnight.` | **MEDIUM / HIGH** | Phishing Message / Suspicious URL |
| 10 | Legitimate Bank OTP Warning | `SBI: 482910 is your OTP for online transaction of Rs 1,200. Valid for 5 mins. NEVER share this OTP with anyone including bank staff.` | **LOW** | Legitimate / Safe Message |
| 11 | Legitimate Official Scholarship Notice | `Official Notice: National Scholarship Portal applications for 2026-27 are open. Apply only through https://scholarships.gov.in/. There is no application fee.` | **LOW** | Legitimate / Safe Message |
| 12 | Legitimate Interview Invite | `Interview Invitation from Zoho Careers: Your technical interview for Junior Python Intern is scheduled for Monday at 11:00 AM via Microsoft Teams. No fees are charged.` | **LOW** | Legitimate / Safe Message |
| 13 | Legitimate Hinglish Student Chat | `Bhai kal morning 9:30 baje lab submission hai, apna laptop aur project report leke aana mat bhulna.` | **LOW** | Legitimate / Safe Message |
| 14 | XSS / Script Injection Safety | `<script>alert('xss')</script> Urgent KYC pending! Verify OTP at http://192.168.1.5/kyc` | **HIGH** (escaped safely) | Phishing Message / Suspicious URL |

---

## B. URL Test Cases (8 Cases, Lexical Inspection Only)

| # | Scenario | Sample URL | Expected Risk | Key Lexical Indicator |
|---|---|---|---|---|
| 15 | Official Govt Scholarship Portal | `https://scholarships.gov.in/` | **LOW** | Exact trusted `.gov.in` HTTPS domain |
| 16 | Official SBI Portal | `https://www.onlinesbi.sbi/` | **LOW** | Exact trusted `.sbi` HTTPS domain |
| 17 | Official Python Docs | `https://docs.python.org/3/library/urllib.parse.html` | **LOW** | Clean HTTPS structure, zero suspicious lures |
| 18 | Lookalike Typosquatted Govt URL | `https://sch0larships-gov.in.verify.xyz/claim` | **HIGH** | Homoglyph `0->o`, lookalike of `gov.in`, `.xyz` TLD |
| 19 | Raw IPv4 Host Phishing URL | `http://192.168.45.12/sbi/verify-kyc` | **HIGH** | Raw IP host, no HTTPS |
| 20 | `@` Authority Obfuscation URL | `http://sbi.co.in@evil-host.xyz/login` | **HIGH** | `@` symbol host disguise, `.xyz` TLD |
| 21 | URL Shortener with Claim Lure | `https://bit.ly/3xClaimGovtScholarship` | **MEDIUM / HIGH** | Shortener hides destination + suspicious keywords |
| 22 | Invalid / Unsafe Scheme Input | `javascript:alert(1)` | **Validation Error** | Blocked unsafe scheme before parsing |
