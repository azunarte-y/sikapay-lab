# SikaPay Lab: a mobile-money API pentest, from first request to retest letter

Most pentest samples end as a PDF. This one ends as **evidence**: every request is hashed, every finding is mapped to the controls an auditor or
the Bank of Ghana will ask about, and the retest is what moves a control back to passing.

```
./run_all.sh
```

That one command:

1. starts a small mobile-money wallet API (`momo-lab/`) in **vulnerable** mode on 127.0.0.1;
2. runs a gray-box assessment (`pentest/run_assessment.py`) and records every request and response;
3. packs the evidence: SHA-256 per file, a manifest, and the control status (`evidence-kit/`);
4. restarts the API in **fixed** mode, runs the same attacks again, and packs that run too;
5. builds the report (`report/SikaPay-Lab-Pentest-Report.pdf`).

It takes a few seconds. Needs Python 3.11+, `flask`, `requests`, `weasyprint`.

## What it finds

| ID | Finding | Rating | Retest |
|---|---|---|---|
| F3 | A transfer of GHS -500 pulls money out of someone else's wallet | Critical | Closed |
| F1 | Any customer can read any wallet, including Ghana Card numbers | High | Closed |
| F5 | The 4-digit login code has no lockout: all 10,000 codes in ~43 seconds | High | Closed |
| F4 | Ten parallel transfers send GHS 1,000 out of a GHS 100 wallet | High | Closed |
| F2 | Customers can raise their own KYC tier, from a GHS 1,000 to a GHS 50,000 daily limit | Medium | Closed |

Each finding is mapped to BoG CISD 2026, ISO 27001:2022, SOC 2, PCI DSS 4.0.1, Act 843 and the OWASP API Top 10 (`pentest/findings_catalog.json`).

## Check the evidence yourself

```
python3 evidence-kit/evidence_kit.py verify --run runs/initial
python3 evidence-kit/evidence_kit.py verify --run runs/retest
```

Change one byte in any file under `runs/*/evidence/` and verification fails and names the file.

## Layout

```
momo-lab/app.py                 the target: LAB_MODE=vulnerable | fixed
pentest/run_assessment.py       the test: five checks, every exchange saved as evidence
pentest/findings_catalog.json   ratings, plain-English impact, fixes, control mappings
evidence-kit/evidence_kit.py    pack + verify: hashes, manifest, evidence index, control status
report/build_report.py          HTML + PDF report from the two packed runs
runs/initial, runs/retest       the evidence from the last run, with manifests
```

## Rules this code follows

- The assessment refuses to run against anything that isn't a loopback address. It's for this lab only.
- It only uses its own test accounts, and puts back anything it changes (tier restored, money returned).
- OTP guessing stops at 60 attempts: enough to prove there's no lockout, without hammering the service.
- Everyone in the data is invented. Phone numbers are 024 000 000x and Ghana Card numbers are all zeros.

## Why a wallet API

Mobile money is how Ghana pays. The bugs here (negative amounts, race conditions, missing ownership checks, guessable OTPs,
mass assignment) are the business-logic kind that scanners miss and a person finds in an afternoon. After the November 2026 attacks on
Ghanaian banks, the BoG directive's testing schedule (twice-yearly pentests and a yearly red team for Tier 1 & 2) is no longer something to put off.
