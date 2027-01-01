# Python-Based Security Log Analyzer & Suspicious Activity Detector

A lightweight defensive-security (Blue Team) Python tool that parses Linux SSH authentication logs, detects repeated failed login attempts and post-failure successful logins, assigns severity levels, and generates structured TXT and CSV alert reports.

## Features
- Extracts timestamp, username, source IP, and login result using regular expressions (`re`).
- Counts failed login attempts per source IP (`collections`).
- Assigns alert severity levels:
  - **Low:** 1–2 failed attempts
  - **Medium:** 3–4 failed attempts
  - **High:** 5+ failed attempts (possible brute-force) or a successful login after repeated failures
- Generates both a human-readable report (`security_report.txt`) and a structured spreadsheet report (`security_alerts.csv`).

## Files
- `main.py` — Log analyzer script
- `sample_auth.log` — Sample fictional Linux SSH log file
- `security_report.txt` — Generated text summary report
- `security_alerts.csv` — Generated CSV alert report

## How to Run
```bash
python main.py
