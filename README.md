# 🛡️ AI-Powered SOC Alert Triage Assistant

An automated triage tool for SOC L1 analysts. Submit an IP address, domain,
or file hash — the tool enriches it using **VirusTotal** and **AbuseIPDB**
threat intelligence, then sends the enrichment data to **Claude (Anthropic API)**
for severity classification and recommended response actions.

This reduces the manual lookup-and-correlate work analysts normally do across
multiple tools during alert triage.

## Architecture

```
Analyst Input (IP/Domain/Hash)
        │
        ▼
  Flask Backend (app.py)
        │
        ├──► VirusTotal API   (reputation, detection votes)
        ├──► AbuseIPDB API    (abuse confidence score, reports)
        │
        ▼
  Claude API (severity classification + recommended actions)
        │
        ▼
  Dashboard (HTML/CSS/JS) — verdict, confidence, intel breakdown
```

## Features

- Auto-detects indicator type (IP / domain / file hash)
- Pulls real threat intelligence from VirusTotal + AbuseIPDB
- Claude analyzes the combined data and returns:
  - Classification (True Positive / False Positive / Needs Investigation)
  - Severity (Critical / High / Medium / Low / Informational)
  - Confidence score
  - Plain-English summary
  - Recommended SOC actions
- Dark, console-style dashboard built for analyst workflows

## Setup — Step by Step

### 1. Clone / download this project
Place all files in a folder called `soc-triage-assistant`.

### 2. Create a virtual environment (recommended)
```bash
python3 -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Get your free API keys
- **VirusTotal** (free tier): https://www.virustotal.com/gui/join-us
- **AbuseIPDB** (free tier): https://www.abuseipdb.com/register
- **Anthropic Claude API**: https://console.anthropic.com/

### 5. Configure environment variables
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Open `.env` and paste in your actual API keys.

### 6. Run the app
```bash
python app.py
```
Visit **http://127.0.0.1:5000** in your browser.

### 7. Test it
Try submitting:
- A known-bad IP from a threat feed (e.g. sample IOCs from AlienVault OTX)
- A domain from a phishing sample
- A file hash from VirusTotal's public sample reports

## Notes on Free-Tier API Limits

- VirusTotal free tier: ~4 requests/minute, 500/day
- AbuseIPDB free tier: 1,000 requests/day
- These are sufficient for demo/portfolio purposes — not for production SOC volume

## Resume / Portfolio Bullet

> Built an AI-assisted SOC alert triage tool integrating VirusTotal and
> AbuseIPDB threat intelligence APIs with Claude LLM for automated severity
> classification and analyst action recommendations, reducing manual
> alert-triage time.

## Possible Extensions (good for v2 / interview talking points)

- Add MISP or AlienVault OTX as a third intel source
- Store triage history in SQLite for a "case log"
- Add Slack/email webhook to notify on Critical verdicts
- Add bulk-upload mode to triage a CSV of IOCs at once
