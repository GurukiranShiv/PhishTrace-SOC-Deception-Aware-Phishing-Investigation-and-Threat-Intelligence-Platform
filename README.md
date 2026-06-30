# PhishIntent Graph

**PhishIntent Graph** is a deception-based phishing email investigation platform built for SOC analysts.  
It analyzes suspicious `.eml` emails, extracts URLs and email artifacts, detects claimed identity vs. sender reality mismatches, classifies attacker intent, builds deception relationships, and generates a SOC-ready investigation report with response actions and SIEM hunting queries.

This project focuses on **phishing intent and deception evidence**, not only blacklist checks or simple URL reputation.

---

## Key Capabilities

- Parses `.eml` email files and extracts header, body, authentication, URL, and attachment artifacts.
- Detects phishing based on **claimed identity vs. sender reality**.
- Identifies suspicious Reply-To, Return-Path, SPF, DKIM, and DMARC patterns.
- Detects brand impersonation, government/legal fine scams, crypto/financial fraud, credential theft, PII harvesting, and suspicious marketing/scam campaigns.
- Handles marketing infrastructure such as SendGrid, CloudFront, tracking pixels, and CDN URLs to reduce false positives.
- Extracts action links, tracking links, image links, and redirect chains.
- Generates a polished SOC investigation report with:
  - Executive risk dashboard
  - Risk score and verdict
  - Detected intentions
  - Claimed/referenced brands
  - Prioritized findings
  - URL inventory
  - Threat intel/enrichment section
  - Recommended SOC actions
  - Splunk SPL, Microsoft Sentinel KQL, and Gmail hunting queries

---

## Why This Project Is Different

Most phishing projects rely heavily on:

- URL blacklists
- Domain reputation
- Domain age
- Simple keyword matching
- Basic ML classification

PhishIntent Graph adds a different detection layer:

> **Does the email claim one identity while using unrelated infrastructure, suspicious action links, failed authentication, or attacker-controlled response paths?**

This makes the project useful for cases where the phishing domain is new, unknown, not yet blacklisted, or hidden behind redirects.

---

## Project Screenshots

### API Running

The FastAPI server running locally with Uvicorn.

![API Running](screenshots/01_api_running.png)

---

### Swagger API Interface

Interactive API documentation showing available endpoints.

![Swagger UI](screenshots/02_swagger_ui.png)

---

### Health Check

Health check confirms the API is running correctly.

![Health Check](screenshots/03_health_check.png)

---

### Email File Scan Request

Upload one `.eml` file and choose scan options.

Recommended safe settings:

- `enable_sandbox = false`
- `enable_network_enrichment = true`

![Email Scan Request](screenshots/04_email_scan_request.png)

---

### Scan Response

The API returns the scan ID, verdict, risk score, detected intentions, claimed brands, and extracted artifacts.

![Scan Response](screenshots/05_scan_response.png)

---

### SOC Report Dashboard

The HTML report provides an executive summary, risk score, verdict, case tags, detected intentions, and referenced brands.

![SOC Report Dashboard](screenshots/06_soc_report_dashboard.png)

---

### Email Identity and Investigation Timeline

Header-level evidence and investigation flow are presented in a SOC-friendly format.

![Email Identity and Timeline](screenshots/07_email_identity_timeline.png)

---

### Prioritized Findings

Findings are grouped by severity, category, explanation, evidence, and score.

![Prioritized Findings](screenshots/08_prioritized_findings.png)

---

### URL Inventory, Redirects, and Threat Intel

Extracted URLs, redirect behavior, and enrichment results are displayed for analyst review.

![URL Redirect Threat Intel](screenshots/09_url_redirect_threatintel.png)

---

### Recommended SOC Actions

The report provides analyst-ready response actions such as quarantine, blocking, hunting, and user impact review.

![SOC Actions](screenshots/10_soc_actions.png)

---

### SIEM Hunting Queries

Copy-paste-ready hunting queries are generated for Splunk, Microsoft Sentinel, and Gmail search.

![SIEM Queries](screenshots/11_siem_queries.png)

---

### Low-Risk Marketing Email Example

The tool also supports false-positive reduction by identifying legitimate marketing/tracking behavior instead of blindly labeling every redirect as phishing.

![Low Risk Marketing Email](screenshots/12_low_risk_marketing_email.png)

---

## Detection Examples

| Email Type | Expected Result | Why |
|---|---:|---|
| Microsoft-style reply-to phishing | High-confidence phishing | Brand impersonation, suspicious reply path, authentication issues |
| Binance withdrawal alert phishing | Likely phishing | Crypto/financial brand claim with non-brand sender and action link |
| QuantInsti marketing email | Low risk | Authenticated sender with marketing/tracking infrastructure |
| DETRAN / traffic-fine phishing | High-confidence phishing | Government/legal fine lure, CPF/debt language, non-official action URL |
| Keto / weight-loss campaign | Suspicious | Scam/spam indicators, failed authentication, redirect behavior |

---

## Installation

### 1. Clone or extract the project

If using the ZIP version, extract it and open the project folder:

```powershell
cd "G:\projects\New folder\phishintent-graph-project-v7\phishintent-graph"
```

### 2. Create a Python virtual environment

```powershell
python -m venv .venv
```

### 3. Activate the virtual environment

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```powershell
pip install -r requirements.txt
```

### 5. Create the environment file

```powershell
Copy-Item .env.example .env
```

### 6. Start the API

```powershell
python run_api.py
```

Open Swagger UI:

```text
http://127.0.0.1:8000/docs
```

---

## Usage

### Scan an email using Swagger

1. Open:

```text
http://127.0.0.1:8000/docs
```

2. Go to:

```text
POST /scan/email-file
```

3. Upload a `.eml` file.

4. Use safe testing settings:

```text
enable_sandbox = false
enable_network_enrichment = true
```

5. Click **Execute**.

6. Copy the `scan_id` from the response.

7. Open the HTML report:

```text
http://127.0.0.1:8000/reports/<scan_id>/html
```

Replace `<scan_id>` with your real scan ID.

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Home endpoint |
| GET | `/health` | API health check |
| POST | `/scan` | Scan pasted email/text content |
| POST | `/scan/email-file` | Upload and scan a `.eml` file |
| GET | `/reports/{scan_id}/json` | Get JSON report |
| GET | `/reports/{scan_id}/html` | Get SOC-style HTML report |
| GET | `/reports/{scan_id}/markdown` | Get Markdown report |

---

## Recommended Safe Settings

For normal local testing:

```text
enable_sandbox = false
enable_network_enrichment = true
```

Avoid enabling sandbox mode on a normal laptop because it may visit live URLs.  
Use sandboxing only inside an isolated VM or disposable lab environment.

---

## Command-Line Usage

Scan a single `.eml` file:

```powershell
python -m phishintent.cli.main email "G:\datasets\phishing_pot\email\sample-1001.eml" --no-sandbox --network
```

Scan another file:

```powershell
python -m phishintent.cli.main email "G:\datasets\phishing_pot\email\sample-1068.eml" --no-sandbox --network
```

---

## Testing

Run regression checks:

```powershell
python tests\regression_patterns.py
```

These tests verify that the detector handles common cases such as:

- Brand impersonation
- Clean marketing emails
- Government/legal fine phishing
- Crypto/financial phishing
- Spam/scam-style campaigns

---

## Project Structure

```text
phishintent-graph/
├── phishintent/
│   ├── api/
│   ├── core/
│   ├── detectors/
│   ├── enrichment/
│   ├── reporting/
│   └── utils/
├── screenshots/
│   ├── 01_api_running.png
│   ├── 02_swagger_ui.png
│   ├── 03_health_check.png
│   ├── 04_email_scan_request.png
│   ├── 05_scan_response.png
│   ├── 06_soc_report_dashboard.png
│   ├── 07_email_identity_timeline.png
│   ├── 08_prioritized_findings.png
│   ├── 09_url_redirect_threatintel.png
│   ├── 10_soc_actions.png
│   ├── 11_siem_queries.png
│   └── 12_low_risk_marketing_email.png
├── tests/
├── tools/
├── reports/
├── requirements.txt
├── .env.example
├── run_api.py
└── README.md
```

---

## Security Note

This project is intended for defensive cybersecurity learning, SOC analysis, and phishing investigation.  
Do not click or manually open suspicious links from phishing emails. Use isolated environments for sandbox testing.

When publishing screenshots publicly, consider redacting live phishing URLs by replacing:

```text
https://example-phishing-domain.com
```

with:

```text
hxxps://example-phishing-domain[.]com
```

---

## Author

**Gurukiran Shivashankar**  
Cybersecurity / SOC Analyst Portfolio Project

