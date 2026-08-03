# SafeLink AI — Intelligent URL Safety & Phishing Detection Platform

**Live Production Deployment**: [https://safe-link-ai-lake.vercel.app/](https://safe-link-ai-lake.vercel.app/)
<img width="1856" height="1129" alt="image" src="https://github.com/user-attachments/assets/6a594216-7a8c-4766-92d7-64a3ffdda6b0" />

#   Demo Video


https://github.com/user-attachments/assets/c4b5d231-bc83-4d19-ab73-8c5426772116



SafeLink AI is an enterprise-grade URL security platform and RESTful API that detects malicious websites, zero-day phishing attempts, and deceptive web pages using a trained Gradient Boosting machine learning model.

The platform extracts 30 distinct security vectors from input URLs in real time—including SSL parameters, WHOIS domain telemetry, HTML anchor relationships, iframe redirection tags, and IP address obfuscation—delivering sub-second risk classification with high accuracy.

---

## Live Production Links

- **Web Dashboard**: [https://safe-link-ai-lake.vercel.app/](https://safe-link-ai-lake.vercel.app/)
- **API Endpoint**: `https://safe-link-ai-lake.vercel.app/api/analyze`
- **Health Check**: `https://safe-link-ai-lake.vercel.app/api/health`

---

## Technical Architecture

```
                                  +------------------------------------+
                                  |            User Client             |
                                  |    (Web Dashboard / REST API)      |
                                  +-----------------+------------------+
                                                    |
                                         POST /api/analyze
                                                    |
                                                    v
                                  +------------------------------------+
                                  |         Flask / Serverless         |
                                  |           (app.py / WSGI)          |
                                  +-----------------+------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |     Feature Extraction Engine      |
                                  |    (ThreadPoolExecutor Parallel)   |
                                  +--------+------------------+--------+
                                           |                  |
                    +----------------------+                  +----------------------+
                    |                                                                |
                    v                                                                v
   +--------------------------------+                               +--------------------------------+
   |   Domain & Network Telemetry   |                               |      HTML & Syntax Vector      |
   |   - WHOIS Registration Age     |                               |      - Form Action Targets     |
   |   - SSL / TLS Protocol Check   |                               |      - External Anchor Ratio   |
   |   - Subdomain & IP Analysis    |                               |      - Iframe & Script Hooks   |
   +---------------+----------------+                               +----------------+---------------+
                   |                                                                 |
                   +--------------------------------+--------------------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |     GradientBoostingClassifier     |
                                  |            (model.pkl)             |
                                  +-----------------+------------------+
                                                    |
                                                    v
                                  +------------------------------------+
                                  |       Analysis Response JSON       |
                                  |   (Verdict, Confidence, Matrix)    |
                                  +------------------------------------+
```

---

## Features

- **Real-Time 30-Vector Inspection**: Evaluates 30 independent structural, network, and content security signals per URL.
- **Sub-Second Parallel Execution**: Multi-threaded feature extraction (`ThreadPoolExecutor`) ensures response times under 1.5 seconds.
- **High-Accuracy ML Model**: Powered by a scikit-learn Gradient Boosting Classifier trained on thousands of verified legitimate and phishing URLs.
- **Zero-Crash Exception Safety**: Robust network timeouts and fallback handling prevent serverless execution failures during DNS or WHOIS lookup hangs.
- **Developer REST API**: Clean JSON API endpoint (`/api/analyze`) for easy integration into security pipelines, browser extensions, or SOC tools.
- **Vercel Serverless Production Ready**: Native WSGI compatibility (`api/index.py` & `vercel.json`) for seamless zero-downtime deployment.

---

## 30-Vector Security Matrix

| # | Feature Key | Category | Description |
|---|---|---|---|
| 1 | `UsingIP` | Syntax | Checks if the URL uses a raw IP address instead of a domain name |
| 2 | `LongURL` | Syntax | Measures total character length of the URL path |
| 3 | `ShortURL` | Obfuscation | Detects link shorteners (bit.ly, tinyurl, t.co, etc.) |
| 4 | `Symbol@` | Obfuscation | Identifies `@` symbol user authentication spoofing |
| 5 | `Redirecting//` | Network | Checks for suspicious double-slash redirects in path |
| 6 | `PrefixSuffix-` | Domain | Detects hyphen prefix/suffix in domain names |
| 7 | `SubDomains` | Domain | Measures subdomain depth count |
| 8 | `HTTPS` | Security | Verifies SSL/TLS encryption certificate status |
| 9 | `DomainRegLen` | Telemetry | Evaluates domain registration validity period (>= 1 year) |
| 10 | `Favicon` | Content | Checks if site icon is loaded from an external domain |
| 11 | `NonStdPort` | Network | Identifies non-standard custom port numbers |
| 12 | `HTTPSDomainURL` | Obfuscation | Detects fake "https" tokens embedded in domain names |
| 13 | `RequestURL` | Content | Measures percentage of external assets (images, audio, video) |
| 14 | `AnchorURL` | Content | Analyzes percentage of unsafe or external anchor `href` links |
| 15 | `LinksInScriptTags` | Content | Measures external links inside script and link tags |
| 16 | `ServerFormHandler` | Content | Checks if HTML forms post data to blank or external handler URLs |
| 17 | `InfoEmail` | Content | Detects `mailto:` submission hooks in page source |
| 18 | `AbnormalURL` | Telemetry | Validates WHOIS record alignment with host header |
| 19 | `WebsiteForwarding` | Network | Tracks total HTTP redirect chain depth |
| 20 | `StatusBarCust` | Behavior | Detects JavaScript status bar overrides |
| 21 | `DisableRightClick` | Behavior | Checks for right-click context menu prevention scripts |
| 22 | `UsingPopupWindow` | Behavior | Detects automated prompt or alert popup windows |
| 23 | `IframeRedirection` | Content | Identifies hidden or zero-size iframe injection tags |
| 24 | `AgeofDomain` | Telemetry | Calculates domain age (>= 6 months) |
| 25 | `DNSRecording` | Telemetry | Verifies authoritative DNS A/AAAA records |
| 26 | `WebsiteTraffic` | Popularity | Evaluates global web traffic ranking |
| 27 | `PageRank` | Popularity | Checks global search engine rank index |
| 28 | `GoogleIndex` | Indexing | Verifies domain presence in major search engine indices |
| 29 | `LinksPointingToPage` | Content | Measures inbound external backlink count |
| 30 | `StatsReport` | Threat Intel | Cross-references known phishing IP and domain blacklists |

---

## Directory Structure

```
SafeLink_AI/
├── api/
│   └── index.py            # Vercel WSGI entry point
├── feature/
│   └── feature_extractor.py # 30-vector parallel feature extraction engine
├── model/
│   └── model.pkl           # Trained GradientBoostingClassifier model
├── static/
│   ├── css/
│   │   └── style.css       # Production agency stylesheet
│   └── js/
│       └── main.js         # Frontend scanner logic & AJAX client
├── templates/
│   └── index.html          # Responsive web application interface
├── .gitignore              # Git ignore rules for repository publication
├── .vercelignore           # Vercel deployment exclusion rules
├── app.py                  # Main Flask application & API routes
├── requirements.txt        # Production Python dependencies
└── vercel.json             # Vercel build and routing configuration
```

---

## REST API Reference

### POST `/api/analyze`

Analyzes a target URL and returns a full risk breakdown.

#### Request Body
```json
{
  "url": "https://google.com"
}
```

#### Example cURL
```bash
curl -X POST https://safe-link-ai-lake.vercel.app/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://google.com"}'
```

#### Response Body (`200 OK`)
```json
{
  "status": "success",
  "url": "https://google.com",
  "domain": "google.com",
  "prediction": 1,
  "verdict": "SAFE",
  "safe_pct": 99.9,
  "unsafe_pct": 0.1,
  "risk_level": "LOW",
  "execution_time_ms": 340.12,
  "whois": {
    "registrar": "MarkMonitor Inc.",
    "creation_date": "1997-09-15 04:00:00",
    "expiration_date": "2028-09-14 04:00:00"
  },
  "features": [
    {
      "key": "UsingIP",
      "title": "IP Address in URL",
      "description": "Checks if URL uses an IP address instead of a domain name.",
      "value": 1,
      "status": "PASS"
    }
  ]
}
```

### GET `/api/health`

Health check endpoint.

#### Response Body (`200 OK`)
```json
{
  "status": "ok",
  "service": "SafeLink AI Security API",
  "model_loaded": true
}
```

---

## Local Development Setup

### Prerequisites
- Python 3.9+
- pip

### Installation Steps

1. Clone the repository:
   ```bash
   git clone https://github.com/UzairAbbas-dev/SafeLink_AI.git
   cd SafeLink_AI
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   # On Windows:
   venv\Scripts\activate
   # On macOS/Linux:
   source venv/bin/activate
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

4. Run the application:
   ```bash
   python app.py
   ```

5. Access the web dashboard at `http://localhost:5000`.

---

## Deployment to Vercel

This repository is pre-configured for zero-config Vercel Serverless Function deployment.

### Deploying via Vercel CLI

```bash
npx vercel --prod
```

---

## License

Distributed under the MIT License. See `LICENSE` for more information.
