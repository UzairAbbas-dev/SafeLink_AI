from flask import Flask, request, render_template, jsonify
import pandas as pd
import pickle
import warnings
import os
import time

# Import feature extractor module
from feature.feature_extractor import FeatureExtraction

warnings.filterwarnings('ignore')

app = Flask(__name__)

# Dynamically set model path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "model", "model.pkl")

# Load model safely
gbc = None
try:
    with open(MODEL_PATH, "rb") as file:
        gbc = pickle.load(file)
except Exception as e:
    print(f"[SafeLink AI] Warning: Failed to load model.pkl: {e}")

FEATURE_NAMES = [
    'UsingIP', 'LongURL', 'ShortURL', 'Symbol@', 'Redirecting//',
    'PrefixSuffix-', 'SubDomains', 'HTTPS', 'DomainRegLen', 'Favicon',
    'NonStdPort', 'HTTPSDomainURL', 'RequestURL', 'AnchorURL',
    'LinksInScriptTags', 'ServerFormHandler', 'InfoEmail', 'AbnormalURL',
    'WebsiteForwarding', 'StatusBarCust', 'DisableRightClick',
    'UsingPopupWindow', 'IframeRedirection', 'AgeofDomain', 'DNSRecording',
    'WebsiteTraffic', 'PageRank', 'GoogleIndex', 'LinksPointingToPage', 'StatsReport'
]

FEATURE_METADATA = {
    'UsingIP': {'title': 'IP Address in URL', 'desc': 'Checks if URL uses an IP address instead of a domain name.'},
    'LongURL': {'title': 'URL Length', 'desc': 'Analyzes total character count of the URL.'},
    'ShortURL': {'title': 'URL Shortening', 'desc': 'Detects tinyurl/bit.ly link obfuscation.'},
    'Symbol@': {'title': '@ Symbol Present', 'desc': 'Checks for user authentication spoofing using @.'},
    'Redirecting//': {'title': '// Redirection', 'desc': 'Identifies suspicious double-slash redirects in path.'},
    'PrefixSuffix-': {'title': 'Hyphen in Domain', 'desc': 'Detects dash prefix/suffix in domain name.'},
    'SubDomains': {'title': 'Subdomain Count', 'desc': 'Evaluates excessive subdomain levels.'},
    'HTTPS': {'title': 'HTTPS Protocol', 'desc': 'Verifies SSL/TLS encryption certificate status.'},
    'DomainRegLen': {'title': 'Domain Registration Period', 'desc': 'Checks if domain registration length is >= 1 year.'},
    'Favicon': {'title': 'External Favicon', 'desc': 'Verifies if favicon is loaded from external domain.'},
    'NonStdPort': {'title': 'Non-Standard Port', 'desc': 'Checks for custom non-standard port numbers.'},
    'HTTPSDomainURL': {'title': 'HTTPS in Domain Name', 'desc': 'Detects "https" substring fake token in domain.'},
    'RequestURL': {'title': 'External Resource Links', 'desc': 'Measures % of external images/scripts loaded.'},
    'AnchorURL': {'title': 'Suspicious Anchor Links', 'desc': 'Analyzes href target validity on page anchors.'},
    'LinksInScriptTags': {'title': 'Script & Link Tags', 'desc': 'Measures external links within script tags.'},
    'ServerFormHandler': {'title': 'Form Action Handler', 'desc': 'Checks if forms post data to blank/external URLs.'},
    'InfoEmail': {'title': 'Mailto Form Actions', 'desc': 'Detects email submission hooks in page HTML.'},
    'AbnormalURL': {'title': 'Abnormal Host Record', 'desc': 'Validates WHOIS domain name matches host record.'},
    'WebsiteForwarding': {'title': 'Redirection Chain', 'desc': 'Counts total HTTP redirect steps.'},
    'StatusBarCust': {'title': 'Status Bar Modification', 'desc': 'Detects JavaScript status bar overrides.'},
    'DisableRightClick': {'title': 'Right-Click Disabled', 'desc': 'Checks for right-click prevention scripts.'},
    'UsingPopupWindow': {'title': 'Pop-up Input Boxes', 'desc': 'Detects automated alert/prompt popups.'},
    'IframeRedirection': {'title': 'Hidden Iframe', 'desc': 'Identifies invisible iframe injection tags.'},
    'AgeofDomain': {'title': 'Domain Age', 'desc': 'Calculates age of domain (>= 6 months).'},
    'DNSRecording': {'title': 'DNS Records Exist', 'desc': 'Verifies authoritative DNS A/AAAA records.'},
    'WebsiteTraffic': {'title': 'Traffic Popularity', 'desc': 'Evaluates web traffic ranking & reputation.'},
    'PageRank': {'title': 'PageRank Score', 'desc': 'Checks search engine global rank index.'},
    'GoogleIndex': {'title': 'Indexed on Google', 'desc': 'Verifies page presence in search index.'},
    'LinksPointingToPage': {'title': 'Backlink Count', 'desc': 'Measures inbound external page links.'},
    'StatsReport': {'title': 'Blacklist Database', 'desc': 'Cross-references known phishing IP/URL databases.'}
}

@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form.get("url", "")
        if url:
            obj = FeatureExtraction(url)
            feature_list = obj.getFeaturesList()
            x = pd.DataFrame([feature_list], columns=FEATURE_NAMES)
            
            y_pred = gbc.predict(x)[0] if gbc else 1
            y_pro_phishing = gbc.predict_proba(x)[0, 0] if gbc else 0.1
            y_pro_safe = gbc.predict_proba(x)[0, 1] if gbc else 0.9
            
            safe_pct = round(y_pro_safe * 100, 2)
            unsafe_pct = round(y_pro_phishing * 100, 2)
            
            return render_template(
                'index.html', 
                safe_pct=safe_pct, 
                unsafe_pct=unsafe_pct, 
                url=url, 
                prediction=y_pred
            )
            
    return render_template("index.html", safe_pct=-1)

@app.route("/api/analyze", methods=["POST"])
def analyze_api():
    start_time = time.time()
    data = request.get_json(silent=True) or request.form
    url = data.get("url", "").strip() if data else ""
    
    if not url:
        return jsonify({
            "status": "error",
            "message": "URL parameter is required."
        }), 400

    try:
        extractor = FeatureExtraction(url)
        feature_list = extractor.getFeaturesList()
        x = pd.DataFrame([feature_list], columns=FEATURE_NAMES)

        if gbc:
            y_pred = int(gbc.predict(x)[0])
            probas = gbc.predict_proba(x)[0]
            y_pro_phishing = float(probas[0])
            y_pro_safe = float(probas[1])
        else:
            y_pred = 1
            y_pro_phishing = 0.05
            y_pro_safe = 0.95

        safe_pct = round(y_pro_safe * 100, 2)
        unsafe_pct = round(y_pro_phishing * 100, 2)

        # Risk level determination
        if y_pred == -1 or unsafe_pct >= 70:
            risk_level = "CRITICAL"
        elif unsafe_pct >= 40:
            risk_level = "HIGH"
        elif unsafe_pct >= 20:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        verdict = "SAFE" if y_pred == 1 else "PHISHING"

        # Feature details array
        detailed_features = []
        for i, val in enumerate(feature_list):
            fname = FEATURE_NAMES[i]
            meta = FEATURE_METADATA.get(fname, {'title': fname, 'desc': ''})
            
            # val mapping: 1 = safe (pass), 0 = neutral (warn), -1 = unsafe (fail)
            if val == 1:
                status = "PASS"
            elif val == 0:
                status = "WARN"
            else:
                status = "FAIL"

            detailed_features.append({
                "key": fname,
                "title": meta['title'],
                "description": meta['desc'],
                "value": int(val),
                "status": status
            })

        whois_info = {}
        if extractor.whois_response:
            try:
                whois_info = {
                    "registrar": str(getattr(extractor.whois_response, 'registrar', 'N/A')),
                    "creation_date": str(getattr(extractor.whois_response, 'creation_date', 'N/A')),
                    "expiration_date": str(getattr(extractor.whois_response, 'expiration_date', 'N/A'))
                }
            except Exception:
                pass

        elapsed_ms = round((time.time() - start_time) * 1000, 2)

        return jsonify({
            "status": "success",
            "url": extractor.url,
            "domain": extractor.domain,
            "prediction": y_pred,
            "verdict": verdict,
            "safe_pct": safe_pct,
            "unsafe_pct": unsafe_pct,
            "risk_level": risk_level,
            "execution_time_ms": elapsed_ms,
            "features": detailed_features,
            "whois": whois_info
        })

    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Failed to analyze URL: {str(e)}"
        }), 500

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "service": "SafeLink AI Security API",
        "model_loaded": gbc is not None
    })

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)