import os
import re
import requests
from flask import Flask, render_template, request, jsonify
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")


# ----------------------------------------------------------------------
# Step 1: Detect indicator type
# ----------------------------------------------------------------------
def detect_indicator_type(indicator: str) -> str:
    indicator = indicator.strip()

    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    hash_pattern = r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$"
    domain_pattern = r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"

    if re.match(ip_pattern, indicator):
        return "ip"
    elif re.match(hash_pattern, indicator):
        return "hash"
    elif re.match(domain_pattern, indicator):
        return "domain"
    else:
        return "unknown"


# ----------------------------------------------------------------------
# Step 2: VirusTotal enrichment
# ----------------------------------------------------------------------
def query_virustotal(indicator: str, itype: str) -> dict:
    headers = {"x-apikey": VT_API_KEY}

    if itype == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
    elif itype == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
    elif itype == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{indicator}"
    else:
        return {"error": "Unsupported indicator type for VirusTotal"}

    try:
        resp = requests.get(url, headers=headers, timeout=15)

        if resp.status_code != 200:
            return {"error": f"VirusTotal returned status {resp.status_code}"}

        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})

        return {
            "malicious_votes": stats.get("malicious", 0),
            "suspicious_votes": stats.get("suspicious", 0),
            "harmless_votes": stats.get("harmless", 0),
            "undetected_votes": stats.get("undetected", 0),
            "reputation": data.get("reputation", "N/A"),
            "country": data.get("country", "N/A"),
            "as_owner": data.get("as_owner", "N/A"),
        }

    except requests.exceptions.RequestException as e:
        return {"error": str(e)}


# ----------------------------------------------------------------------
# Step 3: AbuseIPDB enrichment
# ----------------------------------------------------------------------
def query_abuseipdb(ip: str) -> dict:
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    try:
        resp = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=15
        )

        if resp.status_code != 200:
            return {"error": f"AbuseIPDB returned status {resp.status_code}"}

        data = resp.json().get("data", {})

        return {
            "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country_code": data.get("countryCode", "N/A"),
            "isp": data.get("isp", "N/A"),
            "is_whitelisted": data.get("isWhitelisted", False),
        }

    except requests.exceptions.RequestException as e:
        return {"error": str(e)}


# ----------------------------------------------------------------------
# Step 4: Local SOC Triage Logic
# ----------------------------------------------------------------------
def local_triage(vt_data: dict, abuse_data: dict) -> dict:

    malicious = vt_data.get("malicious_votes", 0)
    suspicious = vt_data.get("suspicious_votes", 0)

    abuse_score = 0

    if isinstance(abuse_data, dict):
        abuse_score = abuse_data.get("abuse_confidence_score", 0)

    score = (malicious * 10) + (suspicious * 5) + abuse_score

    if score >= 80:
        severity = "Critical"
        classification = "True Positive"

    elif score >= 50:
        severity = "High"
        classification = "True Positive"

    elif score >= 20:
        severity = "Medium"
        classification = "Needs Further Investigation"

    elif score > 0:
        severity = "Low"
        classification = "Needs Further Investigation"

    else:
        severity = "Informational"
        classification = "False Positive"

    return {
        "classification": classification,
        "severity": severity,
        "confidence_percent": min(score, 100),
        "summary": (
            f"VirusTotal malicious={malicious}, "
            f"suspicious={suspicious}, "
            f"AbuseIPDB score={abuse_score}"
        ),
        "recommended_actions": [
            "Review related logs",
            "Check endpoint activity",
            "Investigate source and destination traffic",
            "Block IOC if confirmed malicious"
        ]
    }


# ----------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/triage", methods=["POST"])
def triage():

    payload = request.get_json(force=True)

    indicator = payload.get("indicator", "").strip()

    if not indicator:
        return jsonify({
            "error": "No indicator provided"
        }), 400

    itype = detect_indicator_type(indicator)

    if itype == "unknown":
        return jsonify({
            "error": "Could not detect indicator type (IP / domain / hash)"
        }), 400

    vt_data = query_virustotal(indicator, itype)

    if itype == "ip":
        abuse_data = query_abuseipdb(indicator)
    else:
        abuse_data = {
            "note": "Not applicable for this indicator type"
        }

    ai_result = local_triage(vt_data, abuse_data)

    return jsonify({
        "indicator": indicator,
        "type": itype,
        "virustotal": vt_data,
        "abuseipdb": abuse_data,
        "ai_analysis": ai_result
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
