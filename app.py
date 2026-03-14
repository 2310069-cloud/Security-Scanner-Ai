"""
app.py
------
Main Flask application entry point for the AI Website Security Scanner.

Routes:
  GET  /        → Serves the main UI (index.html)
  POST /scan    → Accepts JSON {url}, runs all scanners, returns report JSON
"""

import urllib3
from flask import Flask, render_template, request, jsonify

from scanner import run_scan
from report.report_generator import generate_report

# Suppress SSL warnings when scanning HTTP-only or self-signed sites
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)


@app.route("/")
def index():
    """Serve the main scanner UI."""
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    """
    Accepts: POST JSON { "url": "https://example.com" }
    Returns: JSON report with findings and risk levels.
    """
    data = request.get_json(silent=True)

    if not data or not data.get("url"):
        return jsonify({"error": "Please provide a URL to scan."}), 400

    url = data["url"].strip()

    # Normalize: add https:// if scheme is missing
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    try:
        # Run all scanners
        findings = run_scan(url)

        # Generate the structured report
        report = generate_report(url, findings)

        return jsonify(report), 200

    except Exception as e:
        return jsonify({"error": f"Scan failed: {str(e)}"}), 500


if __name__ == "__main__":
    print("=" * 60)
    print("  🔒 AI Website Security Scanner")
    print("  Open your browser at: http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, host="127.0.0.1", port=5000)
