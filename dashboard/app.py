"""
Flask dashboard for viewing the findings.
"""

import json
import os
import sys

from flask import Flask, render_template

# Find the project folder so imports and reports work from anywhere
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

from dashboard.dashboard_data import build_dashboard_data

# Findings saved by main.py
FINDINGS_FILE = os.path.join(PROJECT_ROOT, "reports", "findings.json")

# Create the Flask app
app = Flask(__name__)


# Show the dashboard home page
@app.route("/")
def home():

    # Stop if the analysis hasn't been run yet
    if not os.path.exists(FINDINGS_FILE):
        return "No findings yet. Run main.py on a capture first.", 404

    # Load the latest findings
    with open(FINDINGS_FILE, "r", encoding="utf-8") as file:
        findings = json.load(file)

    # Fill the page with the findings
    return render_template(
        "index.html",
        dashboard=build_dashboard_data(findings),
        alerts=findings["alerts"]
    )


# Run the dashboard locally
if __name__ == "__main__":
    app.run(debug=True, port=5002)
