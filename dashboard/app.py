from flask import Flask, render_template
import json

app = Flask(__name__)


@app.route("/")
def home():

    with open(
        "reports/findings.json",
        "r",
        encoding="utf-8"
    ) as file:

        findings = json.load(file)

    risk_score = findings["risk_score"]

    if risk_score >= 70:
        risk_level = "HIGH"

    elif risk_score >= 30:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    dashboard_data = {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "packets": findings["packet_count"],
        "connections": findings["connection_count"],
        "alerts": len(findings["alerts"])
    }

    return render_template(
        "index.html",
        dashboard=dashboard_data,
        alerts=findings["alerts"]
    )


if __name__ == "__main__":
    app.run(debug=True)