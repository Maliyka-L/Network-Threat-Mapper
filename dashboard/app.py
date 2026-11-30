from flask import Flask, render_template

app = Flask(__name__)


@app.route("/")
def home():

    dashboard_data = {
        "risk_score": 80,
        "risk_level": "HIGH",
        "packets": 28637,
        "connections": 500,
        "alerts": 4
    }

    alert_data = [
        {
            "severity": "HIGH",
            "type": "Port Scan",
            "mitre": "T1046"
        }
    ]

    return render_template(
        "index.html",
        dashboard=dashboard_data,
        alerts=alert_data
    )


if __name__ == "__main__":
    app.run(debug=True)