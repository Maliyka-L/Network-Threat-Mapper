"""
Risk scoring functions.
"""

# Points added for each alert severity
SEVERITY_POINTS = {
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5
}


# Work out an overall score out of 100
def calculate_risk_score(alerts):

    score = 0

    for alert in alerts:
        score += SEVERITY_POINTS.get(alert["severity"], 0)

    # Cap the score at 100
    return min(score, 100)


# Turn the score into a risk level
def get_risk_level(score):

    if score >= 70:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"
