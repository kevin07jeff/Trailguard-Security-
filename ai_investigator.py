
def investigate_alert(alert):
    """
    Generates an investigation summary for a detected security alert.
    """

    description = alert.get("description", "Unknown activity")
    severity = alert.get("severity", "medium")
    evidence = alert.get("evidence", "No evidence available")

    if severity == "high":
        risk = "High risk"
        recommendation = "Investigate immediately and check the affected system."
    elif severity == "medium":
        risk = "Medium risk"
        recommendation = "Review the activity and monitor the system."
    else:
        risk = "Low risk"
        recommendation = "Continue monitoring for unusual activity."

    investigation = {
        "alert_description": description,
        "risk_assessment": risk,
        "analysis": (
            "The system identified suspicious activity. "
            "Further investigation is required to confirm whether it is malicious."
        ),
        "evidence": evidence,
        "recommendation": recommendation
    }

    return investigation


if __name__ == "__main__":

    sample_alert = {
        "description": "Suspicious process running from a temporary folder",
        "severity": "high",
        "evidence": "Process detected in Windows Temp directory"
    }

    report = investigate_alert(sample_alert)

    print("\n========== TRAILGUARD AI INVESTIGATION ==========")

    for key, value in report.items():
        print(key.replace("_", " ").title() + ":", value)
