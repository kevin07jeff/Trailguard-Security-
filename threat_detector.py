
def detect_threats(events):
    alerts = []

    suspicious_keywords = [
        "mimikatz",
        "powersploit",
        "psexec",
        "encodedcommand",
        " -enc "
    ]

    suspicious_locations = [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\"
    ]

    for event in events:
        event_id = int(event.get("EventID", 0))
        message = event.get("Message", "")
        message_lower = message.lower()

        reasons = []

        if event_id == 1:
            if any(word in message_lower for word in suspicious_keywords):
                reasons.append("Suspicious command or tool detected")

            if any(path in message_lower for path in suspicious_locations):
                reasons.append("Process running from a temporary folder")

        if reasons:
            alerts.append({
                "source": "Sysmon",
                "event_id": event_id,
                "severity": "high",
                "description": "; ".join(reasons),
                "evidence": message[:500],
                "status": "open"
            })

    return alerts


if __name__ == "__main__":
    from log_collector import collect_sysmon_logs

    events = collect_sysmon_logs()
    alerts = detect_threats(events)

    print("\n========== TRAILGUARD THREAT REPORT ==========")

    if alerts:
        for alert in alerts:
            print("\nTHREAT DETECTED")
            print("Severity:", alert["severity"])
            print("Description:", alert["description"])
            print("Evidence:", alert["evidence"])
    else:
        print("No suspicious activity detected in the collected events.")

    print("\nTotal events analysed:", len(events))
    print("Total alerts generated:", len(alerts))
