
import numpy as np
from sklearn.ensemble import IsolationForest


def detect_anomalies(events):

    if not events:
        print("No events available for analysis.")
        return []

    features = []

    for event in events:
        event_id = int(event.get("EventID", 0))
        message = event.get("Message", "")

        process_count = message.lower().count("process")
        network_count = message.lower().count("destination")
        message_length = len(message)

        features.append([
            event_id,
            process_count,
            network_count,
            message_length
        ])

    model = IsolationForest(
        contamination=0.2,
        random_state=42
    )

    predictions = model.fit_predict(np.array(features))

    results = []

    for event, prediction in zip(events, predictions):

        status = "Anomaly" if prediction == -1 else "Normal"

        result = {
            "event_id": event.get("EventID"),
            "status": status,
            "details": event.get("Message", "")[:300]
        }

        results.append(result)

    return results


if __name__ == "__main__":

    from log_collector import collect_sysmon_logs

    events = collect_sysmon_logs()

    results = detect_anomalies(events)

    print("\n========== TRAILGUARD AI ANOMALY REPORT ==========")

    for result in results:
        print("\nEvent ID:", result["event_id"])
        print("Status:", result["status"])
        print("Details:", result["details"])

    anomaly_count = sum(
        1 for result in results
        if result["status"] == "Anomaly"
    )

    print("\nTotal events analysed:", len(results))
    print("Anomalies identified:", anomaly_count)
