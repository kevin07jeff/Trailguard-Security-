
import hashlib
import socket
from datetime import datetime, timezone

from backend.app.database import database_connection, initialize_database
from backend.app.security_engine.log_collector import collect_sysmon_logs
from backend.app.security_engine.threat_detector import detect_threats
from backend.app.security_engine.anomaly_detection import detect_anomalies
from backend.app.security_engine.ai_investigator import investigate_alert


def get_event_type(event_id):
    event_types = {
        1: "process_create",
        2: "file_creation_time_changed",
        3: "network_connection",
        5: "process_terminate",
        7: "image_loaded",
        11: "file_created",
        22: "dns_query"
    }

    return event_types.get(event_id, f"sysmon_event_{event_id}")


def process_events(events):

    if not events:
        print("No Sysmon events to process.")
        return

    anomaly_results = detect_anomalies(events)

    total_saved = 0
    total_alerts = 0

    for event, anomaly in zip(events, anomaly_results):

        message = event.get("Message", "")
        event_id = int(event.get("EventID", 0))

        rule_alerts = detect_threats([event])
        rule_detected = bool(rule_alerts)

        is_anomaly = anomaly.get("status") == "Anomaly"

        if rule_detected:
            severity = "high"
        elif is_anomaly:
            severity = "medium"
        else:
            severity = "low"

        timestamp = datetime.fromisoformat(
            event["TimeCreated"].replace("Z", "+00:00")
        ).astimezone(timezone.utc).isoformat()

        unique_value = (
            event["TimeCreated"] + str(event_id) + message
        )

        unique_id = hashlib.sha256(
            unique_value.encode("utf-8")
        ).hexdigest()[:32]

        description = message[:4000]
        raw_reference = message[:2048]

        with database_connection() as connection:

            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO security_events (
                    event_id, timestamp, host, source_tool,
                    event_type, severity, description, raw_reference
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    unique_id,
                    timestamp,
                    socket.gethostname(),
                    "Sysmon",
                    get_event_type(event_id),
                    severity,
                    description,
                    raw_reference
                )
            )

            if cursor.rowcount == 0:
                continue

            total_saved += 1

            if rule_detected or is_anomaly:

                if rule_detected:
                    reason = rule_alerts[0]["description"]
                else:
                    reason = "Unusual activity identified by anomaly detection"

                alert_input = {
                    "description": reason,
                    "severity": severity,
                    "evidence": message[:500]
                }

                report = investigate_alert(alert_input)

                alert_description = (
                    report["analysis"] + "\n"
                    + "Evidence: " + report["evidence"] + "\n"
                    + "Recommendation: " + report["recommendation"]
                )

                alert_id = hashlib.sha256(
                    (unique_id + "alert").encode("utf-8")
                ).hexdigest()[:32]

                connection.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, event_id, title, severity,
                        description, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        unique_id,
                        reason,
                        severity,
                        alert_description,
                        "open",
                        datetime.now(timezone.utc).isoformat()
                    )
                )

                total_alerts += 1

    print("\n========== TRAILGUARD MONITORING REPORT ==========")
    print("Events collected:", len(events))
    print("New events saved:", total_saved)
    print("Alerts generated:", total_alerts)


if __name__ == "__main__":

    print("Starting TrailGuard Security Monitoring...")

    initialize_database()

    collected_events = collect_sysmon_logs()

    process_events(collected_events)
