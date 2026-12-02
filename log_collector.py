
import subprocess
import json

def collect_sysmon_logs():
    command = [
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 10 | ForEach-Object { [PSCustomObject]@{TimeCreated=$_.TimeCreated.ToString('o'); EventID=$_.Id; Message=$_.Message} } | ConvertTo-Json -Depth 3"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        print("Error reading Sysmon logs:")
        print(result.stderr)
        return []

    if not result.stdout.strip():
        print("No Sysmon events found.")
        return []

    events = json.loads(result.stdout)

    if isinstance(events, dict):
        events = [events]

    for event in events:
        print("\n----- SYSMON EVENT -----")
        print("Time:", event["TimeCreated"])
        print("Event ID:", event["EventID"])
        print("Details:", event["Message"][:500])

    return events


if __name__ == "__main__":
    collect_sysmon_logs()
