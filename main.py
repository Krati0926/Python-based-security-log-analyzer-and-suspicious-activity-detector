
import re
import csv
from collections import defaultdict
from datetime import datetime

LOG_FILE = "sample_auth.log"

# Store failed login attempts by IP address
failed_attempts = defaultdict(int)
alerts = []
total_events = 0

def analyze_logs():
    global total_events

    try:
        with open(LOG_FILE, "r") as file:
            logs = file.readlines()
    except FileNotFoundError:
        print("Error: sample_auth.log file not found!")
        return

    for line in logs:
        total_events += 1

        failed = re.search(
            r"Failed password.*from (\d+\.\d+\.\d+\.\d+)", line
        )
        success = re.search(
            r"Accepted password.*from (\d+\.\d+\.\d+\.\d+)", line
        )

        if failed:
            ip = failed.group(1)
            failed_attempts[ip] += 1

        elif success:
            ip = success.group(1)

            if failed_attempts[ip] >= 2:
                alerts.append({
                    "IP Address": ip,
                    "Activity": "Successful login after repeated failures",
                    "Severity": "High"
                })

    for ip, count in failed_attempts.items():
        if count >= 5:
            severity = "High"
        elif count >= 3:
            severity = "Medium"
        else:
            severity = "Low"

        alerts.append({
            "IP Address": ip,
            "Activity": f"{count} failed login attempts",
            "Severity": severity
        })

def generate_report():
    with open("security_report.txt", "w") as report:
        report.write("SECURITY LOG ANALYSIS REPORT\n")
        report.write("=" * 35 + "\n")
        report.write(f"Date: {datetime.now()}\n")
        report.write(f"Total log events: {total_events}\n")
        report.write(f"Unique IP addresses: {len(failed_attempts)}\n")
        report.write(f"Total alerts: {len(alerts)}\n\n")

        for alert in alerts:
            report.write(
                f"{alert['IP Address']} | "
                f"{alert['Activity']} | "
                f"{alert['Severity']}\n"
            )

    with open("security_alerts.csv", "w", newline="") as file:
        fields = ["IP Address", "Activity", "Severity"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    print("\nSecurity Log Analysis Completed!")
    print("Total events analyzed:", total_events)
    print("Total alerts generated:", len(alerts))
    print("Report saved as security_report.txt")
    print("Alerts saved as security_alerts.csv")

if __name__ == "__main__":
    analyze_logs()
    generate_report()