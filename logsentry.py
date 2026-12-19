import argparse
import csv
import json
import os
import re
from datetime import datetime, timedelta
from collections import defaultdict, deque

LOG_FILE = "sample_auth.log"

# Detection configuration
THRESHOLD = 5
TIME_WINDOW = timedelta(minutes=2)

LOG_PATTERN = re.compile(
    r"\[(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] "
    r"user=(?P<username>\w+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)"
)

LINUX_LOG_PATTERN = re.compile(
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"\S+ sshd\[\d+\]: "
    r"(?P<event>Accepted|Failed) password for "
    r"(?:invalid user )?"
    r"(?P<username>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"port \d+ ssh2"
)


def parse_logs(filename):
    parsed_logs = []
    malformed_lines = 0

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            match = LOG_PATTERN.fullmatch(line.strip())

            if match:
                log = match.groupdict()
                log["timestamp"] = datetime.strptime(
                    log["timestamp"], "%Y-%m-%d %H:%M:%S"
                )
                parsed_logs.append(log)
            else:
                malformed_lines += 1

    return parsed_logs, malformed_lines

def parse_linux_auth_logs(filename):
    parsed_logs = []
    malformed_lines = 0

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            match = LINUX_LOG_PATTERN.fullmatch(line.strip())

            if match:
                log = match.groupdict()

                log["timestamp"] = datetime.strptime(
                    f"{log['timestamp']} {datetime.now().year}",
                    "%b %d %H:%M:%S %Y"
                )

                log["status"] = (
                    "SUCCESS"
                    if log["event"] == "Accepted"
                    else "FAILED"
                )

                del log["event"]
                parsed_logs.append(log)

            else:
                malformed_lines += 1

    return parsed_logs, malformed_lines


def detect_brute_force(logs):
    failures_by_ip = defaultdict(list)

    for log in logs:
        if log["status"] == "FAILED":
            failures_by_ip[log["ip"]].append(log)

    alerts = []

    for ip, failed_logs in failures_by_ip.items():
        failed_logs.sort(key=lambda log: log["timestamp"])
        window = deque()

        for current_log in failed_logs:
            current_time = current_log["timestamp"]
            window.append(current_log)

            while current_time - window[0]["timestamp"] > TIME_WINDOW:
                window.popleft()

            if len(window) >= THRESHOLD:
                usernames = sorted({
                    item["username"] for item in window
                })

                alerts.append({
                    "time": current_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "ip": ip,
                    "user": ", ".join(usernames),
                    "failed_attempts": len(window),
                    "rule_name": "Brute-force login detection",
                    "first_attempt": window[0]["timestamp"],
                    "last_attempt": current_time
                })
                break

    return alerts

def display_summary(logs, malformed_lines):
    total = len(logs)

    successful = sum(
        1 for log in logs if log["status"] == "SUCCESS"
    )

    failed = sum(
        1 for log in logs if log["status"] == "FAILED"
    )

    print("\n========== LOGSENTRY SUMMARY ==========")
    print(f"Total valid logs    : {total}")
    print(f"Successful logins   : {successful}")
    print(f"Failed logins       : {failed}")
    print(f"Malformed lines     : {malformed_lines}")
    print("=======================================")


def display_alerts(alerts):
    print("\n========== SECURITY ALERTS ==========")

    if not alerts:
        print("No suspicious activity detected.")
    else:
        for alert in alerts:
            print("[BRUTE-FORCE DETECTED]")
            print(f"IP Address       : {alert['ip']}")
            print(f"Failed Attempts  : {alert['failed_attempts']}")
            print(f"First Attempt    : {alert['first_attempt']}")
            print(f"Last Attempt     : {alert['last_attempt']}")

    print("======================================")

def export_alerts_csv(alerts, filename="alerts.csv"):
    fieldnames = [
        "time",
        "ip",
        "user",
        "failed_attempts",
        "rule_name"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for alert in alerts:
            writer.writerow({
                field: alert[field]
                for field in fieldnames
            })


def export_alerts_json(alerts, filename="alerts.json"):
    export_data = [
        {
            "time": alert["time"],
            "ip": alert["ip"],
            "user": alert["user"],
            "failed_attempts": alert["failed_attempts"],
            "rule_name": alert["rule_name"]
        }
        for alert in alerts
    ]

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(export_data, file, indent=4)


def main():
    parser = argparse.ArgumentParser(
        description="LogSentry - Brute-force Login Detector"
    )

    parser.add_argument(
        "logfile",
        nargs="?",
        default=LOG_FILE,
        help="Path to the authentication log file"
    )

    parser.add_argument(
        "--format",
        choices=["custom", "linux"],
        default="custom",
        help="Log format: custom or linux"
    )

    args = parser.parse_args()

    try:
        if args.format == "linux":
            logs, malformed_lines = parse_linux_auth_logs(args.logfile)
        else:
            logs, malformed_lines = parse_logs(args.logfile)

    except FileNotFoundError:
        print(f"Error: File not found: {args.logfile}")
        return

    except PermissionError:
        print(f"Error: Permission denied: {args.logfile}")
        return

    except OSError as error:
        print(f"Error reading file: {error}")
        return

    if not logs and malformed_lines == 0:
        print("Error: Log file is empty.")
        return

    display_summary(logs, malformed_lines)

    alerts = detect_brute_force(logs)
    display_alerts(alerts)

    export_alerts_csv(alerts)
    export_alerts_json(alerts)

    print("\nReports exported successfully:")
    print("- alerts.csv")
    print("- alerts.json")


if __name__ == "__main__":
    main()