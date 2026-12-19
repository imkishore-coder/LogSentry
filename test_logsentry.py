from logsentry import detect_brute_force, parse_linux_auth_logs

from datetime import datetime, timedelta

from logsentry import detect_brute_force


def create_logs(ip, minutes, status="FAILED"):
    start = datetime(2026, 12, 19, 9, 0, 0)

    return [
        {
            "ip": ip,
            "timestamp": start + timedelta(minutes=minute),
            "status": status,
            "username": "testuser"
        }
        for minute in minutes
    ]


def test_detect_five_failures_within_two_minutes():
    logs = create_logs(
        "192.168.1.50",
        [0, 0.5, 1, 1.5, 2]
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.50"


def test_four_failures_should_not_trigger_alert():
    logs = create_logs(
        "192.168.1.50",
        [0, 0.5, 1, 1.5]
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_five_failures_spread_over_one_hour():
    logs = create_logs(
        "192.168.1.50",
        [0, 15, 30, 45, 60]
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_successful_logins_should_be_ignored():
    logs = create_logs(
        "192.168.1.50",
        [0, 0.5, 1, 1.5, 2],
        status="SUCCESS"
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_failures_from_different_ips_are_not_combined():
    logs = (
        create_logs("192.168.1.50", [0, 0.5, 1])
        + create_logs("192.168.1.51", [0, 0.5])
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 0


def test_failures_exactly_two_minutes_apart():
    logs = create_logs(
        "192.168.1.50",
        [0, 0.5, 1, 1.5, 2]
    )

    alerts = detect_brute_force(logs)

    assert len(alerts) == 1
    assert alerts[0]["failed_attempts"] == 5


def test_linux_parser_successful_login(tmp_path):
    log_file = tmp_path / "linux.log"
    log_file.write_text(
        "Dec 19 09:00:00 ubuntu sshd[1234]: "
        "Accepted password for kishore from "
        "192.168.1.10 port 54321 ssh2\n",
        encoding="utf-8"
    )

    logs, malformed = parse_linux_auth_logs(str(log_file))

    assert len(logs) == 1
    assert logs[0]["username"] == "kishore"
    assert logs[0]["status"] == "SUCCESS"
    assert logs[0]["ip"] == "192.168.1.10"
    assert malformed == 0


def test_linux_parser_failed_invalid_user(tmp_path):
    log_file = tmp_path / "linux.log"
    log_file.write_text(
        "Dec 19 09:02:00 ubuntu sshd[1236]: "
        "Failed password for invalid user hacker from "
        "192.168.1.50 port 54323 ssh2\n",
        encoding="utf-8"
    )

    logs, malformed = parse_linux_auth_logs(str(log_file))

    assert len(logs) == 1
    assert logs[0]["username"] == "hacker"
    assert logs[0]["status"] == "FAILED"
    assert malformed == 0


def test_linux_parser_counts_malformed_lines(tmp_path):
    log_file = tmp_path / "linux.log"
    log_file.write_text(
        "This is not a valid Linux authentication log\n",
        encoding="utf-8"
    )

    logs, malformed = parse_linux_auth_logs(str(log_file))

    assert len(logs) == 0
    assert malformed == 1


def test_linux_parser_empty_file(tmp_path):
    log_file = tmp_path / "linux.log"
    log_file.write_text("", encoding="utf-8")

    logs, malformed = parse_linux_auth_logs(str(log_file))

    assert logs == []
    assert malformed == 0

