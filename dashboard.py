
import streamlit as st
import pandas as pd

from logsentry import (
    parse_logs,
    parse_linux_auth_logs,
    detect_brute_force
)


st.set_page_config(
    page_title="LogSentry | Security Monitor",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- PAGE HEADER ----------------

st.title("🛡️ LogSentry Security Monitor")
st.caption("Authentication Log Analysis & Brute-force Detection")

st.divider()


# ---------------- SIDEBAR ----------------

st.sidebar.header("Log Configuration")

log_format = st.sidebar.selectbox(
    "Select Log Format",
    ["Custom", "Linux Auth.log"]
)

uploaded_file = st.sidebar.file_uploader(
    "Upload Authentication Log",
    type=["log", "txt"]
)

threshold = st.sidebar.number_input(
    "Failed Attempts Threshold",
    min_value=1,
    max_value=100,
    value=5
)

window_minutes = st.sidebar.number_input(
    "Time Window (Minutes)",
    min_value=1,
    max_value=60,
    value=2
)


# ---------------- MAIN ANALYSIS ----------------

if uploaded_file is None:

    st.info("Upload an authentication log file to begin analysis.")

else:

    try:
        content = uploaded_file.getvalue().decode("utf-8")

        if not content.strip():
            st.error("The uploaded log file is empty.")
            st.stop()

        if log_format == "Custom":
            from logsentry import LOG_PATTERN

            logs = []
            malformed_lines = 0

            from datetime import datetime

            for line in content.splitlines():
                match = LOG_PATTERN.fullmatch(line.strip())

                if match:
                    log = match.groupdict()
                    log["timestamp"] = datetime.strptime(
                        log["timestamp"],
                        "%Y-%m-%d %H:%M:%S"
                    )
                    logs.append(log)
                else:
                    malformed_lines += 1

        else:
            from logsentry import LINUX_LOG_PATTERN
            from datetime import datetime

            logs = []
            malformed_lines = 0

            for line in content.splitlines():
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
                    logs.append(log)

                else:
                    malformed_lines += 1

        # Apply dashboard detection settings.
        import logsentry

        original_threshold = logsentry.THRESHOLD
        original_window = logsentry.TIME_WINDOW

        logsentry.THRESHOLD = threshold
        logsentry.TIME_WINDOW = pd.Timedelta(
            minutes=window_minutes
        ).to_pytimedelta()

        alerts = detect_brute_force(logs)

        logsentry.THRESHOLD = original_threshold
        logsentry.TIME_WINDOW = original_window

        # ---------------- METRICS ----------------

        total_logins = len(logs)

        successful = sum(
            log["status"] == "SUCCESS" for log in logs
        )

        failed = sum(
            log["status"] == "FAILED" for log in logs
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Logins", total_logins)
        col2.metric("Successful", successful)
        col3.metric("Failed", failed)
        col4.metric("Security Alerts", len(alerts))

        st.divider()

        # ---------------- MALFORMED LOGS ----------------

        if malformed_lines:
            st.warning(f"{malformed_lines} malformed log entries skipped.")

        # ---------------- FAILED LOGIN CHART ----------------

        st.subheader("📊 Failed Login Activity")

        failed_logs = [
            log for log in logs
            if log["status"] == "FAILED"
        ]

        if failed_logs:
            chart_data = pd.DataFrame(failed_logs)

            chart_data["timestamp"] = pd.to_datetime(
                chart_data["timestamp"]
            )

            chart_data = (
                chart_data
                .set_index("timestamp")
                .resample("1min")
                .size()
                .reset_index(name="Failed Logins")
            )

            st.line_chart(
                chart_data,
                x="timestamp",
                y="Failed Logins"
            )

        else:
            st.info("No failed login activity found.")

        # ---------------- SECURITY ALERTS ----------------

        st.subheader("🚨 Detected Security Alerts")

        if alerts:
            alert_data = pd.DataFrame(alerts)

            st.dataframe(
                alert_data[
                    [
                        "time",
                        "ip",
                        "user",
                        "failed_attempts",
                        "rule_name"
                    ]
                ],
                width="stretch"
            )

            csv_data = alert_data[
                [
                    "time",
                    "ip",
                    "user",
                    "failed_attempts",
                    "rule_name"
                ]
            ].to_csv(index=False).encode("utf-8")

            json_data = alert_data[
                [
                    "time",
                    "ip",
                    "user",
                    "failed_attempts",
                    "rule_name"
                ]
            ].to_json(
                orient="records",
                indent=4
            ).encode("utf-8")

            col1, col2 = st.columns(2)

            col1.download_button(
                "Download CSV Report",
                csv_data,
                "alerts.csv",
                "text/csv"
            )

            col2.download_button(
                "Download JSON Report",
                json_data,
                "alerts.json",
                "application/json"
            )

        else:
            st.success("No brute-force activity detected.")

    except UnicodeDecodeError:
        st.error("Unable to read file. Please upload a UTF-8 text log.")

    except Exception as error:
        st.error(f"Analysis error: {error}")
