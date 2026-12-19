# LogSentry - Brute-force Login Detector

A Python-based cybersecurity tool for authentication log analysis and detecting suspicious login activity, including potential brute-force attacks.

## Project Overview

LogSentry analyzes authentication logs, identifies repeated failed login attempts, and generates security alerts when suspicious activity is detected.

It supports custom authentication logs and Linux SSH authentication logs. It also provides a Streamlit dashboard for visualizing login activity and security alerts.

## Features

### 1. Authentication Log Parsing
- Parses custom authentication log files.
- Supports Linux SSH authentication logs.
- Extracts timestamps, usernames, IP addresses, and login status.
- Identifies malformed log entries.

### 2. Brute-force Detection
- Monitors failed login attempts by IP address.
- Detects five or more failed attempts within a configurable time window.
- Ignores successful login attempts.
- Identifies suspicious IP addresses and targeted usernames.

### 3. Command-line Interface
- Supports custom and Linux log formats.
- Accepts log file paths as command-line arguments.
- Provides command-line help.
- Handles missing, empty, and inaccessible input files.

### 4. Security Report Export
- Exports security alerts to CSV and JSON.
- Includes detection time, IP address, username, failed attempt count, and rule name.

### 5. Streamlit Security Dashboard
- Upload authentication log files.
- Select the authentication log format.
- Configure detection threshold and time window.
- View total, successful, and failed login counts.
- Visualize failed login activity.
- View detected security alerts.
- Download CSV and JSON reports.

### 6. Automated Testing
- Uses pytest for automated testing.
- Tests brute-force detection scenarios.
- Tests Linux authentication log parsing.
- Includes malformed and empty log tests.
- Current test result: **10 passed**.

## Technologies Used

- Python 3
- Streamlit
- Pandas
- Regular Expressions
- DateTime
- Collections
- CSV and JSON
- Argparse
- Pytest

## Installation

Clone the repository:

```bash
git clone https://github.com/imkishore-coder/LogSentry.git
cd LogSentry