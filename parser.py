import re
import pandas as pd

# Matches common server log formats, for example:
# 2026-12-20 14:22:01 192.168.1.15 GET /login 401 120.5ms
# 192.168.1.15 - [20/Dec/2026:14:22:01] "POST /api/data HTTP/1.1" 200 45ms
LOG_PATTERN = re.compile(
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}).*?"
    r"(?P<method>GET|POST|PUT|DELETE|PATCH)\s+"
    r"(?P<endpoint>[^\s\"]+)(?:\s+HTTP/[\d.]+)?\"?\s+"
    r"(?P<status>\d{3})\s+"
    r"(?P<response_time>\d+(?:\.\d+)?)\s*(?:ms)?",
    re.IGNORECASE,
)


def parse_log_line(line):
    """Extracts structured fields from a single raw log line."""
    match = LOG_PATTERN.search(line)
    if not match:
        return None

    data = match.groupdict()
    return {
        "ip": data["ip"],
        "method": data["method"].upper(),
        "endpoint": data["endpoint"],
        "status": int(data["status"]),
        "response_time": float(data["response_time"]),
    }


def parse_logs_to_df(log_lines):
    """Parses a list of raw log lines into a Pandas DataFrame for detector.py."""
    parsed_rows = []
    for line in log_lines:
        parsed = parse_log_line(line)
        if parsed:
            parsed_rows.append(parsed)

    return pd.DataFrame(parsed_rows)


def parse_log_file(file_path):
    """Reads a raw .log file from disk and returns a parsed Pandas DataFrame."""
    with open(file_path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    return parse_logs_to_df(lines)


# Quick local test: run `python parser.py` in VS Code to verify
if __name__ == "__main__":
    sample_logs = [
        '2026-12-20 14:22:01 192.168.1.15 GET /login 401 120.5ms',
        '192.168.1.20 - [20/Dec/2026:14:22:02] "POST /api/data HTTP/1.1" 200 45ms',
        '2026-12-20 14:22:03 192.168.1.15 GET /admin 404 980.2ms',
    ]
    df = parse_logs_to_df(sample_logs)
    print(df)