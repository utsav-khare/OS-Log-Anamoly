import numpy as np
import pandas as pd


def detect_dos(df, z_threshold=2.5):
    """Volumetric DoS: Flags IPs with a sudden request spike using Z-score & std dev."""
    alerts = []
    if df.empty or "ip" not in df.columns:
        return alerts

    counts = df["ip"].value_counts()
    if len(counts) < 2:
        return alerts

    mean = np.mean(counts)
    std = np.std(counts)
    if std == 0:
        return alerts

    z_scores = (counts - mean) / std

    for ip, z_val in z_scores.items():
        if z_val > z_threshold:
            alerts.append({
                "anomaly_type": "Volumetric DoS",
                "ip": str(ip),
                "metric_value": round(float(z_val), 2),
                "details": f"{int(counts[ip])} requests (Z-score: {z_val:.2f})",
            })

    return alerts


def detect_brute_force(df, min_failed=10, ratio_threshold=0.5):
    """Brute Force / Scanner: Flags IPs with high frequency & relative frequency of 401/404 errors."""
    alerts = []
    if df.empty or "ip" not in df.columns or "status" not in df.columns:
        return alerts

    statuses = pd.to_numeric(df["status"], errors="coerce")
    total_per_ip = df.groupby("ip").size()
    failed_df = df[statuses.isin([401, 404])]
    failed_per_ip = failed_df.groupby("ip").size()

    for ip, failed_count in failed_per_ip.items():
        total_count = total_per_ip[ip]
        rel_freq = failed_count / total_count

        if failed_count >= min_failed and rel_freq >= ratio_threshold:
            alerts.append({
                "anomaly_type": "Brute Force / Scanner",
                "ip": str(ip),
                "metric_value": round(float(rel_freq * 100), 2),
                "details": f"{int(failed_count)}/{int(total_count)} failed 401/404 requests ({rel_freq:.0%})",
            })

    return alerts


def detect_degradation(df):
    """Server Degradation: Flags unusually slow response times using IQR."""
    alerts = []
    if len(df) < 4 or "response_time" not in df.columns:
        return alerts

    response_times = pd.to_numeric(df["response_time"], errors="coerce").dropna()
    if len(response_times) < 4:
        return alerts

    q1 = response_times.quantile(0.25)
    q3 = response_times.quantile(0.75)
    iqr = q3 - q1
    upper_bound = q3 + (1.5 * iqr)

    slow_logs = response_times[response_times > upper_bound]
    if not slow_logs.empty:
        max_rt = float(slow_logs.max())
        alerts.append({
            "anomaly_type": "Server Degradation",
            "ip": "SERVER",
            "metric_value": round(max_rt, 2),
            "details": f"{len(slow_logs)} slow requests exceeded IQR limit ({upper_bound:.2f}ms); peak {max_rt:.2f}ms",
        })

    return alerts


def run_all_detections(df):
    """Runs all three statistical detectors and returns the combined alert list."""
    alerts = []
    alerts.extend(detect_dos(df))
    alerts.extend(detect_brute_force(df))
    alerts.extend(detect_degradation(df))
    return alerts