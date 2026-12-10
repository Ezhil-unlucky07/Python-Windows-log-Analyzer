
import pandas as pd


TARGET_EVENT_IDS = {4624, 4625, 4720, 4728}

FAILED_THRESHOLD = 5
FAILED_WINDOW = "5min"


def clean_value(value):
    if pd.isna(value):
        return ""

    value = str(value).strip()

    if value.lower() in {"none", "nan"}:
        return ""

    return value


def normalize_logon_type(value):
    value = clean_value(value)

    try:
        return str(int(float(value)))
    except (ValueError, TypeError):
        return value


def detect_failed_logons(df):
    alerts = []

    failed = df[df["event_id"] == 4625].copy()

    if failed.empty:
        return alerts

    failed = failed.dropna(subset=["timestamp"])

    failed["account"] = failed["target_username"]

    failed.loc[
        failed["account"] == "",
        "account"
    ] = failed["username"]

    failed = failed[failed["account"] != ""]

    failed["source_ip"] = failed["ip_address"].replace("", "Unknown")

    for (account, source_ip), group in failed.groupby(
        ["account", "source_ip"]
    ):
        group = group.sort_values("timestamp")
        timestamps = group["timestamp"].tolist()

        for index, current_time in enumerate(timestamps):
            window_start = current_time - pd.Timedelta(FAILED_WINDOW)

            matching = [
                timestamp for timestamp in timestamps
                if window_start <= timestamp <= current_time
            ]

            if len(matching) >= FAILED_THRESHOLD:
                row = group.iloc[index]

                alerts.append({
                    "timestamp": current_time,
                    "event_id": 4625,
                    "severity": "Medium",
                    "detection": "Repeated Failed Logons",
                    "username": account,
                    "computer": clean_value(row["computer"]),
                    "source_ip": source_ip,
                    "target": account,
                    "evidence": (
                        f"{len(matching)} failed logons from "
                        f"{source_ip} within {FAILED_WINDOW}"
                    )
                })

                break

    return alerts


def detect_successful_logons(df):
    alerts = []

    logons = df[df["event_id"] == 4624].copy()

    review_types = {
        "2": "Interactive",
        "3": "Network",
        "10": "Remote Interactive",
        "11": "Cached Interactive"
    }

    for _, row in logons.iterrows():
        logon_type = normalize_logon_type(row["logon_type"])

        if logon_type not in review_types:
            continue

        if pd.isna(row["timestamp"]):
            continue

        username = clean_value(row["target_username"])

        if not username:
            username = clean_value(row["username"])

        alerts.append({
            "timestamp": row["timestamp"],
            "event_id": 4624,
            "severity": "Informational",
            "detection": "Selected Successful Logon Activity",
            "username": username,
            "computer": clean_value(row["computer"]),
            "source_ip": clean_value(row["ip_address"]),
            "target": username,
            "evidence": (
                f"{review_types[logon_type]} logon; "
                f"LogonType={logon_type}"
            )
        })

    return alerts


def detect_account_creation(df):
    alerts = []

    events = df[df["event_id"] == 4720]

    for _, row in events.iterrows():
        alerts.append({
            "timestamp": row["timestamp"],
            "event_id": 4720,
            "severity": "Medium",
            "detection": "User Account Created",
            "username": clean_value(row["subject_username"]),
            "computer": clean_value(row["computer"]),
            "source_ip": "",
            "target": clean_value(row["target_username"]),
            "evidence": (
                f"Created account: "
                f"{clean_value(row['target_username'])}; "
                f"Target SID: {clean_value(row['target_sid'])}; "
                f"Created by: "
                f"{clean_value(row['subject_username'])}; "
                f"Subject SID: "
                f"{clean_value(row['subject_sid'])}"
            )
        })

    return alerts


def detect_group_changes(df):
    alerts = []

    events = df[df["event_id"] == 4728]

    for _, row in events.iterrows():
        alerts.append({
            "timestamp": row["timestamp"],
            "event_id": 4728,
            "severity": "Medium",
            "detection": "Global Security Group Membership Changed",
            "username": clean_value(row["subject_username"]),
            "computer": clean_value(row["computer"]),
            "source_ip": "",
            "target": (
                clean_value(row["target_username"])
                or clean_value(row["target_sid"])
            ),
            "evidence": (
                f"Initiated by: "
                f"{clean_value(row['subject_username'])}; "
                f"Group: {clean_value(row['target_username']) or 'Unknown'}; "
                f"Group SID: {clean_value(row['target_sid'])}; "
                f"Member: {clean_value(row['member_name']) or 'Unknown'}; "
                f"Member SID: {clean_value(row['member_sid'])}"
            )
        })

    return alerts


def analyze_events(df):
    df = df.copy()

    df["event_id"] = pd.to_numeric(
        df["event_id"], errors="coerce"
    )

    df = df[df["event_id"].isin(TARGET_EVENT_IDS)]

    alerts = []

    alerts.extend(detect_failed_logons(df))
    alerts.extend(detect_successful_logons(df))
    alerts.extend(detect_account_creation(df))
    alerts.extend(detect_group_changes(df))

    columns = [
        "timestamp",
        "event_id",
        "severity",
        "detection",
        "username",
        "computer",
        "source_ip",
        "target",
        "evidence"
    ]

    results = pd.DataFrame(alerts, columns=columns)

    if not results.empty:
        results = results.sort_values("timestamp")

    return results

