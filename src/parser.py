
import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "event_id",
    "computer",
    "subject_username",
    "subject_sid",
    "subject_domain",
    "target_username",
    "target_sid",
    "target_domain",
    "member_name",
    "member_sid",
    "logon_type",
    "ip_address",
    "details"
]


def load_events(input_file):
    df = pd.read_csv(input_file)

    missing = set(REQUIRED_COLUMNS) - set(df.columns)

    if missing:
        raise ValueError(
            "Missing CSV columns: "
            + ", ".join(sorted(missing))
        )

    df["event_id"] = pd.to_numeric(
        df["event_id"], errors="coerce"
    )

    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce", utc=True
    )

    string_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in {"event_id", "timestamp"}
    ]

    for column in string_columns:
        df[column] = df[column].fillna("").astype(str).str.strip()

    df = df.dropna(subset=["event_id"])

    return df

