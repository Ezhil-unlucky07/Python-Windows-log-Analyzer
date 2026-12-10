
import os
import re
import pandas as pd


REPORT_DIRECTORY = "reports"
INVESTIGATION_DIRECTORY = os.path.join(
    REPORT_DIRECTORY,
    "investigation_reports"
)

CSV_REPORT = os.path.join(
    REPORT_DIRECTORY,
    "detection_report.csv"
)


def safe_filename(value):
    value = re.sub(r"[^a-zA-Z0-9_-]", "_", str(value))
    return value[:80]


def investigation_recommendations(detection):
    recommendations = {
        "Repeated Failed Logons": [
            "Review the affected account and source IP.",
            "Check whether the activity was authorized.",
            "Correlate with other authentication events.",
            "Document the investigation outcome."
        ],
        "Selected Successful Logon Activity": [
            "Confirm whether the logon was expected.",
            "Review the account and logon type.",
            "Compare the activity with normal account usage."
        ],
        "User Account Created": [
            "Verify whether account creation was authorized.",
            "Identify the account owner and purpose.",
            "Review the account's group memberships.",
            "Document the investigation outcome."
        ],
        "Global Security Group Membership Changed": [
            "Identify the group using its SID or directory records.",
            "Identify the added member using its SID.",
            "Verify whether the membership change was authorized.",
            "Review related administrative activity."
        ]
    }

    return recommendations.get(
        detection,
        ["Review the event and document the investigation."]
    )


def write_investigation_report(alert, case_id):
    detection = str(alert["detection"])
    recommendations = investigation_recommendations(detection)

    filename = (
        f"{case_id}_"
        f"{safe_filename(detection)}.md"
    )

    path = os.path.join(
        INVESTIGATION_DIRECTORY,
        filename
    )

    recommendation_text = "\n".join(
        f"- {item}" for item in recommendations
    )

    content = f"""# SOC Investigation Report

## Case Information

- Case ID: {case_id}
- Detection: {detection}
- Event ID: {alert['event_id']}
- Severity: {alert['severity']}
- Timestamp: {alert['timestamp']}

## Event Details

- Username / Actor: {alert['username']}
- Target: {alert['target']}
- Computer: {alert['computer']}
- Source IP: {alert['source_ip']}

## Evidence

{alert['evidence']}

## Analyst Assessment

This event requires review. The detection identifies activity
that may be relevant to security monitoring. It does not, by
itself, confirm malicious activity or a security incident.

## Recommended Investigation

{recommendation_text}

## Investigation Outcome

Pending analyst review.

## Notes

Record any verification, supporting evidence, and final
disposition here.
"""

    with open(path, "w", encoding="utf-8") as file:
        file.write(content)

    return path


def generate_reports(results):
    os.makedirs(REPORT_DIRECTORY, exist_ok=True)
    os.makedirs(INVESTIGATION_DIRECTORY, exist_ok=True)

    results.to_csv(CSV_REPORT, index=False)

    report_paths = []

    for index, (_, alert) in enumerate(
        results.iterrows(),
        start=1
    ):
        case_id = f"WIN-{index:04d}"

        path = write_investigation_report(
            alert,
            case_id
        )

        report_paths.append(path)

    print("\nReports generated:")
    print(f"CSV report: {CSV_REPORT}")
    print(
        "Individual investigation reports:",
        len(report_paths)
    )

    for path in report_paths:
        print(path)

