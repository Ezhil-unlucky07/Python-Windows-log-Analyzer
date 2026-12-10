
import csv
import sys
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx


TARGET_EVENT_IDS = {4624, 4625, 4720, 4728}

FIELDNAMES = [
    "timestamp",
    "event_id",
    "computer",
    "username",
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


def get_element_text(root, tag):
    for element in root.iter():
        if element.tag.split("}")[-1] == tag:
            return element.text or ""
    return ""


def extract_event_data(root):
    data = {}

    for element in root.iter():
        if element.tag.split("}")[-1] == "Data":
            name = element.attrib.get("Name")

            if name:
                data[name] = element.text or ""

    return data


def choose_username(event_id, data):
    if event_id in {4624, 4625, 4720}:
        return data.get("TargetUserName", "")

    if event_id == 4728:
        return data.get("MemberName", "")

    return ""


def convert_evtx(input_file, output_file):
    rows = []
    total_records = 0
    skipped = 0

    with Evtx(input_file) as log:
        for index, record in enumerate(log.records(), start=1):
            total_records = index

            if index % 1000 == 0:
                print(f"Processed {index} records...")

            try:
                root = ET.fromstring(record.xml())

                event_id_text = get_element_text(root, "EventID")

                if not event_id_text:
                    skipped += 1
                    continue

                event_id = int(event_id_text)

                if event_id not in TARGET_EVENT_IDS:
                    continue

                timestamp = ""

                for element in root.iter():
                    if element.tag.split("}")[-1] == "TimeCreated":
                        timestamp = element.attrib.get("SystemTime", "")
                        break

                if not timestamp:
                    skipped += 1
                    continue

                computer = get_element_text(root, "Computer")
                data = extract_event_data(root)

                details = "; ".join(
                    f"{key}={value}"
                    for key, value in data.items()
                )

                rows.append({
                    "timestamp": timestamp,
                    "event_id": event_id,
                    "computer": computer,
                    "username": choose_username(event_id, data),
                    "subject_username": data.get("SubjectUserName", ""),
                    "subject_sid": data.get("SubjectUserSid", ""),
                    "subject_domain": data.get("SubjectDomainName", ""),
                    "target_username": data.get("TargetUserName", ""),
                    "target_sid": data.get("TargetSid", ""),
                    "target_domain": data.get("TargetDomainName", ""),
                    "member_name": data.get("MemberName", ""),
                    "member_sid": data.get("MemberSid", ""),
                    "logon_type": data.get("LogonType", ""),
                    "ip_address": data.get("IpAddress", ""),
                    "details": details
                })

            except (ET.ParseError, ValueError, TypeError):
                skipped += 1
                continue

    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    print("\nEVTX conversion completed!")
    print(f"Records processed: {total_records}")
    print(f"Matching events exported: {len(rows)}")
    print(f"Records skipped: {skipped}")
    print(f"Output file: {output_file}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(
            "Usage: python src/evtx_converter.py "
            "input.evtx output.csv"
        )
        sys.exit(1)

    convert_evtx(sys.argv[1], sys.argv[2])

