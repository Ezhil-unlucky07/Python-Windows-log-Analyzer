
import os

from src.parser import load_events
from src.detection import analyze_events
from src.report import generate_reports


INPUT_FILE = "data/windows_events.csv"


def main():
    print("=" * 60)
    print("          PYTHON WINDOWS LOG ANALYZER")
    print("=" * 60)

    if not os.path.exists(INPUT_FILE):
        print(f"\n[ERROR] Input file not found: {INPUT_FILE}")
        print("Run the EVTX converter first.")
        return

    try:
        df = load_events(INPUT_FILE)

        print(f"\nTotal events loaded: {len(df)}")

        print("\nEVENT ID SUMMARY")
        print("-" * 40)

        event_counts = (
            df["event_id"]
            .value_counts()
            .sort_index()
        )

        for event_id in [4624, 4625, 4720, 4728]:
            count = int(event_counts.get(event_id, 0))
            print(f"Event ID {event_id}: {count}")

        results = analyze_events(df)
        failed_count = int((df["event_id"] == 4625).sum())

        print("\nFAILED LOGON ANALYSIS")
        print("-" * 40)
        print(f"Failed logon events found: {failed_count}")
        print("Detection threshold: 5 events within 5 minutes")

        if failed_count < 5:
            print("Status: Threshold not reached")
        else:
            print("Status: Threshold may have been reached; review findings.")

        print("\nDETECTION SUMMARY")
        print("-" * 40)

        if results.empty:
            print("No findings generated.")
        else:
            print(f"Total findings: {len(results)}")

            print("\nFindings by detection:")
            print(results["detection"].value_counts().to_string())

            print("\nFINDING PREVIEW")
            print("-" * 40)

            for index, alert in results.head(10).iterrows():
                print(f"\nFinding #{index + 1}")
                print(f"Event ID : {alert['event_id']}")
                print(f"Severity : {alert['severity']}")
                print(f"Detection: {alert['detection']}")
                print(f"Actor    : {alert['username']}")
                print(f"Target   : {alert['target']}")
                print(f"Computer : {alert['computer']}")
                print(f"Evidence : {alert['evidence']}")

            if len(results) > 10:
                print(
                    f"\n... {len(results) - 10} "
                    "additional findings are in the CSV report."
                )

        generate_reports(results)

        print("\n" + "=" * 60)
        print("Analysis completed successfully.")
        print("=" * 60)

    except Exception as error:
        print(f"\n[ERROR] Analysis failed: {error}")


if __name__ == "__main__":
    main()

