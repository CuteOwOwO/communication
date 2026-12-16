"""Render shared, derived CSV data without raw packets, credentials or API calls."""

import csv
from pathlib import Path

from compare_wifi_usb_flows import make_figure


DIRECTORY = Path(__file__).resolve().parent / "examples" / "wifi_usb"


def load_bursts(prefix, name):
    path = DIRECTORY / f"{prefix}_traffic_vs_text.csv"
    with path.open(newline="", encoding="utf-8-sig") as file:
        rows = list(csv.DictReader(file))
    bursts = []
    for row in rows:
        text = int(row["text_utf8_bytes"])
        sse = int(row["sse_data_bytes"])
        unique = int(row["tcp_payload_unique_bytes"])
        raw = int(row["tcp_payload_raw_bytes"])
        if not 0 <= text <= sse <= unique <= raw:
            raise ValueError(f"Inconsistent byte counts in {path.name}")
        bursts.append({
            "since_flow_start_ms": float(row["since_flow_start_ms"]),
            "text_bytes": text, "sse_bytes": sse,
            "unique_bytes": unique, "raw_bytes": raw,
        })
    if not bursts:
        raise ValueError(f"No burst data in {path.name}")
    return {"name": name, "bursts": bursts}


def main():
    make_figure(load_bursts("wifi", "Wi-Fi"), load_bursts("usb", "USB tether"),
                DIRECTORY / "wifi_usb_timeline")
    print("Rendered examples/wifi_usb/wifi_usb_timeline.svg and .png")


if __name__ == "__main__":
    main()
