"""Record arrival times and sizes of SSE events without storing their contents."""

import argparse
import csv
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="SSE endpoint URL")
    parser.add_argument("--body-file", type=Path, help="JSON request body; enables POST")
    parser.add_argument("--bearer-env", help="Name of environment variable holding API token")
    parser.add_argument("--gemini-key-env", help="Name of environment variable holding Gemini API key")
    parser.add_argument("--gemini-key-file", type=Path, help="Read Gemini API key from a local .env file")
    parser.add_argument("--gemini-key-name", default="Google_key", help="Variable name in the .env file")
    parser.add_argument("--output", type=Path, default=Path("events.csv"))
    parser.add_argument("--timeout", type=float, default=120)
    return parser.parse_args()


def read_dotenv_key(path: Path, name: str) -> str:
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as error:
        raise SystemExit(f"Cannot read key file: {path} ({error.strerror})") from error
    for raw_line in lines:
        line = raw_line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, separator, value = line.partition("=")
        if separator and key.strip() == name:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if value:
                return value
            raise SystemExit(f"{name} is empty in {path}")
    raise SystemExit(f"{name} was not found in {path}")


def main():
    args = parse_args()
    if not args.url.startswith(("http://", "https://")):
        raise SystemExit("--url must start with http:// or https://")
    headers = {"Accept": "text/event-stream"}
    body = None
    if args.body_file:
        body = args.body_file.read_bytes()
        json.loads(body)  # Fail early if the request body is not JSON.
        headers["Content-Type"] = "application/json"
    if args.bearer_env:
        token = os.environ.get(args.bearer_env)
        if not token:
            raise SystemExit(f"Environment variable {args.bearer_env} is empty or missing")
        headers["Authorization"] = f"Bearer {token}"
    if args.gemini_key_env and args.gemini_key_file:
        raise SystemExit("Use either --gemini-key-env or --gemini-key-file")
    if args.gemini_key_env or args.gemini_key_file:
        token = (
            read_dotenv_key(args.gemini_key_file, args.gemini_key_name)
            if args.gemini_key_file else os.environ.get(args.gemini_key_env)
        )
        if not token:
            raise SystemExit(f"Environment variable {args.gemini_key_env} is empty or missing")
        headers["x-goog-api-key"] = token

    request = urllib.request.Request(args.url, data=body, headers=headers)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    start_ns = time.monotonic_ns()
    previous_ns = None
    count = 0
    total_bytes = 0
    try:
        with urllib.request.urlopen(request, timeout=args.timeout) as response, args.output.open(
            "w", newline="", encoding="utf-8"
        ) as output:
            content_type = response.headers.get("Content-Type", "")
            if "text/event-stream" not in content_type:
                print(f"Warning: Content-Type is {content_type!r}, expected SSE", file=sys.stderr)
            writer = csv.writer(output)
            writer.writerow([
                "index", "wall_time_utc", "elapsed_ms", "gap_ms", "event_type",
                "data_bytes", "text_chars", "text_utf8_bytes",
            ])
            event_type = "message"
            data_parts = []
            for raw_line in response:
                line = raw_line.rstrip(b"\r\n")
                if line:
                    if line.startswith(b"event:"):
                        event_type = line[6:].strip().decode("utf-8", errors="replace")
                    elif line.startswith(b"data:"):
                        value = line[5:]
                        if value.startswith(b" "):
                            value = value[1:]
                        data_parts.append(value)
                    continue
                if not data_parts:
                    event_type = "message"
                    continue
                data = b"\n".join(data_parts)
                data_bytes = len(data)
                text_delta = ""
                try:
                    payload = json.loads(data)
                    if isinstance(payload, dict):
                        choices = payload.get("choices") or []
                        if choices:
                            text_delta = choices[0].get("delta", {}).get("content") or ""
                        else:
                            candidates = payload.get("candidates") or []
                            if candidates:
                                parts = candidates[0].get("content", {}).get("parts") or []
                                text_delta = "".join(
                                    part.get("text", "") for part in parts
                                    if isinstance(part, dict) and not part.get("thought", False)
                                )
                except (json.JSONDecodeError, UnicodeDecodeError):
                    pass
                now_ns = time.monotonic_ns()
                wall_time = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds")
                elapsed_ms = (now_ns - start_ns) / 1_000_000
                gap_ms = "" if previous_ns is None else f"{(now_ns - previous_ns) / 1_000_000:.3f}"
                writer.writerow([
                    count + 1, wall_time, f"{elapsed_ms:.3f}", gap_ms,
                    event_type, data_bytes, len(text_delta), len(text_delta.encode("utf-8")),
                ])
                output.flush()
                count += 1
                total_bytes += data_bytes
                previous_ns = now_ns
                event_type = "message"
                data_parts = []
    except urllib.error.HTTPError as error:
        raise SystemExit(f"HTTP {error.code}: {error.reason}") from error
    except urllib.error.URLError as error:
        raise SystemExit(f"Network error: {error.reason}") from error
    except TimeoutError as error:
        raise SystemExit(f"Timed out after {args.timeout:g} seconds") from error
    print(f"Recorded {count} events and {total_bytes} SSE data bytes to {args.output}")


if __name__ == "__main__":
    main()
