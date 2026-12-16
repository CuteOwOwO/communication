"""Summarize one PktMon Ethernet/USB Gemma capture without decrypting TLS.

Reads packets.pcapng and events.csv. It does not read the API key or call the API.
"""

import argparse
import csv
import datetime as dt
import ipaddress
import statistics
import struct
from pathlib import Path


SNI = b"generativelanguage.googleapis.com"


def packets_from_pcapng(path):
    data = path.read_bytes()
    if data[:4] != b"\x0a\x0d\x0d\x0a" or data[8:12] != b"\x4d\x3c\x2b\x1a":
        raise ValueError("Expected little-endian pcapng")
    interfaces = []
    packets = []
    offset = 0
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("Incomplete pcapng block")
        kind, size = struct.unpack_from("<II", data, offset)
        if size < 12 or offset + size > len(data):
            raise ValueError("Invalid pcapng block size")
        if struct.unpack_from("<I", data, offset + size - 4)[0] != size:
            raise ValueError("Invalid pcapng block trailer")
        if kind == 1:
            linktype = struct.unpack_from("<H", data, offset + 8)[0]
            resolution = 6  # pcapng default: microseconds
            option = offset + 16
            while option + 4 <= offset + size - 4:
                code, length = struct.unpack_from("<HH", data, option)
                if code == 0:
                    break
                if code == 9 and length:
                    resolution = data[option + 4]
                option += 4 + ((length + 3) & ~3)
            interfaces.append((linktype, resolution))
        elif kind == 6:
            interface, high, low, captured, original = struct.unpack_from("<IIIII", data, offset + 8)
            if interface >= len(interfaces):
                raise ValueError("Packet references an unknown interface")
            frame = data[offset + 28:offset + 28 + captured]
            if len(frame) != captured:
                raise ValueError("Truncated packet")
            linktype, resolution = interfaces[interface]
            if linktype != 1:
                offset += size
                continue
            packet = parse_ethernet_tcp(frame)
            if packet is not None:
                units = (high << 32) | low
                divisor = 2 ** (resolution & 0x7F) if resolution & 0x80 else 10 ** resolution
                packet["time_us"] = (units * 1_000_000) // divisor
                packet["frame_bytes"] = original
                packet["interface"] = interface
                packets.append(packet)
        offset += size
    return interfaces, sorted(packets, key=lambda packet: packet["time_us"])


def parse_ethernet_tcp(frame):
    if len(frame) < 14:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    ip_start = 14
    while ethertype in (0x8100, 0x88A8):
        if len(frame) < ip_start + 4:
            return None
        ethertype = struct.unpack_from("!H", frame, ip_start + 2)[0]
        ip_start += 4
    if ethertype == 0x0800:
        if len(frame) < ip_start + 20:
            return None
        ihl = (frame[ip_start] & 15) * 4
        if frame[ip_start] >> 4 != 4 or ihl < 20 or frame[ip_start + 9] != 6:
            return None
        ip_bytes = struct.unpack_from("!H", frame, ip_start + 2)[0]
        tcp_start = ip_start + ihl
        source_ip = str(ipaddress.IPv4Address(frame[ip_start + 12:ip_start + 16]))
        target_ip = str(ipaddress.IPv4Address(frame[ip_start + 16:ip_start + 20]))
    elif ethertype == 0x86DD:
        if len(frame) < ip_start + 40 or frame[ip_start] >> 4 != 6:
            return None
        ip_bytes = 40 + struct.unpack_from("!H", frame, ip_start + 4)[0]
        if frame[ip_start + 6] != 6:  # Direct TCP; no IPv6 extension headers in this capture.
            return None
        tcp_start = ip_start + 40
        source_ip = str(ipaddress.IPv6Address(frame[ip_start + 8:ip_start + 24]))
        target_ip = str(ipaddress.IPv6Address(frame[ip_start + 24:ip_start + 40]))
    else:
        return None
    if len(frame) < tcp_start + 20:
        return None
    tcp_hlen = (frame[tcp_start + 12] >> 4) * 4
    if tcp_hlen < 20 or len(frame) < tcp_start + tcp_hlen:
        return None
    source_port, target_port = struct.unpack_from("!HH", frame, tcp_start)
    payload_bytes = max(0, ip_bytes - (tcp_start - ip_start) - tcp_hlen)
    payload_start = tcp_start + tcp_hlen
    payload_end = min(len(frame), ip_start + ip_bytes)
    return {
        "source": (source_ip, source_port),
        "target": (target_ip, target_port),
        "tcp_seq": struct.unpack_from("!I", frame, tcp_start + 4)[0],
        "ip_bytes": ip_bytes,
        "tcp_payload_bytes": payload_bytes,
        "flags": frame[tcp_start + 13],
        "payload": frame[payload_start:payload_end],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    directory = args.run_dir
    interfaces, packets = packets_from_pcapng(directory / "packets.pcapng")
    with (directory / "events.csv").open(newline="", encoding="utf-8-sig") as file:
        events = list(csv.DictReader(file))
    if not events:
        raise ValueError("No SSE events recorded")
    candidates = [p for p in packets if SNI in p["payload"]]
    flows = {(p["source"], p["target"]) for p in candidates}
    if len(flows) != 1:
        raise ValueError(f"Expected one Gemini TLS flow; found {len(flows)}")
    client, server = next(iter(flows))
    def endpoint(address):
        host, port = address
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    flow = []
    for packet in packets:
        if packet["source"] == client and packet["target"] == server:
            packet["direction"] = "up"
        elif packet["source"] == server and packet["target"] == client:
            packet["direction"] = "down"
        else:
            continue
        flow.append(packet)
    if not flow:
        raise ValueError("Gemini flow has no packets")
    first_us = flow[0]["time_us"]
    for event in events:
        event["time_us"] = round(dt.datetime.fromisoformat(event["wall_time_utc"]).timestamp() * 1_000_000)
        for field in ("data_bytes", "text_chars", "text_utf8_bytes"):
            event[field] = int(event[field])
    down_data = [p for p in flow if p["direction"] == "down" and p["tcp_payload_bytes"] > 0]
    up_data = [p for p in flow if p["direction"] == "up" and p["tcp_payload_bytes"] > 0]
    response_down = [p for p in down_data if p["time_us"] >= events[0]["time_us"] - 10_000]
    text_events = [e for e in events if e["text_chars"] > 0]
    text_gaps = [(b["time_us"] - a["time_us"]) / 1000 for a, b in zip(text_events, text_events[1:])]

    with (directory / "usb_gemma_packets.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["wall_time_utc", "since_flow_start_ms", "direction", "frame_bytes", "ip_bytes", "tcp_payload_bytes", "tcp_flags"])
        for packet in flow:
            writer.writerow([
                dt.datetime.fromtimestamp(packet["time_us"] / 1_000_000, dt.timezone.utc).isoformat(timespec="microseconds"),
                f'{(packet["time_us"] - first_us) / 1000:.3f}', packet["direction"],
                packet["frame_bytes"], packet["ip_bytes"], packet["tcp_payload_bytes"], packet["flags"],
            ])

    lines = [
        "Gemma USB Ethernet capture (packet metadata; TLS not decrypted)",
        f"pcapng interfaces: {interfaces}",
        f"Gemini flow: {endpoint(client)} -> {endpoint(server)}",
        f"Flow duration: {(flow[-1]['time_us'] - first_us) / 1_000_000:.3f} s",
        f"Flow packets: {len(flow)} ({sum(p['direction'] == 'up' for p in flow)} up, {sum(p['direction'] == 'down' for p in flow)} down)",
        f"TCP payload: {sum(p['tcp_payload_bytes'] for p in up_data)} B up, {sum(p['tcp_payload_bytes'] for p in down_data)} B down",
        f"TCP data packets: {len(up_data)} up, {len(down_data)} down",
        f"SSE events: {len(events)} ({len(text_events)} with text); text {sum(e['text_chars'] for e in events)} chars / {sum(e['text_utf8_bytes'] for e in events)} UTF-8 B",
        f"SSE JSON data: {sum(e['data_bytes'] for e in events)} B",
        f"First SSE after flow start: {(events[0]['time_us'] - first_us) / 1000:.1f} ms",
        f"First text after flow start: {(text_events[0]['time_us'] - first_us) / 1000:.1f} ms" if text_events else "No text event",
        f"Text-event gap median: {statistics.median(text_gaps):.1f} ms" if text_gaps else "No text-event gaps",
        f"Downlink response data packets (>= first SSE - 10 ms): {len(response_down)}, {sum(p['tcp_payload_bytes'] for p in response_down)} TCP payload B",
        "",
        "SSE events: ms since flow start, text chars, JSON B",
    ]
    lines += [f"{(e['time_us'] - first_us) / 1000:8.1f}  {e['text_chars']:3d}  {e['data_bytes']:4d}  event {e['index']}" for e in events]
    lines += ["", "Response downlink TCP data packets: ms since flow start, payload B"]
    lines += [f"{(p['time_us'] - first_us) / 1000:8.1f}  {p['tcp_payload_bytes']:5d}" for p in response_down]
    lines += ["", "Packet time is measured on the computer's USB Ethernet interface, not at the phone modem or LTE radio."]
    report = "\n".join(lines) + "\n"
    (directory / "usb_analysis.txt").write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
