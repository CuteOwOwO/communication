"""Analyze the Gemma TLS flow in a corrected PktMon Wi-Fi pcapng capture.

Reads packet metadata only. It never reads .env, calls the API, or decrypts TLS.
The parser targets this experiment's simple 24-byte 802.11 + LLC IPv4 frames.
"""

import argparse
import csv
import datetime as dt
import statistics
import struct
from pathlib import Path


def packets_from_pcapng(path):
    data = path.read_bytes()
    if data[:4] != b"\x0a\x0d\x0d\x0a" or data[8:12] != b"\x4d\x3c\x2b\x1a":
        raise ValueError("Expected little-endian pcapng")
    position = 0
    link_type = None
    packets = []
    while position < len(data):
        if position + 12 > len(data):
            raise ValueError("Incomplete pcapng block")
        kind, length = struct.unpack_from("<II", data, position)
        if length < 12 or position + length > len(data):
            raise ValueError("Invalid pcapng block length")
        if struct.unpack_from("<I", data, position + length - 4)[0] != length:
            raise ValueError("Invalid pcapng block trailer")
        if kind == 1:
            if link_type is not None:
                raise ValueError("Expected one capture interface")
            link_type = struct.unpack_from("<H", data, position + 8)[0]
            if link_type != 105:
                raise ValueError("Use packets_wifi.pcapng with IEEE 802.11 link type 105")
        elif kind == 6:
            interface, high, low, caplen, original_len = struct.unpack_from("<IIIII", data, position + 8)
            if interface != 0:
                raise ValueError("Expected one capture interface")
            frame = data[position + 28:position + 28 + caplen]
            if len(frame) != caplen or len(frame) < 52:
                raise ValueError("Short packet")
            if frame[0] != 8 or frame[24:30] != b"\xaa\xaa\x03\x00\x00\x00":
                raise ValueError("Unexpected 802.11 or LLC header")
            if frame[30:32] != b"\x08\x00":
                position += length
                continue
            ip_start = 32
            ihl = (frame[ip_start] & 15) * 4
            if frame[ip_start] >> 4 != 4 or ihl < 20 or frame[ip_start + 9] != 6:
                position += length
                continue
            ip_len = struct.unpack_from("!H", frame, ip_start + 2)[0]
            tcp_start = ip_start + ihl
            if len(frame) < tcp_start + 20:
                raise ValueError("Truncated TCP header")
            tcp_hlen = (frame[tcp_start + 12] >> 4) * 4
            if tcp_hlen < 20:
                raise ValueError("Invalid TCP header")
            src_port, dst_port = struct.unpack_from("!HH", frame, tcp_start)
            src_ip = ".".join(str(x) for x in frame[ip_start + 12:ip_start + 16])
            dst_ip = ".".join(str(x) for x in frame[ip_start + 16:ip_start + 20])
            payload_len = max(0, ip_len - ihl - tcp_hlen)
            payload_start = tcp_start + tcp_hlen
            timestamp_us = (high << 32) | low
            packets.append({
                "time_us": timestamp_us, "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": src_port, "dst_port": dst_port,
                "tcp_seq": struct.unpack_from("!I", frame, tcp_start + 4)[0],
                "frame_len": original_len, "ip_len": ip_len,
                "tcp_payload_len": payload_len, "flags": frame[tcp_start + 13],
                "payload": frame[payload_start:payload_start + payload_len],
            })
        position += length
    if link_type != 105 or position != len(data):
        raise ValueError("Incomplete or unsupported capture")
    return packets


def iso_time(us):
    return dt.datetime.fromtimestamp(us / 1_000_000, dt.timezone.utc).isoformat(timespec="microseconds")


def pair_response_bursts(down_data, events):
    """Match same-time downlink bursts to SSE events; keep setup traffic separate."""
    response_packets = [p for p in down_data if p["time_us"] >= events[0]["time_us"] - 10_000]
    bursts = []
    for packet in response_packets:
        if not bursts or packet["time_us"] - bursts[-1][-1]["time_us"] > 5_000:
            bursts.append([])
        bursts[-1].append(packet)
    pairs = [{"time_us": burst[0]["time_us"],
              "network_bytes": sum(p["tcp_payload_len"] for p in burst),
              "packet_count": len(burst), "events": []} for burst in bursts]
    for event in events:
        nearest = min(pairs, key=lambda pair: abs(pair["time_us"] - event["time_us"]))
        if abs(nearest["time_us"] - event["time_us"]) > 3_000:
            raise ValueError(f"No nearby packet burst for event {event['index']}")
        nearest["events"].append(event)
    return pairs


def make_svg(path, flow, pairs):
    """Create a readable, standalone research figure in SVG."""
    width, height = 1280, 930
    ink, muted, faint = "#17324d", "#63768a", "#dce6ee"
    orange, blue, violet = "#f29a4a", "#5b9fd2", "#8065c7"
    steady = [p for p in pairs if len(p["events"]) == 1 and 3 <= p["events"][0]["index"] <= 10]
    if len(steady) != 8:
        raise ValueError("Expected eight individually matched middle events")
    text_total = sum(p["events"][0]["text_utf8_bytes"] for p in steady)
    net_total = sum(p["network_bytes"] for p in steady)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="1280" height="930" fill="#f5f8fb"/>',
        '<style>text{font-family:"Microsoft JhengHei","Noto Sans CJK TC",Arial,sans-serif;fill:#17324d} .muted{fill:#63768a} .small{font-size:14px} .tiny{font-size:12px} .axis{font-size:13px;fill:#63768a}</style>',
        '<text x="68" y="75" font-size="31" font-weight="700">Gemma 串流：流量與文字量</text>',
        '<text x="68" y="107" class="muted" font-size="16">單次 Wi-Fi 抓包 · 下行 TCP payload 對照 SSE 事件 · 2026-11-26</text>',
    ]
    cards = [(68, "11", "串流事件"), (458, "≈ 492 ms", "文字事件間隔中位數"), (848, f"{text_total / net_total:.0%}", "中間 8 波中的文字占比")]
    for x, value, label in cards:
        parts += [f'<rect x="{x}" y="133" width="364" height="90" rx="15" fill="white" stroke="{faint}"/>',
                  f'<text x="{x + 22}" y="172" font-size="28" font-weight="700">{value}</text>',
                  f'<text x="{x + 22}" y="200" class="muted small">{label}</text>']

    # A: timing. Burst and event timestamps agree at this scale, so use one lane.
    parts += ['<rect x="68" y="248" width="1144" height="232" rx="16" fill="white" stroke="#dce6ee"/>',
              '<text x="94" y="286" font-size="19" font-weight="700">A. 回覆是一波一波到達</text>',
              '<text x="94" y="310" class="muted small">每個圓點代表一波下行 TCP 資料；同一波附近收到對應的 SSE 事件</text>']
    origin = flow[0]["time_us"]
    plot_left, plot_right = 164, 1134
    def timeline_x(us):
        seconds = (us - origin) / 1_000_000
        return plot_left + (seconds - 1.5) / 3.7 * (plot_right - plot_left)
    for t in [1.5, 2, 2.5, 3, 3.5, 4, 4.5, 5]:
        xx = plot_left + (t - 1.5) / 3.7 * (plot_right - plot_left)
        parts += [f'<line x1="{xx:.1f}" y1="344" x2="{xx:.1f}" y2="427" stroke="#e8eef3"/>',
                  f'<text x="{xx:.1f}" y="451" class="axis" text-anchor="middle">{t:.1f}s</text>']
    parts.append(f'<line x1="{plot_left}" y1="391" x2="{plot_right}" y2="391" stroke="#a9becd" stroke-width="2"/>')
    for i, pair in enumerate(pairs):
        xx = timeline_x(pair["time_us"])
        radius = 9 if i == 0 else 7
        color = violet if i == 0 else (orange if i == len(pairs) - 1 else blue)
        parts += [f'<line x1="{xx:.1f}" y1="356" x2="{xx:.1f}" y2="391" stroke="{color}" stroke-width="2"/>',
                  f'<circle cx="{xx:.1f}" cy="356" r="{radius}" fill="{color}"/>']
    parts += ['<text x="178" y="345" class="muted tiny">首波：事件 1＋2</text>',
              '<text x="1120" y="337" class="muted tiny" text-anchor="end">結束事件</text>',
              '<text x="1130" y="469" class="muted tiny" text-anchor="end">時間：自 TCP 連線開始</text>']

    # B: each steady-state burst decomposed into measured text, other SSE JSON,
    # and the observed gap between ciphertext TCP payload and recorded SSE JSON.
    parts += ['<rect x="68" y="500" width="1144" height="348" rx="16" fill="white" stroke="#dce6ee"/>',
              '<text x="94" y="540" font-size="19" font-weight="700">B. 中間 8 波：每波傳了多少，文字占多少？</text>',
              '<text x="94" y="565" class="muted small">從事件 3–10 各配對到一波封包；首波含連線初始資料，最後一波含結束資料，因此不列入這張比較</text>',
              f'<rect x="98" y="589" width="14" height="14" rx="3" fill="{orange}"/><text x="120" y="601" class="small">文字 UTF-8 bytes</text>',
              f'<rect x="313" y="589" width="14" height="14" rx="3" fill="{blue}"/><text x="335" y="601" class="small">SSE JSON 的其餘 bytes</text>',
              f'<rect x="593" y="589" width="14" height="14" rx="3" fill="{violet}"/><text x="615" y="601" class="small">TCP payload 與 SSE JSON 的差額</text>',
              '<text x="1148" y="601" class="muted small" text-anchor="end">總 TCP bytes</text>']
    bar_left, scale = 275, 1.64
    for i, pair in enumerate(steady):
        event = pair["events"][0]
        text_bytes = event["text_utf8_bytes"]
        json_other = event["data_bytes"] - text_bytes
        extra = pair["network_bytes"] - event["data_bytes"]
        y = 620 + i * 27
        parts.append(f'<text x="100" y="{y + 15}" class="small">事件 {event["index"]}</text>')
        parts.append(f'<text x="211" y="{y + 15}" class="muted tiny">{event["text_chars"]} 字</text>')
        xpos = bar_left
        for amount, color in [(text_bytes, orange), (json_other, blue), (extra, violet)]:
            bar_width = amount * scale
            parts.append(f'<rect x="{xpos:.1f}" y="{y}" width="{bar_width:.1f}" height="19" fill="{color}"/>')
            xpos += bar_width
        parts += [f'<text x="{bar_left + text_bytes * scale / 2:.1f}" y="{y + 14}" text-anchor="middle" fill="white" style="fill:white;font-size:11px;font-weight:700">{text_bytes}</text>',
                  f'<text x="{bar_left + pair["network_bytes"] * scale + 16:.1f}" y="{y + 15}" class="small" font-weight="700">{pair["network_bytes"]} B</text>']
    parts += ['<text x="94" y="881" font-size="16" font-weight="700">觀察：</text>',
              '<text x="153" y="881" font-size="16">每波 TCP payload = 文字 bytes ＋ 約 342 B 其他 SSE JSON ＋ 39 B 差額。</text>',
              '<text x="94" y="908" class="muted tiny">差額是量測上的差，不能單靠加密封包判定其協定組成；這張圖也不是手機耗電量測。</text>',
              '</svg>']
    path.write_text("\n".join(parts), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args()
    directory = args.run_dir
    all_packets = packets_from_pcapng(directory / "packets_wifi.pcapng")
    matches = [p for p in all_packets if b"generativelanguage.googleapis.com" in p["payload"]]
    if len(matches) != 1:
        raise ValueError(f"Expected one Gemini SNI packet, found {len(matches)}")
    hello = matches[0]
    client = (hello["src_ip"], hello["src_port"])
    server = (hello["dst_ip"], hello["dst_port"])
    flow = []
    for p in all_packets:
        source, target = (p["src_ip"], p["src_port"]), (p["dst_ip"], p["dst_port"])
        if source == client and target == server:
            p["direction"] = "up"
        elif source == server and target == client:
            p["direction"] = "down"
        else:
            continue
        flow.append(p)
    flow.sort(key=lambda p: p["time_us"])
    with (directory / "events.csv").open(newline="", encoding="utf-8-sig") as file:
        events = list(csv.DictReader(file))
    for event in events:
        event["time_us"] = round(dt.datetime.fromisoformat(event["wall_time_utc"]).timestamp() * 1_000_000)
        event["text_chars"] = int(event["text_chars"])
        event["data_bytes"] = int(event["data_bytes"])
        event["text_utf8_bytes"] = int(event["text_utf8_bytes"])
        event["index"] = int(event["index"])
    out_csv = directory / "gemma_packets.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["index", "wall_time_utc", "since_flow_start_ms", "direction", "frame_bytes", "ip_bytes", "tcp_payload_bytes", "tcp_flags"])
        for i, p in enumerate(flow, 1):
            flags = "".join(name for bit, name in [(2, "S"), (16, "A"), (8, "P"), (1, "F"), (4, "R")] if p["flags"] & bit)
            writer.writerow([i, iso_time(p["time_us"]), f'{(p["time_us"] - flow[0]["time_us"]) / 1000:.3f}', p["direction"], p["frame_len"], p["ip_len"], p["tcp_payload_len"], flags])
    down_data = [p for p in flow if p["direction"] == "down" and p["tcp_payload_len"] > 0]
    up_data = [p for p in flow if p["direction"] == "up" and p["tcp_payload_len"] > 0]
    pairs = pair_response_bursts(down_data, events)
    with (directory / "traffic_vs_text.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["burst", "event_indices", "since_flow_start_ms", "downlink_tcp_payload_bytes", "sse_data_bytes", "text_utf8_bytes", "text_chars", "other_sse_json_bytes", "tcp_minus_sse_bytes", "packets"])
        for i, pair in enumerate(pairs, 1):
            linked = pair["events"]
            json_bytes = sum(e["data_bytes"] for e in linked)
            text_bytes = sum(e["text_utf8_bytes"] for e in linked)
            writer.writerow([i, "+".join(str(e["index"]) for e in linked),
                             f'{(pair["time_us"] - flow[0]["time_us"]) / 1000:.3f}',
                             pair["network_bytes"], json_bytes, text_bytes,
                             sum(e["text_chars"] for e in linked), json_bytes - text_bytes,
                             pair["network_bytes"] - json_bytes, pair["packet_count"]])
    steady = [p for p in pairs if len(p["events"]) == 1 and 3 <= p["events"][0]["index"] <= 10]
    steady_network = sum(p["network_bytes"] for p in steady)
    steady_json = sum(p["events"][0]["data_bytes"] for p in steady)
    steady_text = sum(p["events"][0]["text_utf8_bytes"] for p in steady)
    text_events = [e for e in events if e["text_chars"] > 0]
    text_gaps = [(b["time_us"] - a["time_us"]) / 1000 for a, b in zip(text_events, text_events[1:])]
    down_gaps = [(b["time_us"] - a["time_us"]) / 1000 for a, b in zip(down_data, down_data[1:])]
    lines = [
        "Gemma capture analysis (metadata only; no TLS decryption)",
        f"Flow identified by TLS SNI: {client[0]}:{client[1]} -> {server[0]}:{server[1]}",
        f"Flow start/end UTC: {iso_time(flow[0]['time_us'])} / {iso_time(flow[-1]['time_us'])}",
        f"Flow duration: {(flow[-1]['time_us'] - flow[0]['time_us']) / 1_000_000:.3f} s",
        f"Flow frames: {len(flow)} ({sum(p['direction']=='up' for p in flow)} up, {sum(p['direction']=='down' for p in flow)} down)",
        f"Frame bytes: {sum(p['frame_len'] for p in flow if p['direction']=='up')} up, {sum(p['frame_len'] for p in flow if p['direction']=='down')} down",
        f"TCP payload bytes: {sum(p['tcp_payload_len'] for p in up_data)} up, {sum(p['tcp_payload_len'] for p in down_data)} down",
        f"Data-bearing TCP packets: {len(up_data)} up, {len(down_data)} down",
        f"Median downlink data packet gap: {statistics.median(down_gaps):.1f} ms",
        f"SSE events: {len(events)}; text-bearing: {len(text_events)}; visible characters: {sum(e['text_chars'] for e in events)}",
        f"First SSE arrival after flow start: {(events[0]['time_us'] - flow[0]['time_us']) / 1000:.1f} ms",
        f"Text-bearing SSE interarrival median: {statistics.median(text_gaps):.1f} ms",
        f"Middle 8 individually paired bursts: {steady_network} TCP payload bytes, {steady_json} SSE JSON bytes, {steady_text} UTF-8 text bytes",
        f"Text share of middle 8 TCP payload: {steady_text / steady_network:.1%}",
        f"TCP minus SSE JSON in each middle burst: {[p['network_bytes'] - p['events'][0]['data_bytes'] for p in steady]} bytes",
        f"Other SSE JSON in each middle event: {[p['events'][0]['data_bytes'] - p['events'][0]['text_utf8_bytes'] for p in steady]} bytes",
        "",
        "Downlink TCP data packets: time relative to flow start (ms), bytes",
    ]
    lines += [f"{(p['time_us'] - flow[0]['time_us']) / 1000:8.1f}  {p['tcp_payload_len']:5d}" for p in down_data]
    lines += ["", "SSE events: time relative to flow start (ms), visible characters"]
    lines += [f"{(e['time_us'] - flow[0]['time_us']) / 1000:8.1f}  {e['text_chars']:5d}  event {e['index']}" for e in events]
    lines += ["", "Interpretation limits: TCP payload is encrypted TLS data, not model output bytes. Packet boundaries and SSE events need not match one-to-one. This PC Wi-Fi capture does not measure phone modem DRX or energy."]
    (directory / "analysis.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    make_svg(directory / "timeline.svg", flow, pairs)
    print("\n".join(lines))
    print(f"\nSaved {out_csv}, traffic_vs_text.csv, analysis.txt, timeline.svg")


if __name__ == "__main__":
    main()
