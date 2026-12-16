"""Compare the two recorded Gemma flows without reading the API key or TLS plaintext."""

import csv
import datetime as dt
import hashlib
import statistics
from pathlib import Path

from analyze_gemma_capture import packets_from_pcapng as read_wifi
from analyze_gemma_usb_capture import packets_from_pcapng as read_usb


ROOT = Path(__file__).resolve().parent
WIFI = ROOT / "runs" / "20261126_000241"
USB = ROOT / "runs" / "20261202_233446"
SNI = b"generativelanguage.googleapis.com"


def load_run(directory, network):
    with (directory / "events.csv").open(newline="", encoding="utf-8-sig") as file:
        events = list(csv.DictReader(file))
    for event in events:
        event["time_us"] = round(dt.datetime.fromisoformat(event["wall_time_utc"]).timestamp() * 1_000_000)
        for field in ("index", "data_bytes", "text_chars", "text_utf8_bytes"):
            event[field] = int(event[field])

    if network == "Wi-Fi":
        packets = read_wifi(directory / "packets_wifi.pcapng")
        for packet in packets:
            packet["source"] = (packet["src_ip"], packet["src_port"])
            packet["target"] = (packet["dst_ip"], packet["dst_port"])
            packet["tcp_payload_bytes"] = packet["tcp_payload_len"]
            packet["ip_bytes"] = packet["ip_len"]
    else:
        _, packets = read_usb(directory / "packets.pcapng")

    candidates = [packet for packet in packets if SNI in packet["payload"]]
    conversations = {(p["source"], p["target"]) for p in candidates}
    if len(conversations) != 1:
        raise ValueError(f"{network}: expected one Gemini TLS connection, got {len(conversations)}")
    client, server = next(iter(conversations))

    flow = []
    for packet in packets:
        if packet["source"] == client and packet["target"] == server:
            direction = "up"
        elif packet["source"] == server and packet["target"] == client:
            direction = "down"
        else:
            continue
        packet = dict(packet)
        packet["direction"] = direction
        flow.append(packet)
    flow.sort(key=lambda packet: packet["time_us"])

    # An exact same-sequence, same-content repeat carries no new TCP stream bytes.
    # Keep both measurements: raw observed traffic and unique stream bytes.
    seen = set()
    for packet in flow:
        size = packet["tcp_payload_bytes"]
        packet["unique_bytes"] = size
        packet["repeat"] = False
        if size:
            signature = (packet["direction"], packet["tcp_seq"], size,
                         hashlib.sha256(packet["payload"]).digest())
            if signature in seen:
                packet["unique_bytes"] = 0
                packet["repeat"] = True
            seen.add(signature)

    first = flow[0]["time_us"]
    response_packets = [p for p in flow if p["direction"] == "down"
                        and p["tcp_payload_bytes"] > 0
                        and p["time_us"] >= events[0]["time_us"] - 10_000]
    bursts = []
    for packet in response_packets:
        if not bursts or packet["time_us"] - bursts[-1]["packets"][-1]["time_us"] > 10_000:
            bursts.append({"packets": [], "events": []})
        bursts[-1]["packets"].append(packet)
    for event in events:
        burst = min(bursts, key=lambda b: abs(event["time_us"] - b["packets"][0]["time_us"]))
        if abs(event["time_us"] - burst["packets"][0]["time_us"]) > 10_000:
            raise ValueError(f"{network}: no packet burst within 10 ms of SSE event {event['index']}")
        burst["events"].append(event)
    if any(not burst["events"] for burst in bursts):
        raise ValueError(f"{network}: unmatched response packet burst")

    for burst in bursts:
        burst["since_flow_start_ms"] = (burst["packets"][0]["time_us"] - first) / 1000
        burst["raw_bytes"] = sum(p["tcp_payload_bytes"] for p in burst["packets"])
        burst["unique_bytes"] = sum(p["unique_bytes"] for p in burst["packets"])
        burst["sse_bytes"] = sum(e["data_bytes"] for e in burst["events"])
        burst["text_bytes"] = sum(e["text_utf8_bytes"] for e in burst["events"])
        burst["text_chars"] = sum(e["text_chars"] for e in burst["events"])

    down = [p for p in flow if p["direction"] == "down"]
    up = [p for p in flow if p["direction"] == "up"]
    text_events = [e for e in events if e["text_chars"]]
    gaps = [(b["time_us"] - a["time_us"]) / 1000 for a, b in zip(text_events, text_events[1:])]
    return {
        "name": network, "events": events, "flow": flow, "bursts": bursts,
        "down_raw": sum(p["tcp_payload_bytes"] for p in down),
        "down_unique": sum(p["unique_bytes"] for p in down),
        "down_repeated": sum(p["tcp_payload_bytes"] for p in down if p["repeat"]),
        "up_raw": sum(p["tcp_payload_bytes"] for p in up),
        "ip_total": sum(p["ip_bytes"] for p in flow),
        "ip_down": sum(p["ip_bytes"] for p in down),
        "ip_up": sum(p["ip_bytes"] for p in up),
        "response_raw": sum(b["raw_bytes"] for b in bursts),
        "response_unique": sum(b["unique_bytes"] for b in bursts),
        "sse_total": sum(e["data_bytes"] for e in events),
        "text_total": sum(e["text_utf8_bytes"] for e in events),
        "chars": sum(e["text_chars"] for e in events),
        "first_text_ms": (text_events[0]["time_us"] - first) / 1000,
        "median_text_gap_ms": statistics.median(gaps),
        "duration_ms": (flow[-1]["time_us"] - first) / 1000,
    }


def write_bursts(run, path):
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["burst", "event_indices", "since_flow_start_ms", "tcp_payload_raw_bytes",
                         "tcp_payload_unique_bytes", "repeated_tcp_bytes", "sse_data_bytes",
                         "text_utf8_bytes", "text_chars", "other_sse_json_bytes",
                         "unique_tcp_minus_sse_bytes"])
        for i, burst in enumerate(run["bursts"], 1):
            writer.writerow([i, "+".join(str(e["index"]) for e in burst["events"]),
                             f'{burst["since_flow_start_ms"]:.3f}', burst["raw_bytes"],
                             burst["unique_bytes"], burst["raw_bytes"] - burst["unique_bytes"],
                             burst["sse_bytes"], burst["text_bytes"], burst["text_chars"],
                             burst["sse_bytes"] - burst["text_bytes"],
                             burst["unique_bytes"] - burst["sse_bytes"]])


def make_figure(wifi, usb, output):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 12,
                         "axes.spines.top": False, "axes.spines.right": False,
                         "svg.fonttype": "none"})
    fig, axes = plt.subplots(2, 1, figsize=(13.8, 6.8), sharex=True, layout="constrained")
    for ax, run, color in zip(axes, (wifi, usb), ("#3163a8", "#06846d")):
        for burst in run["bursts"]:
            x = burst["since_flow_start_ms"] / 1000
            text_bytes = burst["text_bytes"]
            json_bytes = burst["sse_bytes"] - text_bytes
            gap_bytes = burst["unique_bytes"] - burst["sse_bytes"]
            if min(text_bytes, json_bytes, gap_bytes) < 0:
                raise ValueError("Negative stacked component")
            width = 0.055
            ax.bar(x, text_bytes, width=width, color="#e5a03e", zorder=3)
            ax.bar(x, json_bytes, bottom=text_bytes, width=width, color="#6288bf", zorder=3)
            ax.bar(x, gap_bytes, bottom=burst["sse_bytes"], width=width,
                   color="#a9b2bd", zorder=3)
        ax.set_ylim(0, 2450)
        ax.set_yticks([0, 500, 1000, 1500, 2000])
        ax.set_ylabel("Downlink TCP payload (bytes)")
        ax.grid(axis="y", color="#e4e8ee", zorder=0)
        ax.text(0.01, 0.93, run["name"], transform=ax.transAxes, weight="bold", color=color,
                fontsize=15, va="top")
    axes[-1].set_xlim(0, 5.3)
    axes[-1].set_xticks([0, 1, 2, 3, 4, 5])
    axes[-1].set_xlabel("Time since TCP connection began (s)")
    fig.legend(handles=[Patch(facecolor="#e5a03e", label="Text (UTF-8 bytes)"),
                        Patch(facecolor="#6288bf", label="Other SSE JSON"),
                        Patch(facecolor="#a9b2bd", label="TCP minus SSE")],
               loc="lower center", ncol=3, frameon=False, bbox_to_anchor=(0.5, -0.08))
    fig.savefig(output.with_suffix(".svg"), bbox_inches="tight")
    fig.savefig(output.with_suffix(".png"), dpi=170, bbox_inches="tight")
    plt.close(fig)


def main():
    wifi = load_run(WIFI, "Wi-Fi")
    usb = load_run(USB, "USB tether")
    write_bursts(usb, USB / "usb_traffic_vs_text.csv")
    make_figure(wifi, usb, USB / "wifi_usb_timeline")

    steady_wifi = [b for b in wifi["bursts"] if len(b["events"]) == 1
                   and 3 <= b["events"][0]["index"] <= 10]
    steady_usb = [b for b in usb["bursts"] if len(b["events"]) == 1
                  and 2 <= b["events"][0]["index"] <= 9]
    if len(steady_wifi) != 8 or len(steady_usb) != 8:
        raise ValueError("Expected eight isolated text bursts in each run")
    if any(b["unique_bytes"] - b["sse_bytes"] != 39 for b in steady_wifi + steady_usb):
        raise ValueError("Steady response bursts do not all have the observed 39-byte difference")

    lines = [
        "# Wi-Fi 與手機 USB 分享網路：Gemma 串流對照",
        "",
        "觀測位置分別是筆電 Wi-Fi 網卡及筆電 USB 網路共用介面。兩次各一筆請求；封包由 TLS SNI 找到 Gemini 連線，再以 IP 與 TCP 連接埠配對。沒有讀取 `.env` 或解密 TLS。",
        "",
        "| 指標 | 筆電 Wi-Fi | 手機 USB 分享網路 |",
        "| --- | ---: | ---: |",
        f"| SSE 事件／有文字事件 | {len(wifi['events'])}／{sum(e['text_chars']>0 for e in wifi['events'])} | {len(usb['events'])}／{sum(e['text_chars']>0 for e in usb['events'])} |",
        f"| 文字量 | {wifi['chars']} 字／{wifi['text_total']} UTF-8 B | {usb['chars']} 字／{usb['text_total']} UTF-8 B |",
        f"| SSE JSON data | {wifi['sse_total']:,} B | {usb['sse_total']:,} B |",
        f"| 下行 TCP payload，抓包原始合計 | {wifi['down_raw']:,} B | {usb['down_raw']:,} B |",
        f"| 全連線 IP bytes，含標頭與純 ACK | {wifi['ip_total']:,} B | {usb['ip_total']:,} B |",
        f"| 其中下行／上行 IP bytes | {wifi['ip_down']:,}／{wifi['ip_up']:,} B | {usb['ip_down']:,}／{usb['ip_up']:,} B |",
        f"| 其中重複的 TCP 資料 | {wifi['down_repeated']:,} B | {usb['down_repeated']:,} B |",
        f"| 下行 TCP 不重複資料 | {wifi['down_unique']:,} B | {usb['down_unique']:,} B |",
        f"| 串流回覆期下行 TCP 不重複資料 | {wifi['response_unique']:,} B | {usb['response_unique']:,} B |",
        f"| 首段文字：距 TCP 起點 | {wifi['first_text_ms']:.1f} ms | {usb['first_text_ms']:.1f} ms |",
        f"| 文字事件間隔中位數 | {wifi['median_text_gap_ms']:.1f} ms | {usb['median_text_gap_ms']:.1f} ms |",
        "",
        "## 串流中段：流量與文字量",
        "",
        "兩次都有 8 波能逐一對上的含文字事件。每波 `下行 TCP 不重複資料 − SSE JSON data` **都是 39 B**。這是量測差額，未解密前不能把 39 B 全部指定為某一層協定的開銷。",
        "",
        "| 中段 8 波合計 | 筆電 Wi-Fi | 手機 USB 分享網路 |",
        "| --- | ---: | ---: |",
        f"| 下行 TCP 不重複資料 | {sum(b['unique_bytes'] for b in steady_wifi):,} B | {sum(b['unique_bytes'] for b in steady_usb):,} B |",
        f"| SSE JSON data | {sum(b['sse_bytes'] for b in steady_wifi):,} B | {sum(b['sse_bytes'] for b in steady_usb):,} B |",
        f"| 其中實際文字 | {sum(b['text_bytes'] for b in steady_wifi):,} B | {sum(b['text_bytes'] for b in steady_usb):,} B |",
        f"| 文字／下行 TCP 資料 | {sum(b['text_bytes'] for b in steady_wifi)/sum(b['unique_bytes'] for b in steady_wifi):.1%} | {sum(b['text_bytes'] for b in steady_usb)/sum(b['unique_bytes'] for b in steady_usb):.1%} |",
        "",
        "USB 逐波數據見 `usb_traffic_vs_text.csv`；`wifi_usb_timeline.svg`／`.png` 用同一時間與 bytes 刻度，把每波不重複 TCP payload 拆成文字、其他 SSE JSON、TCP 與 SSE 差額。圖中不顯示 Wi-Fi 那個重複 TCP 段，原始數據仍在下表。",
        "",
        f"若把這條連線的 IP／TCP 標頭與純 ACK 都算進去，筆電端量到的 IP bytes 是 **{wifi['ip_total']:,} B**（Wi-Fi）與 **{usb['ip_total']:,} B**（USB），只差 **{wifi['ip_total']-usb['ip_total']:,} B**。但前者走 IPv4、後者走 IPv6，標頭大小不同；這不是手機 4G 空中傳輸量。",
        "",
        "## 為什麼原始流量差 889 B？",
        "",
        "Wi-Fi 抓包在首波回覆記到 **兩個相同 TCP 序號、相同內容的 432 B 資料段**。它們都曾出現在網卡抓包中，所以原始流量保留兩筆；但第二筆沒有增加 TCP 資料流內容。是否為實際重傳、以及在哪一段路徑產生，單靠這份網卡抓包無法完全判定。",
        "",
        f"兩次原始下行差 **{wifi['down_raw']-usb['down_raw']:,} B**；扣掉這個重複段後，不重複下行只差 **{wifi['down_unique']-usb['down_unique']:,} B**。其中 SSE JSON 本身差 **{wifi['sse_total']-usb['sse_total']:,} B**，Wi-Fi 多一個 SSE 事件，對應再多 **39 B** 的逐事件差額；其餘 **1 B** 來自串流開始前的連線資料。換言之，觀察到的主要總量差異可由回覆內容與重複段解釋，不能解讀成網路類型本身改變了 API 傳輸格式。",
        "",
        "## 解讀邊界",
        "",
        "- 原始 TCP payload 包含 TLS 連線建立與回覆，但不含 IP／TCP 標頭與純 ACK。完整 IP bytes 另列在表中；圖只畫串流回覆期。這些中間資料正是網路成本的一部分，但不是純文字量。",
        "- Wi-Fi 與 USB 的鏈路層不同，不能直接比 frame bytes；表格採 TCP payload。TCP payload 也不等於手機空中介面的實際傳輸 bytes。",
        "- 原始請求內容當時沒有保存快照，不能驗證兩次提示詞完全相同；生成文字也不同。兩次各只跑一筆，無法估計 Wi-Fi／4G 延遲的統計差異。",
        "- USB 擷取點在筆電，沒有量到手機 4G 數據機的 RRC、DRX 或功耗；`network=USB` 本身也不能證明當時手機蜂巢式網路狀態。",
        "",
        "來源：兩次的 `events.csv` 與封包檔；分析程式 `compare_wifi_usb_flows.py`。",
        "",
    ]
    report = "\n".join(lines)
    (USB / "WiFi_USB_深入比較.md").write_text(report, encoding="utf-8")
    print(f"Wrote {USB / 'WiFi_USB_深入比較.md'}")


if __name__ == "__main__":
    main()
