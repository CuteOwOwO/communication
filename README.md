# LLM Streaming Traffic & Radio Energy Research

研究 LLM API 串流的文字到達節奏、實際網路流量，以及與行動網路 DRX、BWP、DCP 省電機制的關係。目前完成 Windows 網卡抓包與兩次 Gemma trace 的初步分析，尚未量測手機無線電狀態或耗電。

新接手這個專案，先讀 [HANDOFF.md](HANDOFF.md)。

## 現有結果

![Wi-Fi 與 USB 分享網路的串流流量](examples/wifi_usb/wifi_usb_timeline.png)

每根長條是串流回覆期的一波不重複下行 TCP payload，全部使用同一個 bytes 刻度：橘色為文字 UTF-8 bytes，藍色為其他 SSE JSON，灰色為 TCP payload 減 SSE JSON 的差額。圖中依 Angus 要求不畫重複 TCP 段。差額尚未解密驗證，不能直接全部稱為 TLS overhead。

| 單次實驗觀察 | 電腦 Wi-Fi | 手機 USB 分享網路 |
| --- | ---: | ---: |
| SSE 事件／含文字事件 | 11／9 | 10／8 |
| 文字 UTF-8 bytes | 676 | 601 |
| 首段文字距 TCP 起點 | 1,559.1 ms | 1,566.7 ms |
| 全連線原始下行 TCP payload | 9,545 B | 8,656 B |
| 全連線不重複下行 TCP payload | 9,113 B | 8,656 B |
| 全連線 IP bytes（雙向，含 IP/TCP 標頭及純 ACK） | 12,552 B | 12,451 B |

兩次各一筆、生成內容不同，且沒有保存當時 request body 快照；不能從這組數據推論哪種網路更快、更省電或更省流量。USB 量測在筆電的 USB 網路介面，不是手機 modem 或 4G 空中介面。`network=USB` 也不能單獨證明手機當時的蜂巢式網路狀態。

分享資料與完整比較見 [examples/wifi_usb](examples/wifi_usb)。原始封包、包含連線端點的分析檔與新實驗輸出保留於本機 `runs/`，不進 Git。

## 不用 API key 先看範例

Python 3.10+；既有環境以 Python 3.11、Matplotlib 3.10.6 執行過。

```powershell
python -m pip install -r requirements.txt
python .\render_shared_example.py
```

這會從分享用 CSV 重畫 `examples/wifi_usb/wifi_usb_timeline.svg` 和 `.png`，不呼叫 API，不需要原始抓包。CSV 是兩次本機封包分析的衍生數據，不是合成資料。

## 抓一筆新的 API 串流

Windows 內建 PktMon、Python，以及可呼叫目標模型的 Google API key。先複製設定範例，在自己的 `.env` 填入 key：

```powershell
Copy-Item .env.example .env
```

`.env` 不進 Git。請求內容在 `gemma_request.json`，目前設定最多 300 個輸出 token；每次腳本呼叫一次 API，沒有自動重試。這是每筆輸出限制，**不是帳戶費用或總 token 預算的硬上限**。模型 ID、存取權限及費用需在執行前依自己的帳戶確認；程式內預設值是歷史實驗設定。

用系統管理員 PowerShell 在 repo 根目錄執行：

```powershell
# 電腦透過 Wi-Fi 上網
.\run_gemma_packet_capture.ps1

# 或先完成手機 USB 網路共用並確認電腦路由，再執行
.\run_gemma_packet_capture.ps1 -Network USB
```

`-Network` 只選擇輸出處理方式，不會切換路由或將抓包限制在指定網卡。腳本的 `--comp nics` 會監測網路介面，可能收集其他背景流量；分析腳本再依 TLS 連線找出 Gemini flow。操作細節見 [朋友抓流量指南](朋友抓流量指南.md)、[手機 USB 測試步驟](手機4G_USB測試步驟.md)。

每次產生 `runs/YYYYMMDD_HHMMSS/`，內含 `events.csv`、`packets.etl`、`packets.pcapng`、`run_info.txt`。Wi-Fi 模式另嘗試產生 `packets_wifi.pcapng`。

## 分析本機原始封包

```powershell
python .\analyze_gemma_capture.py .\runs\YOUR_WIFI_RUN
python .\analyze_gemma_usb_capture.py .\runs\YOUR_USB_RUN
```

兩個解析器是針對既有實驗格式的工具：Wi-Fi 版本接受修正 link type 後的簡單 802.11/LLC IPv4 TCP；USB 版本接受 Ethernet IPv4 或直接接 TCP 的 IPv6。不支援所有封包格式或 TLS SNI 分段情況。

`compare_wifi_usb_flows.py` 是歷史兩筆 run 的比較腳本，預設路徑固定為 `runs/20261126_000241` 與 `runs/20261202_233446`，需要本機原始抓包。公開 repo 請用 `render_shared_example.py` 重現現有比較圖。

## 研究與文獻

- [研究構想與實驗設計](LLM_streaming_energy_research.txt)
- [論文索引](papers/00_論文索引.txt)：Adaptive DRX、DRX+BWP、DCP DRX 與後續期刊版，附正式來源。
- 下載的論文 PDF 留在本機；repo 保存書目與來源連結。
- 外部參考專案：[wesley-bang/API-trace](https://github.com/wesley-bang/API-trace)，僅作參考；本 repo 沒有複製其原始碼。

## 解讀量測

SSE event 是應用層事件，不等於單一 TCP 封包，也不等於單一 token。`text_chars` 是 Python 字串長度；`text_utf8_bytes` 才是 UTF-8 編碼長度。TCP payload 包含 TLS 資料，但不包含 IP/TCP 標頭及純 ACK。

IP 封包抵達不能直接當作 DRX timer 重設；休眠涉及無線排程與控制訊號。現有 trace 未證實「整段串流 UE 都醒著」，也未證實批次傳送能省下多少能量。相關假設與下一步都列在交接文件。
