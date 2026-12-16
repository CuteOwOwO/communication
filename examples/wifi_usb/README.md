# 分享用 Wi-Fi / USB trace

資料源自本機 run `20261126_000241`（Wi-Fi）及 `20261202_233446`（USB 分享網路）。不是合成數據。只有各一筆請求，不能推論網路類型的因果效果。

- `wifi_events.csv`、`usb_events.csv`：原事件記錄移除 `wall_time_utc`，保留應用層相對時間及長度欄位；沒有回答文字。
- `wifi_traffic_vs_text.csv`、`usb_traffic_vs_text.csv`：以 TCP flow 起點為零的 burst 長度和 SSE 事件配對。事件表的 `elapsed_ms` 起點是 API 呼叫前，兩者不能直接相減。
- `comparison.md`：詳細比較，保留原始流量與排除重複段後的不同口徑。
- `wifi_usb_timeline.svg`／`.png`：堆疊的文字、其他 SSE JSON 與 TCP 差額；依使用者要求不畫重複段。

圖可用 repo 根目錄的 `python render_shared_example.py` 重畫。這份分享樣本沒有 IP、port、API key 或原始抓包；無法用它重做 TLS flow 辨識或檢查 TCP 序號。
