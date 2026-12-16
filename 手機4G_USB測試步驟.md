# 手機 4G／LTE 經 USB 網路共用：第一次測試

## 這次與上次量到的東西

| | 上次 | 這次 |
| --- | --- | --- |
| API 程式在哪裡 | 筆電 | 筆電 |
| 封包在哪裡擷取 | 筆電 Wi‑Fi 網卡 | 筆電的 USB 網路共用介面 |
| 對外網路 | Wi‑Fi → 路由器 | USB → 手機 → 4G／LTE |
| 可觀察 | SSE 事件時間、筆電端封包時間與大小 | 同樣兩種資料，但流量經過手機行動網路 |
| 仍無法直接觀察 | 手機 DRX／RRC 狀態與耗電 | 手機 DRX／RRC 狀態與耗電 |

因此，這次可以比較**同一個 Gemma 請求在 Wi‑Fi 與 4G 路徑下，筆電端看到的封包時序**。USB 封包時間不是手機數據機的無線空口時間；USB 也會供電，不能拿手機電量百分比當成這次的功耗數據。

## 按順序操作

1. **手機**：打開行動數據，**關閉手機 Wi‑Fi**。確認狀態列顯示 `4G` 或 `LTE`；若顯示 `5G`，這次就記成 5G，不要標成 4G。手機若開著 VPN，也先關閉。
2. 用能傳資料的 USB 線把手機接到 Windows 筆電。在手機「設定 → 網路與網際網路／連線 → 熱點與網路共用」開啟 **USB 網路共用**；不同廠牌的名稱可能稍有不同。
3. **筆電**：等 Windows 出現新的 USB／Ethernet 網路連線後，**關閉筆電 Wi‑Fi**，也拔掉實體網路線；若開著 VPN，先關閉。這樣筆電就只剩手機提供的對外路徑。用瀏覽器開一個網頁，確認能上網。不要用 Wi‑Fi 熱點模式做這次測試，因為那會多一段手機到筆電的 Wi‑Fi。
4. 用系統管理員身分開 PowerShell，執行：

   ```powershell
   cd 'C:\你的路徑\repo'
   .\run_gemma_packet_capture.ps1 -Network USB
   ```

   腳本會從原本 `11_25\.env` 讀取 `Google_key`，只送出 **一個** Gemma 請求；`gemma_request.json` 預設輸出上限是 300 tokens。不需要朋友的 key，也不要把 key 貼到聊天、命令列或截圖。
5. 看到 `Saved SSE events` 和 `Saved real packets` 後，到最新的 `runs\日期_時間` 資料夾查看 `events.csv`、`packets.pcapng` 和 `run_info.txt`。USB 模式沒有 `packets_wifi.pcapng` 是正常的。

## 比較時注意

- 上次與這次盡量用**同一個** `gemma_request.json`、模型和輸出上限；各做多次，記下網路類型、手機訊號強度及測試位置。一次結果會受網路壅塞與模型生成差異影響。
- 原本的 `analyze_gemma_capture.py` 只支援上次的 Wi‑Fi 封包格式。USB 擷取請改用 `python .\analyze_gemma_usb_capture.py .\runs\日期_時間`，它會產生 `usb_analysis.txt` 與 `usb_gemma_packets.csv`。這支分析程式目前支援本次觀察到的 Ethernet 封裝與 IPv4／IPv6 TCP；若遇到不同封裝，先保留原始檔再調整解析器。
- `packets.pcapng` 是網卡擷取，可能含其他連線資訊；分享前先檢查。**絕對不要分享 `.env`。**
