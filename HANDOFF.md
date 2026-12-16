# 專案交接：LLM 串流與無線電省電

更新：2026-12-16。這是研究專題，不是課程作業。Git 根目錄是原本的 `communacation/11_25`；上層 PA1、PA4 是其他作業，不屬於此 repo。

## Angus 想解決的問題

結合真實 LLM 串流特性與 DRX、BWP、DCP，找能在互動延遲限制下減少 UE 能耗的方法。目前討論兩個控制位置：基地台端配置／排程，以及應用後端或遠端代理調整送達節奏。Angus 關心部署者是否有採用誘因；模型供應商不必是唯一部署對象。

DRX 管監聽時間，BWP 管使用頻寬，DCP 指示是否跳過下一次監聽。它們本身是標準機制；相關論文研究模型與控制策略，不要誤稱論文作者發明了整個機制。

## 已完成的實驗

1. 2026-11-26：電腦 Wi-Fi 抓包，run `20261126_000241`，11 SSE 事件、9 個含文字事件、264 字、676 UTF-8 B。
2. 2026-12-02：筆電經手機 USB 網路共用，run `20261202_233446`，10 SSE 事件、8 個含文字事件、241 字、601 UTF-8 B。
3. 兩次歷史模型設定均為 `gemma-4-26b-a4b-it`。模型名稱／可用性是當時設定，不能保證現在仍可呼叫。
4. `capture_sse_timing.py` 記錄接收到的 SSE 時間、JSON bytes、文字字元與 UTF-8 bytes，不保存回答內文。PktMon 記錄網卡封包；兩者共同分析。
5. 解析器透過 TLS payload 內的服務網域字串找到唯一候選 flow，再按雙向 IP/port 擷取 TCP 資料。未建立 PID 與 socket 的直接歸屬紀錄，且沒有完整 TLS stream reassembly。

## 數據與已修正的口徑

- 首段文字距 TCP 起點：Wi-Fi 1,559.1 ms；USB 1,566.7 ms。是兩筆個案，不是統計比較。
- 各挑出 8 個可單獨配對的文字 burst，每波 TCP 不重複 payload 減 SSE JSON 都是 39 B；不能未解密就把差額全叫作 TLS overhead。
- Wi-Fi 首波有兩筆 TCP 序號、長度、payload 內容相同的 432 B 段。原始下行 TCP payload 9,545 B；排除相同段內容後 9,113 B。是否實際重傳／重複出現的原因未確認。
- USB 原始與不重複下行 TCP payload 都是 8,656 B。
- 全連線 IP bytes 含標頭與純 ACK：Wi-Fi 12,552 B；USB 12,451 B。前者 IPv4、後者 IPv6，不能直接歸因於網路類型。
- 重複段排除是針對相同序號、長度和內容，不是通用的 TCP 區段重疊重組器。
- 圖依 Angus 最新要求：沒有大標題、只用一個 bytes 刻度、堆疊橘色文字＋藍色其他 JSON＋灰色差額；不顯示紅色重複段。原始數據仍保留重複段。

## 哪些東西在 repo，哪些只在原本電腦

公開分享樣本在 `examples/wifi_usb`：事件長度與相對時間、逐波衍生數據、比較說明和圖。已移除樣本事件表的絕對 UTC 時間，未附 IP、port 或回答內文。

本機 `.env` 使用變數名 `Google_key`。不要讀取或輸出真實 key，不要把它放進對話、Git 或命令列。repo 的 `.env.example` 只有佔位值。

原始 `runs/`、瀏覽器圖形預覽 profile、`.env`、下載的論文 PDF、第三方 `API-trace/` checkout 均未追蹤。原始資料仍完整保存在原電腦；若另一台環境只 clone repo，請使用分享範例或另跑新實驗，不要假裝有原始封包。

## 文獻現況

Angus 指定三篇：

- Adaptive DRX configuration to optimize device power saving and latency of mobile applications over LTE advanced network，ICC 2013，DOI `10.1109/ICC.2013.6655600`。已核對書目與摘要，尚未取得全文。
- Integrated Power-Efficient Time-Frequency Operations With DRX and BWP Switching，TMC 2024，DOI `10.1109/TMC.2023.3274776`。本機有 15 頁作者公開稿。
- DCP DRX: An Enhanced Power Saving Mechanism in NR，GLOBECOM 2021，DOI `10.1109/GLOBECOM46510.2021.9686039`。尚未取得指定會議全文；另找到同作者後續期刊 NR DCP，DOI `10.1109/TGCN.2023.3312707`，本機有 16 頁作者稿，不能混稱為會議版。

## 下一步與尚未證實的假說

1. 先檢查實際 DRX 下還有多少改善空間；約 0.5 秒一波不表示整段無線電都醒著。
2. 多次蒐集不同輸出速度、長度與工作階段 trace；保存不含 key 的 request body 快照、模型與環境資訊。
3. 以相同內容重播，控制送出節奏，分離生成差異與網路差異。
4. 量測手機功率或 modem 狀態；現有 USB 時戳不能直接當作空口排程／DRX 狀態。4G trace 也不能驗證 5G NR BWP 的效果。
5. 比較固定 batching、合理調整的 DRX、固定窄 BWP、既有流量預測策略，再檢查 LLM 特有階段／生成節奏資訊是否提供額外收益。
6. 若做應用後端 batching，緩衝需發生在流量穿過手機無線連線前；只延後手機渲染不能證明節省無線接收能耗。

目前沒有 DRX/BWP/DCP 模擬器或完成的省電策略，沒有已驗證的節能百分比，也沒有使用者閱讀延遲容忍度實驗。

## GitHub 準備狀態

已推送至 https://github.com/CuteOwOwO/communication ，remote 為 `origin`，預設工作分支為 `main` 並追蹤 `origin/main`。初始研究程式與資料提交為 `1473146`。遠端建立時為空；未使用 force push。不要把被忽略的本機資料補進 Git。
