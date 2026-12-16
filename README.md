# Smb1Scanner — Windows SMB 1.0 網段掃描工具

> **by ㄚ龍ㄟ唉製作**

以 **C# (.NET 8.0 WinForms)** 開發的 Windows 桌面網路安全盤點工具，專門用於快速掃描指定網段內的主機是否仍開啟高風險的 **SMB 1.0 (SMBv1)** 協定，並同步回報 **SMB 2/3** 支援版本、主機名稱與連線回應時間。

---

## 🖼️ 介面預覽

![Smb1Scanner 主畫面示意圖](docs/screenshot.png)

> 示意畫面呈現掃描 `192.168.0.1/24` 網段後的結果：支援 **SMB 1.0** 的主機以紅底紅字醒目標示，已停用 SMB 1.0 僅保留 **SMB 2/3** 的主機則顯示綠字，並支援即時篩選切換與匯出相容 Excel 的 CSV 報表。

---

## ✨ 主要功能

- **多格式網段 / IP 輸入**：單一輸入框支援 **CIDR**（如 `192.168.0.1/24`）、**IP 區間**（如 `192.168.0.1-192.168.0.254` 或簡寫 `192.168.0.1-254`）與**單一 IP**，啟動時會自動帶入本機所在網段。
- **純 Socket 探測（免帳密、不受本機設定影響）**：直接透過 TCP Port 445 傳送標準 SMB Negotiate 封包探測，不需要輸入任何帳號密碼；即使本機 Windows 已停用 SMBv1 Client，仍可準確測出目標主機是否啟用 SMB 1.0。
- **不依賴 Ping (ICMP)**：直接探測 TCP 445，避免目標主機因防火牆阻擋 ICMP Ping 而漏檢。
- **同步識別 SMB 2/3 與主機名稱**：除了偵測 SMB 1.0（含 Dialect，如 `NT LM 0.12`），亦會探測目標支援的 SMB 2/3 版本（`SMB 2.0.2` ～ `SMB 3.1.1`），並對 Port 445 開啟的主機自動進行有時限的 DNS 反查。
- **彈性掃描控制**：介面提供可調式 **逾時 (ms)**（預設 `1500 ms`）與 **併發數**（預設 `64`），並支援隨時**停止掃描**。
- **即時篩選與高風險醒目標示**：
  - 支援切換顯示：**僅顯示 Port 445 開啟**（預設）、**僅顯示 SMB 1.0 開啟**、**顯示全部 IP**。
  - 偵測到 **SMB 1.0 開啟**的主機將以**紅底紅字**醒目標示，並支援點擊欄位標題排序。
- **Excel 相容 CSV 匯出**：匯出為 **UTF-8 BOM** 編碼之 CSV 檔案，使用 Microsoft Excel 開啟中文不亂碼。
- **專屬程式圖示**：內嵌多解析度圖示（`16×16` ～ `256×256`），便於在桌面、工作列與檔案總管中辨識。

---

## 🔎 偵測原理

1. **TCP Port 445 連線測試**：嘗試建立 TCP 連線並量測回應時間（區分 `開啟`、`關閉`、`逾時`、`錯誤`）。
2. **SMBv1 探測**：僅送出純 SMBv1 Dialects（包含 `PC NETWORK PROGRAM 1.0` 至 `NT LM 0.12`，不含 SMB2 Dialect）的 `SMB_COM_NEGOTIATE (0x72)` 封包；若目標回應成功選用其中任一 Dialect，即判定為 **SMB 1.0 開啟**。
3. **SMB 2/3 探測**：另行送出純 SMB2 `NEGOTIATE` 封包（涵蓋 `0x0202` ～ `0x0311`，並依 MS-SMB2 規範附上 8-byte 對齊的 `SMB2_PREAUTH_INTEGRITY_CAPABILITIES` Context），藉此識別目標支援的 SMB 2/3 版本，並與純非 SMB 服務區隔避免誤判。

```mermaid
flowchart LR
    A["輸入網段 / IP"] --> B["TCP 445 連線測試"]
    B -->|關閉 / 逾時| C["記錄狀態並結束"]
    B -->|開啟| D["發送 SMBv1 Negotiate (0x72)"]
    D --> E["發送 SMB 2/3 Negotiate"]
    E --> F["DNS 主機名稱反查"]
    F --> G["結果表格醒目標示 / 匯出 CSV"]
```

---

## 📖 使用方式與欄位說明

### 支援的輸入格式範例
| 格式類型 | 輸入範例 | 說明 |
| :--- | :--- | :--- |
| CIDR 網段 | `192.168.0.1/24` | 掃描可用主機範圍（`.1` ～ `.254`，共 254 個 IP） |
| 完整 IP 區間 | `192.168.0.10-192.168.0.50` | 掃描 `.10` ～ `.50` |
| 簡寫 IP 區間 | `192.168.0.1-254` | 掃描 `.1` ～ `.254` |
| 單一 IP | `192.168.0.100` | 僅探測單一主機 |

### 結果表格欄位
| 欄位 | 說明 |
| :--- | :--- |
| **IP 位址** | 目標 IPv4 位址 |
| **主機名稱** | Port 445 開啟時透過 DNS 反查取得的主機名稱 |
| **Port 445** | `開啟` / `關閉` / `逾時` / `錯誤` |
| **SMB 1.0** | `開啟`（紅底醒目標示）/ `未開啟`（綠字）/ `未知` / `-` |
| **SMB 2/3** | 支援狀態與最高協商版本（如 `支援 (SMB 3.1.1)`） |
| **回應時間 (ms)** | TCP 445 連線建立耗時 |
| **備註** | 協商選用的 Dialect 或連線狀態說明 |

---

## 🛠️ 建置、測試與打包

需要 **Windows 10/11** 與 **.NET 8.0 SDK**：

```powershell
# 建置方案 (Release)
dotnet build Smb1Scanner.sln -c Release

# 執行自動化測試（含網段解析、封包驗證、模擬 TCP 伺服器與本機迴路測試）
dotnet run --project Smb1Scanner.Tests -c Release --no-build

# 打包為免安裝 .NET Runtime 的獨立單檔 .exe (win-x64)
dotnet publish Smb1Scanner/Smb1Scanner.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish
```

打包完成後執行檔位於 `publish\Smb1Scanner.exe`。

---

## 🗂️ 專案目錄結構

```text
SMB1/
├── docs/
│   └── screenshot.png           # README 介面預覽示意圖
├── Smb1Scanner.sln
├── Smb1Scanner/
│   ├── Assets/
│   │   └── app.ico              # 多解析度應用程式圖示
│   ├── Models/
│   │   └── ScanResult.cs        # 掃描結果資料模型與顯示格式
│   ├── Services/
│   │   ├── CsvExporter.cs       # UTF-8 BOM CSV 匯出
│   │   ├── IpRangeParser.cs     # CIDR / IP 區間解析與本機網段偵測
│   │   ├── SmbProtocolProbe.cs  # SMBv1 & SMB2/3 封包建構與探測
│   │   └── SubnetScanner.cs     # 併發網段掃描與 DNS 反查
│   ├── MainForm.cs              # WinForms 主視窗介面
│   ├── Program.cs               # 程式進入點
│   └── Smb1Scanner.csproj
└── Smb1Scanner.Tests/
    ├── Program.cs               # 單元測試與模擬 TCP 伺服器驗證
    └── Smb1Scanner.Tests.csproj
```

---

## ⚠️ 注意事項

- 本工具僅供系統管理員與資安人員於**經授權之內部網路**進行資安檢測與資產盤點使用，請勿用於未經授權的外部網段掃描。
