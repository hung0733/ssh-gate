# SSH Gate macOS 背景審批插件（Mac mini / Mac）

呢個係原生 SwiftUI 寫成嘅 **macOS 背景常駐審批 App**（`LSUIElement = true`，唔會佔用 Dock 位，只喺右上角 Menu Bar 顯示盾牌圖示），特點：

- **背景常駐＋原生桌面通知**：收到新 SSH 請求時即時彈出 macOS 系統通知＋提示聲；撳通知即刻打開獨立審批視窗。
- **Apple Secure Enclave 硬件簽名**：首次啟動會喺 Mac 嘅 Secure Enclave（或 Keychain）生成不可匯出嘅 ECDSA P-256 CA 私鑰，每次簽發 OpenSSH User Certificate 都必須通過 Touch ID / Apple Watch / 系統密碼驗證。
- **開機自動背景啟動**：支援 `./build-app.sh --install` 自動安裝去 `/Applications/SSHGate.app` 並註冊 `LaunchAgent`。

---

## 喺 Mac mini 一鍵編譯與安裝

確保 Mac mini 已安裝 Xcode Command Line Tools（`xcode-select --install`），然後執行：

```bash
git clone git@github.com:hung0733/ssh-gate.git
cd ssh-gate/macos
swift test
./build-app.sh --install
```

執行後：
1. 會編譯並打包成 `/Applications/SSHGate.app`，自動註冊 `~/Library/LaunchAgents/com.sshgate.macos.plist` 背景常駐執行。
2. 喺右上角 Menu Bar 撳盾牌圖示 → 按右上角齒輪「設定」，填入：
   - **Broker 伺服器網址**：`https://sb.niord.app`（或內網 `http://192.168.1.251:8480`）
   - **審批權杖 (Approver Token)**：同 Android App 共用同一個 `APPROVER_TOKEN`（儲存在 macOS Keychain）。
3. 連線變為綠色「WebSocket 已連線」後，按「**註冊 CA 至 Broker**」。
4. **重要**：註冊完 Mac 嘅 CA 之後，記住喺內部管理網頁（`http://192.168.1.251:8481`）對你嘅 Target Server 再執行一次設定，令每部 Target Server 嘅 `/etc/ssh/sshgate_user_ca.pub` **同時信任 Android 同 Mac mini 兩條 CA**！
