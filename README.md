# SSH Gate — 零信任臨時 SSH 憑證審批系統

`ssh-gate` 係一套專為 LLM／AI Agent 設計嘅臨時 SSH 存取審批系統。成套系統以「**零信任郵差（Untrusted Broker）**」為核心原則：**Docker Broker 只負責轉發請求同驗證憑證，完全唔持有任何 CA 私鑰或長期 SSH 憑證**；簽發權限鎖死喺你部 Android 手機嘅硬件安全晶片（StrongBox / Android Keystore）入面，每次批核必須通過生物認證（指紋／面容），所以即使成個 Docker container 或 Docker host 被攻破，外力都**無法 override** 批核流程。

---

## 系統架構

1. **Docker Broker（`broker/`）**：
   - Go 單一靜態執行檔，跑喺唯讀、`cap_drop: [ALL]` 嘅 Distroless 容器內。
   - **LLM 端 API**：接收一次性 Public Key、目標 `server_id`、原因與 TTL，長輪詢等候批核結果。
   - **推播喚醒＋WebSocket 審批**：收到新請求時透過 `ntfy` / Telegram / Webhook 推播通知手機，點擊通知（`sshgate://request/<id>`）即刻打開 Android App 並連入 `/api/v1/ws` 接收待審請求。
   - **密碼學驗證**：App 傳回簽好嘅 OpenSSH User Certificate 後，Broker 會用 `golang.org/x/crypto/ssh` 嚴格核對 CA 簽名、Principal（`llm@<server_id>`）、Subject Key 同有效期限。
   - **一次性 Push SSH 自動設定（`POST /api/v1/targets/setup`）**：Admin 輸入一次性密碼或臨時 key，Broker 即場 SSH 入去 Target Server 寫入 `/etc/ssh/sshgate_user_ca.pub`、`/etc/ssh/auth_principals/<user>` 同 `sshd_config`，用 `sshd -t` 檢查並自動備份回滾，**完成後即時清除記憶體入面嘅密碼，絕不落地儲存**。
2. **Android 審批 App（`android/`）**：
   - 原生 Kotlin + Jetpack Compose + Material 3。
   - 首次開啟會喺 **Android Keystore / StrongBox** 生成一條不可匯出嘅 **ECDSA P-256 CA 私鑰**，每次簽發必須經 `BiometricPrompt` 解鎖。
   - 簽發 OpenSSH v01 User Certificate 時，強制用 UI 顯示嘅 `server_id` 構造 `llm@<server_id>` principal，並鎖死 `permit-pty`（禁用 port / agent / X11 forwarding）。
3. **LLM Client CLI（`broker/cmd/sshgate-client`）**：
   - 即場喺記憶體／臨時目錄生成一次性 Ed25519 Keypair → 向 Broker 申請憑證 → 等你手機批核 → 自動執行 `ssh` 連線 → 離開時自動刪除臨時私鑰。

---

## 快速開始

### 1. 啟動 Docker Broker

```bash
cd ssh-gate
cp .env.example .env
# 請編輯 .env，填入 3 條隨機 Token（可用 openssl rand -hex 32 生成）同 ntfy/Telegram 設定
mkdir -p data
docker compose up -d --build
```

### 2. 編譯並安裝 Android App

可以直接用專屬嘅 Android SDK Docker 容器編譯 APK（本機唔使裝 Android Studio 或 JDK）：

```bash
cd android
./build-apk.sh
```

編譯完成後會輸出 `android/app/build/outputs/apk/debug/app-debug.apk`（如要編譯 Release 版可用 `./build-apk.sh assembleRelease`），再用 `adb install` 或傳到手機安裝。

安裝後：

1. 打開 App，按右上角「設定」，填入 Broker 網址（建議用 Tailscale IP，例如 `http://100.x.x.x:8080`）同 `.env` 入面嘅 `APPROVER_TOKEN`。
2. 連線狀態變為「WebSocket 已連線」後，按「**註冊 CA 至 Broker**」，將手機嘅硬件 CA 公鑰註冊到 Broker。

### 3. 一站式自動設定 Target Server

編譯 `sshgate-client` CLI（或直接呼叫 `/api/v1/targets/setup`）：

```bash
cd broker
go build -o sshgate-client ./cmd/sshgate-client

export SSHGATE_BROKER_URL="http://127.0.0.1:8080"
export SSHGATE_ADMIN_TOKEN="<你嘅 ADMIN_TOKEN>"
export SSHGATE_SETUP_PASSWORD="<目標機一次性 SSH 密碼>"

./sshgate-client setup-target \
  --server prod-1 \
  --host 10.0.0.5 \
  --ssh-user root \
  --target-user ubuntu \
  --auth password \
  --tofu
```

> 亦可以用 `GET /api/v1/targets/prod-1/bootstrap.sh` 檢視自動生成嘅安裝腳本。

### 4. LLM 申請臨時 SSH 連線

```bash
export SSHGATE_BROKER_URL="http://127.0.0.1:8080"
export SSHGATE_LLM_TOKEN="<你嘅 LLM_TOKEN>"

./sshgate-client request \
  --server prod-1 \
  --reason "檢查 nginx error log" \
  --ttl 300 \
  --exec "tail -n 50 /var/log/nginx/error.log"
```

你部手機會收到推播（如設定咗 `ntfy`），撳入去打開 App，確認目標伺服器同原因後按「**批准（生物驗證簽發）**」，指紋驗證一過，CLI 就會自動拎到 5 分鐘有效嘅 OpenSSH Certificate 連入目標伺服器。

---

### 5. macOS 背景審批插件（Mac mini / Mac）

`macos/` 目錄提供原生 SwiftUI 背景常駐 Menu Bar App（支援原生桌面通知＋Apple Secure Enclave / Touch ID 簽發）。詳細編譯與開機自啟安裝步驟請參閱 [macos/README.md](macos/README.md)。

---

### 6. MCP Server 設定（接駁 LLM / AI Client）

`sshgate-mcp` 已經編譯安裝到 `/home/hung0733/.local/bin/sshgate-mcp`，提供兩個 MCP tools：
- `sshgate_list_targets`：列出可用目標伺服器
- `sshgate_exec`：申請臨時憑證並喺目標伺服器執行指令（會觸發手機 FCM 推播＋生物驗證簽發）

喺你嘅 MCP client 設定檔（例如 `mcp_config.json`）加入：

```json
{
  "mcpServers": {
    "ssh-gate": {
      "command": "/home/hung0733/.local/bin/sshgate-mcp",
      "args": [
        "--broker", "http://192.168.1.251:8480",
        "--env-file", "/home/hung0733/misc_task/ssh-gate/.env"
      ]
    }
  }
}
```
