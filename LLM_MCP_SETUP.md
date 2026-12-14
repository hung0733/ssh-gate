# LLM 安裝與接駁 SSH Gate MCP Server 指引

呢份指引係專為 **LLM / Coding Agent** 編寫，適用於任何 Linux / macOS 機器（唔依賴任何寫死本機路徑或預先安裝 Go 編譯器）。你可以直接從 Broker 下載預編譯嘅 `sshgate-mcp` 執行檔，完成 MCP 接駁。

> ⚠️ **安全原則（必須遵守）**：
> - 所有 SSH 連線都必須經過人類管理員喺 Android 手機以指紋／面容簽發臨時憑證，**絕對唔可以嘗試繞過或窺探任何私有金鑰**。
> - 本文件不含真實 Token；請向管理員索取 `LLM_TOKEN`。

---

## 1. 自動下載並安裝 `sshgate-mcp`

支援 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`：

```bash
BROKER_URL="https://sb.niord.app"   # 若喺內網亦可用 http://192.168.1.251:8480
LLM_TOKEN="<向管理員索取 LLM_TOKEN>"

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

mkdir -p "$HOME/.local/bin"
curl -fsSL -H "Authorization: Bearer ${LLM_TOKEN}" \
  "${BROKER_URL}/api/v1/downloads/sshgate-mcp-${OS}-${ARCH}" \
  -o "$HOME/.local/bin/sshgate-mcp"
chmod +x "$HOME/.local/bin/sshgate-mcp"
```

---

## 2. 寫入 MCP Client 設定

將 `$HOME/.local/bin/sshgate-mcp` 展開成實際絕對路徑（例如透過 `echo "$HOME/.local/bin/sshgate-mcp"`），寫入你嘅 MCP Client 設定檔（例如 `mcp_config.json`、`.mcp.json` 或 `~/.claude.json`）：

```json
{
  "mcpServers": {
    "ssh-gate": {
      "command": "<展開後的 $HOME/.local/bin/sshgate-mcp 絕對路徑>",
      "args": ["--broker", "https://sb.niord.app"],
      "env": {
        "SSHGATE_LLM_TOKEN": "<向管理員索取 LLM_TOKEN>"
      }
    }
  }
}
```

---

## 3. 驗證 MCP Server（Smoke Test）

用以下指令透過 stdio JSON-RPC 測試 `initialize`、`tools/list` 同 `sshgate_list_targets`（呢步唔會觸發手機通知）：

```bash
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sshgate_list_targets","arguments":{}}}\n' \
  | SSHGATE_LLM_TOKEN="<向管理員索取 LLM_TOKEN>" "$HOME/.local/bin/sshgate-mcp" --broker "https://sb.niord.app"
```

預期會見到 3 行 JSON 回應，最後一行列出所有可用嘅 `server_id`。

---

## 4. 正確使用方式

1. **先查詢可用目標**：呼叫 `sshgate_list_targets` 確認正確嘅 `server_id`。
2. **執行指令**：呼叫 `sshgate_exec`，必須提供：
   - `server_id`：目標伺服器 ID
   - `command`：要執行嘅 shell 指令（建議合併成單一指令，減少批核次數）
   - `reason`：清楚簡潔嘅原因（會直接顯示喺管理員手機通知同審批畫面）
   - `ttl_seconds`：建議設為 `300`（5 分鐘）
3. **等候批核**：`sshgate_exec` 會觸發管理員手機 FCM 推播並阻塞等候，批核通過後會自動完成 SSH 執行並回傳 `stdout`、`stderr` 同 `exit_code`。
