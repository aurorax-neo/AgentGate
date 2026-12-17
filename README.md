# AgentGate

基于 **Rust + GPUI + russh** 构建的跨平台 SSH 安全隔离工作台与零监听端口 `stdio` MCP Server（支持 **macOS / Windows / Linux**）。

AgentGate 专为与 AI Agent（如 Antigravity、Claude Code、Codex、Cursor 等）协同运维远端服务器设计：**真实远端 IP、端口、登录用户名、真实密码/私钥与代理凭据全部经 `AES-256-GCM` 加密保存在本机 `vault.enc`，永不进入 Agent 配置文件、终端命令行或对话上下文**。

---

## 两种隔离接入模式

### 模式一：零监听端口的原生 `stdio` MCP Server（推荐给支持 MCP 的 AI Agent）

通过 `agent-gate mcp`（或 `agent-gate --mcp`）进入无头 `stdio` JSON-RPC 2.0 模式：**全程不在本机 `bind` 任何 TCP/UDP 监听端口**，由 AgentGate 进程内直接经 `russh` + 出站代理 + TOFU 指纹校验连接真实远端主机，支持短空闲连接池加速连续命令与热读取 `vault.enc`。

```text
+-----------------------+      stdin / stdout (JSON-RPC 2.0)      +-----------------------------------+
|  AI Agent / MCP Host  | <=====================================> |      agent-gate mcp (零监听端口)   |
| (仅知晓机器唯一代号)    |  Tools: list_hosts / ssh_exec /        |  - 零本地 TCP/UDP bind             |
|                       |         ssh_upload / ssh_download       |  - 热读取加密仓库 vault.enc         |
|                       |  (全部输出与报错严格脱敏)                 |  - 短空闲出站连接池 + 瞬断退避重试  |
+-----------------------+                                         +-----------------+-----------------+
                                                                                    |
                                                                                    | 纯出站 (直连 / SOCKS5 / HTTP)
                                                                                    | + TOFU 主机公钥强校验写回
                                                                                    v
                                                                  +-----------------------------------+
                                                                  |         真实远端 SSH 服务器         |
                                                                  +-----------------------------------+
```

### 模式二：本地回环 SSH 中转工作台（适配任意标准 SSH 客户端与交互式终端）

```text
+-------------------+        SSH (仅限本机回环)         +-----------------------------------+
|     AI Agent      | ------------------------------> |             AgentGate             |
| (仅知晓代号与本地端口) |   Host: 127.0.0.1:<固定端口>      |  - 校验唯一代号 (codename)         |
|                   |   User: <codename>              |  - 恒定时间校验本地密码 / 专用公钥   |
|                   |   Auth: 24位本地密码 / 专用密钥    |  - 双向桥接 exec/shell/pty/sftp   |
+-------------------+                                 +-----------------+-----------------+
                                                                        |
                                                                        | 直连 / SOCKS5 / HTTP CONNECT
                                                                        | + TOFU 主机公钥指纹强校验
                                                                        v
                                                      +-----------------------------------+
                                                      |         真实远端 SSH 服务器         |
                                                      |  Real IP / Port / User / Secret   |
                                                      |  (AES-256-GCM 加密存储于本机仓库)   |
                                                      +-----------------------------------+
```

---

## 核心安全与稳定性特性

1. **零真实凭据暴露与全量输出脱敏**：
   - 本地 SSH 中转仅允许绑定回环地址（`127.0.0.1` / `::1` / `localhost`），强制校验本地用户名等于唯一 `codename`、禁止 `codename == real_user`，并严格按主机当前 `AgentAuthMode`（临时密码 / 专用密钥）互斥鉴权。
   - 原生 `stdio` MCP 模式全程零监听端口；所有工具输出（`stdout`/`stderr`、UTF-8/Base64 下载及本地落盘文件）与报错信息均经 `sanitize_error`/`sanitize_bytes` 严格脱敏，且 `local_path` 强制拦截凭据金库、`~/.ssh`、云密钥与系统自启动/Shell 启动脚本等敏感目录，绝不泄露 `real_host`、`real_port`、`real_user`、真实密码/私钥或代理凭据。
2. **本机 `AES-256-GCM` 加密仓库、跨进程文件锁与系统凭据库托管**：
   - 真实主机配置通过 256-bit 主密钥（`PBKDF2-HMAC-SHA256` + `AES-256-GCM` 信封封装 `master.key`，macOS 通过 `security -i` stdin 管道托管至 Keychain、Windows 托管至 Credential Manager、Linux 支持 `secret-tool`）加密持久化至 `vault.enc`，并通过跨进程 `vault.lock` 排他锁保证桌面端、MCP 与 CLI 并发读写零丢失更新。
   - 密钥与临时密码缓冲区均通过 `write_volatile` + 编译器屏障在内存中擦除；类 Unix 系统强制目录 `0700`、敏感文件 `0600` 权限，Windows 通过 `icacls` 收紧 ACL。
3. **上游主机密钥 TOFU 强绑定与瞬断自动恢复**：
   - 首次连接自动记录远端 SSH 主机公钥并安全写回 `vault.enc`（桌面中转与 MCP 模式通用）；后续每次连接均采用恒定时间比对校验。
   - 针对网络/代理抖动、TCP/SSH 握手瞬断，中转 `ensure_upstream` 与 MCP 出站建连均同步遵循设置页的 `upstream_retry_profile`（默认最多重试 2 次，退避 `300ms` / `800ms`）；**若遇 TOFU 指纹不匹配或认证凭据错误，立即中止报错，绝不重试**。
4. **独立出站代理与全阶段超时保护**：
   - 每条主机可独立配置 **直连**、**SOCKS5 代理**（支持用户名/密码认证）或 **HTTP CONNECT 隧道代理**（支持 Basic 认证），并阻断代理握手 CRLF / 控制字符注入。
5. **原生 Termius 全量离线同步、OpenSSH 配置导入与分组/批量管理**：
   - 内置纯 Rust Termius 离线仓库解密器（`agent-gate import-termius` 及桌面一键同步）：自动读取本地 Termius LevelDB/IndexedDB 与系统钥匙串 `localKey`，自动解析多级分组、凭据、私钥、代理与 `known_hosts` 指纹，按端点自动去重并以 Termius 为准覆盖同步与清理已删条目。
   - 支持 CLI（`agent-gate import-ssh-config <path>`）及桌面端批量导入标准 `ssh_config`，自动规范化去重 `codename`、规避 `codename == real_user` 与保留名 `agent`，并读取受大小限制的可读 `IdentityFile` 私钥。
   - 桌面工作台支持主机多级分组筛选、批量启停/切换认证模式/移入分组/删除、开机自启动开关及一键输出适配 Antigravity、Claude Code 与 Codex 的 `stdio` MCP 全客户端指引。
6. **三端菜单栏常驻与全操作二次确认**：
   - 启动/停止中转、新建/保存/删除主机、轮换凭证、复制配置均内置模态二次确认弹窗（`Enter` 确认 / `Esc` 取消），顶部状态提示采用零挤压悬浮通知（Toast），主机列表支持拖拽排序并持久化。

---

## 原生 `stdio` MCP Server 使用指南

### 1. 一键生成并接入客户端配置

运行以下命令自动解析当前可执行文件绝对路径并输出配置（或在桌面工作台顶栏点击 **「MCP」** 一键复制 JSON）：

```bash
# 输出标准 JSON（直接写入 Antigravity ~/.gemini/config/mcp_config.json 或 Claude Code .mcp.json）
agent-gate mcp-config

# 输出 Codex ~/.codex/config.toml 片段
agent-gate mcp-config --format codex-toml

# 同时输出 Antigravity / Claude Code / Codex 完整接入指令
agent-gate mcp-config --format all
```

- **Antigravity (`~/.gemini/config/mcp_config.json`) / Claude Code (`.mcp.json` / `~/.claude.json`)**：
  ```json
  {
    "mcpServers": {
      "agent-gate": {
        "command": "/Applications/AgentGate.app/Contents/MacOS/agent-gate",
        "args": ["mcp"]
      }
    }
  }
  ```

- **Codex (`~/.codex/config.toml`)**：
  ```toml
  [mcp_servers.agent-gate]
  command = "/Applications/AgentGate.app/Contents/MacOS/agent-gate"
  args = ["mcp"]
  ```

### 2. 暴露的 MCP Tools

| Tool 名称 | 核心参数 | 功能说明 |
| :--- | :--- | :--- |
| `list_hosts` | 无 | 列出 `vault.enc` 中全部可用机器代号、脱敏分组与备注、代理模式、认证类型及 TOFU 绑定状态（绝不返回真实 IP/端口/账号/密文） |
| `ssh_exec` | `codename`, `command`, `stdin?`, `timeout_secs?` | 经纯出站 SSH 执行非交互命令，返回严格脱敏的 `exit_code`、`stdout`、`stderr` |
| `ssh_upload` | `codename`, `remote_path`, `local_path \| content \| content_base64`, `mode?`, `timeout_secs?` | 通过 SFTP 将本地文件或内联内容上传至远端路径（`local_path` 仅允许白名单目录，默认放行系统临时目录与安全工作目录，可通过 `AGENTGATE_MCP_ALLOWED_DIRS` 显式配置） |
| `ssh_download` | `codename`, `remote_path`, `local_path?`, `encoding?`, `timeout_secs?` | 通过 SFTP 下载远端文件至受白名单沙箱约束的本地路径，或返回脱敏文本 / Base64 内容 |

---

## Termius 原生离线同步与 OpenSSH 配置批量导入

```bash
# 查看本地 Termius IndexedDB 诊断统计（不写入 vault.enc）
agent-gate import-termius --stats

# 预演从本地 Termius 全量去重并同步（不写入 vault.enc）
agent-gate import-termius --dry-run

# 正式以 Termius 为准全量导入、去重与覆盖同步到 vault.enc
agent-gate import-termius

# 预演/正式批量导入标准 ssh_config
agent-gate import-ssh-config ~/Downloads/ssh_config --dry-run
agent-gate import-ssh-config ~/Downloads/ssh_config
```

- **Termius 原生离线同步**：无需导出明文文件，纯 Rust 直接解析本地 Termius IndexedDB（LevelDB + Snappy + V8 + XSalsa20-Poly1305），自动读取多级分组、用户名/密码/私钥/口令、代理与 `known_hosts` 指纹，按端点去重并以 Termius 为准覆盖同步（保留纯手工新增主机）。
- **OpenSSH `ssh_config` 导入**：自动处理 `Host *` 全局默认值、引号路径、`Key=Value` 语法与常见 `ProxyCommand`（SOCKS5 / HTTP CONNECT），跳过通配符条目，自动规范化去重 `codename` 并规避 `codename == real_user` 与保留名 `agent`。
- 也可在桌面工作台直接点击 **「同步 Termius」** 或 **「导入 ssh_config」** 按钮完成一键操作。

---

## 安装包说明

可在 [GitHub Releases](https://github.com/aurorax-neo/AgentGate/releases) 页面获取对应平台的原生安装包：

| 平台 | 架构 | 发布包格式 | 说明 |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`aarch64`) / Intel (`x86_64`) | `.dmg` | 内含签名的 `AgentGate.app`，拖拽至 `Applications` 即可运行 |
| **Windows** | `x86_64-pc-windows-msvc` | `-setup.exe` / `.zip` | NSIS 图形安装程序（自动创建开始菜单与桌面快捷方式）及免安装便携包 |
| **Linux** | `x86_64` / `aarch64` | `.deb` / `.tar.gz` | 标准 Debian/Ubuntu 软件包（含 `.desktop` 与多尺寸图标）及归档包 |

---

## 本机加密存储目录结构

| 平台 | 默认应用数据目录 |
| :--- | :--- |
| **macOS** | `~/Library/Application Support/AgentGate/` |
| **Windows** | `%APPDATA%\AgentGate\` |
| **Linux** | `~/.local/share/AgentGate/` |

可通过环境变量 `AGENTGATE_DATA_DIR` 指定独立隔离的数据目录。目录内文件说明：
- `master.key`：仅在系统凭据库不可用或指定了 `AGENTGATE_DATA_DIR` 时作为本机账户与路径绑定降级存储的 PBKDF2 + AES-256-GCM 信封封装 256-bit 主密钥（`AGTMK02\0`，权限 `0600`；推荐默认启用系统凭据库托管，迁移并回读验证成功后会自动安全擦除磁盘副本）。
- `vault.enc`：`AES-256-GCM` 认证加密的主机与代理配置密文仓库（权限 `0600`）。
- `vault.lock`：跨进程并发读写排他文件锁（权限 `0600`）。
- `agent_keys/<codename>_<short_id>_id_ed25519`：专为对应代号生成的本地 Ed25519 私钥（权限 `0600`）。
- `mcp_audit.log`：无头 MCP 工具调用的脱敏 JSONL 审计日志（权限 `0600`，超 2 MiB 自动轮转）。
- `ui_state.json`：界面深浅色主题、视图偏好、上游重试策略与上次运行态记录（权限 `0600`）。

---

## 本地开发与测试

```bash
# 运行全量单元测试、MCP stdio E2E 集成测试与零监听端口断言
cargo test

# 运行 Clippy 静态检查
cargo clippy --all-targets

# 编译并启动桌面端工作台
cargo run --release
```

## 许可证

[MIT License](LICENSE)
