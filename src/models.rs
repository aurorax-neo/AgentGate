use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

static NEXT_AUDIT_LOG_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn next_audit_log_seq() -> u64 {
    NEXT_AUDIT_LOG_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// 远端真实机器认证方式（仅加密保存在本机，永不暴露给 Agent）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RealAuthConfig {
    Password {
        password: String,
    },
    PrivateKey {
        private_key_pem: String,
        passphrase: Option<String>,
        /// 同主机同时配置私钥与密码时，公钥认证被远端拒绝后自动回退的密码（仅存加密仓库，永不暴露给 Agent）
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fallback_password: Option<String>,
    },
}

impl RealAuthConfig {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Password { .. } => "真实密码认证",
            Self::PrivateKey {
                fallback_password: Some(p),
                ..
            } if !p.is_empty() => "真实私钥认证 (含密码回退)",
            Self::PrivateKey { .. } => "真实私钥认证",
        }
    }
}

impl Drop for RealAuthConfig {
    fn drop(&mut self) {
        match self {
            Self::Password { password } => {
                crate::storage::zeroize_string(password);
            }
            Self::PrivateKey {
                private_key_pem,
                passphrase,
                fallback_password,
            } => {
                crate::storage::zeroize_string(private_key_pem);
                if let Some(p) = passphrase.as_mut() {
                    crate::storage::zeroize_string(p);
                }
                if let Some(fp) = fallback_password.as_mut() {
                    crate::storage::zeroize_string(fp);
                }
            }
        }
    }
}

/// 出站代理配置（用于连接真实远端 SSH）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProxyConfig {
    #[default]
    None,
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
}

/// 格式化主机与端口展示：IPv6 地址自动加方括号 `[host]:port`，避免 `::1:54321` 歧义
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{}]:{}", trimmed, port)
    } else {
        format!("{}:{}", trimmed, port)
    }
}

impl ProxyConfig {
    /// 仅限本机桌面 UI 主机卡片展示的代理标识（IPv6 自动加方括号）
    pub fn badge_text(&self) -> String {
        match self {
            Self::None => "直连".to_string(),
            Self::Socks5 { host, port, .. } => format!("SOCKS5 {}", format_host_port(host, *port)),
            Self::HttpConnect { host, port, .. } => {
                format!("HTTP {}", format_host_port(host, *port))
            }
        }
    }

    /// 零拓扑泄露的脱敏代理标识（用于 CLI 导入摘要、审计日志等可能暴露给 AI Agent 的输出）
    pub fn redacted_badge_text(&self) -> &'static str {
        match self {
            Self::None => "直连",
            Self::Socks5 { .. } => "SOCKS5 代理",
            Self::HttpConnect { .. } => "HTTP CONNECT 代理",
        }
    }

    pub fn mode_label(&self) -> &'static str {
        match self {
            Self::None => "直连 (无代理)",
            Self::Socks5 { .. } => "SOCKS5 代理",
            Self::HttpConnect { .. } => "HTTP CONNECT 代理",
        }
    }
}

impl Drop for ProxyConfig {
    fn drop(&mut self) {
        match self {
            Self::None => {}
            Self::Socks5 {
                username, password, ..
            }
            | Self::HttpConnect {
                username, password, ..
            } => {
                if let Some(u) = username.as_mut() {
                    crate::storage::zeroize_string(u);
                }
                if let Some(p) = password.as_mut() {
                    crate::storage::zeroize_string(p);
                }
            }
        }
    }
}

/// 暴露给本地 AI Agent 的认证方式
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentAuthMode {
    /// 每次启动或轮换时生成高熵临时密码
    #[default]
    EphemeralPassword,
    /// 使用本机专为此代号生成的独立 Ed25519 密钥对
    DedicatedKey,
}

impl AgentAuthMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::EphemeralPassword => "本地固定密码",
            Self::DedicatedKey => "专用本地密钥 (Ed25519)",
        }
    }
}

/// 单条 SSH 中转主机配置（持久化在加密仓库 vault.enc 中）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayHost {
    pub id: Uuid,
    /// 机器唯一代号（供 AI Agent 与人类共同识别，同时作为本地 SSH 登录用户名）
    pub codename: String,
    /// 本机可见备注（不进入 Agent 提示词）
    pub label: String,
    /// 分组路径（可选，支持层级如 `Prod/Web`，空串表示未分组）
    #[serde(default)]
    pub group: String,
    /// 本机 SSH 中转监听地址（默认 127.0.0.1，可在新建/编辑弹窗中自定义）
    #[serde(default = "RelayHost::default_local_bind_host")]
    pub local_bind_host: String,
    /// 本机 SSH 中转监听固定端口（新建时自动分配未占用端口并持久化，除手动修改外保持不变）
    #[serde(default)]
    pub local_port: u16,
    /// 暴露给 Agent 的本地固定密码（新建时生成并持久化，除手动修改或点击轮换外保持不变）
    #[serde(default)]
    pub agent_password: String,
    /// 真实远端主机地址（IP 或域名，不进 Agent）
    pub real_host: String,
    /// 真实远端 SSH 端口
    pub real_port: u16,
    /// 真实远端登录用户名
    pub real_user: String,
    /// 真实远端认证信息
    pub real_auth: RealAuthConfig,
    /// 代理设置
    pub proxy: ProxyConfig,
    /// 对 Agent 暴露的本地认证方式
    pub agent_auth_mode: AgentAuthMode,
    /// 本机为此条目生成的专用 Ed25519 私钥（OpenSSH PEM 格式）
    pub dedicated_key_openssh_pem: Option<String>,
    /// 远端真实 SSH 主机公钥（OpenSSH 格式，首次连接 TOFU 绑定或手动固定，防中间人攻击）
    #[serde(default)]
    pub pinned_host_key_openssh: Option<String>,
    /// 若来自 Termius 离线同步，记录其 Termius 实体键以便后续按 Termius 为准精准覆盖更新
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub termius_host_id: Option<String>,
    /// 创建时间与更新时间
    pub created_at: String,
    pub updated_at: String,
}

impl Drop for RelayHost {
    fn drop(&mut self) {
        crate::storage::zeroize_string(&mut self.agent_password);
        if let Some(pem) = self.dedicated_key_openssh_pem.as_mut() {
            crate::storage::zeroize_string(pem);
        }
    }
}

impl RelayHost {
    pub fn default_local_bind_host() -> String {
        "127.0.0.1".to_string()
    }

    /// 规范化主机分组路径（去除首尾空白与多余正/反斜杠，如 `" /Prod // Web\\Edge/ "` -> `"Prod/Web/Edge"`）
    pub fn normalize_group(raw: &str) -> String {
        raw.split(['/', '\\'])
            .map(str::trim)
            .filter(|seg| !seg.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    }

    /// 强制校验并规范化本机监听地址：仅允许回环地址（`127.0.0.0/8`、`::1` 或 `localhost`），
    /// 拒绝 `0.0.0.0`、`::`、局域网/公网 IP，确保中转端口永不暴露到局域网或公网（修复 [HIGH-02]）
    pub fn validate_loopback_bind_host(bind_host: &str) -> Result<String, String> {
        let trimmed = bind_host.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("localhost") {
            return Ok("127.0.0.1".to_string());
        }
        let normalized = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        match normalized.parse::<std::net::IpAddr>() {
            Ok(ip) if ip.is_loopback() => Ok(ip.to_string()),
            Ok(ip) => Err(format!(
                "安全策略拒绝绑定非回环地址 `{}`：本机监听仅允许 127.0.0.1、::1 或 localhost，禁止暴露到局域网或公网",
                ip
            )),
            Err(_) => Err(format!(
                "本机监听地址 `{}` 格式无效：仅允许填写回环地址（127.0.0.1、::1 或 localhost）",
                trimmed
            )),
        }
    }

    /// 探测并返回一个本机当前未占用的随机端口
    pub fn allocate_free_local_port(bind_host: &str) -> u16 {
        let host = Self::validate_loopback_bind_host(bind_host)
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        if let Ok(listener) = std::net::TcpListener::bind((host.as_str(), 0))
            && let Ok(addr) = listener.local_addr()
        {
            return addr.port();
        }
        let mut rng = rand::rng();
        rng.random_range(20000..60000)
    }

    /// 批量分配本地监听端口：探测 OS 真实空闲端口并避开 `used_ports`，杜绝 65535 饱和碰撞
    pub fn allocate_unique_local_port(
        bind_host: &str,
        used_ports: &std::collections::HashSet<(String, u16)>,
    ) -> u16 {
        let host = Self::validate_loopback_bind_host(bind_host)
            .unwrap_or_else(|_| "127.0.0.1".to_string());
        for _ in 0..32 {
            let candidate = Self::allocate_free_local_port(&host);
            if candidate > 0 && !used_ports.contains(&(host.clone(), candidate)) {
                return candidate;
            }
        }
        let mut rng = rand::rng();
        let start = rng.random_range(20000u16..=60000u16);
        for offset in 0..=40000u16 {
            let candidate = 20000 + ((start - 20000).wrapping_add(offset) % 40001);
            if !used_ports.contains(&(host.clone(), candidate))
                && std::net::TcpListener::bind((host.as_str(), candidate)).is_ok()
            {
                return candidate;
            }
        }
        for candidate in 20000u16..=60000u16 {
            if !used_ports.contains(&(host.clone(), candidate)) {
                return candidate;
            }
        }
        Self::allocate_free_local_port(&host)
    }

    pub fn new_template(existing_count: usize) -> Self {
        let now = Self::now_str();
        let local_bind_host = Self::default_local_bind_host();
        let local_port = Self::allocate_free_local_port(&local_bind_host);
        Self {
            id: Uuid::new_v4(),
            codename: Self::generate_codename(existing_count),
            label: String::new(),
            group: String::new(),
            local_bind_host,
            local_port,
            agent_password: Self::generate_ephemeral_password(),
            real_host: "127.0.0.1".to_string(),
            real_port: 22,
            real_user: "root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: String::new(),
            },
            proxy: ProxyConfig::None,
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// 对真实主机地址进行脱敏显示，防止界面截屏或旁观泄露
    pub fn masked_real_endpoint(&self) -> String {
        let host = self.real_host.trim();
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let masked_host = if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => {
                    let oct = v4.octets();
                    format!("***.***.{}.{}", oct[2], oct[3])
                }
                std::net::IpAddr::V6(v6) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        let oct = v4.octets();
                        format!("[***::***.***.{}.{}]", oct[2], oct[3])
                    } else {
                        let segs = v6.segments();
                        format!("[***:{:x}]", segs[7])
                    }
                }
            }
        } else {
            let parts: Vec<&str> = host.split('.').filter(|p| !p.is_empty()).collect();
            if parts.len() >= 2 {
                let tld = parts[parts.len() - 1];
                if tld.len() <= 12 && tld.chars().all(|c| c.is_ascii_alphanumeric()) {
                    format!("***.{}", tld)
                } else {
                    "***".to_string()
                }
            } else if host.chars().count() > 4 {
                let tail: String = host
                    .chars()
                    .rev()
                    .take(3)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                format!("***{}", tail)
            } else {
                "***".to_string()
            }
        };
        format!(
            "{}@{}:{}",
            mask_user(&self.real_user),
            masked_host,
            self.real_port
        )
    }

    /// 生成易读且便于 AI 区分的默认代号
    pub fn generate_codename(existing_count: usize) -> String {
        const ADJECTIVES: &[&str] = &[
            "amber", "cobalt", "crimson", "emerald", "frost", "granite", "jade", "lunar",
            "nova", "onyx", "quartz", "silver", "solar", "titan", "velvet", "zenith",
        ];
        const NOUNS: &[&str] = &[
            "anchor", "beacon", "canyon", "citadel", "forge", "harbor", "matrix", "nexus",
            "orbit", "prism", "relay", "sentry", "summit", "tower", "vault", "vertex",
        ];
        let mut rng = rand::rng();
        let adj = ADJECTIVES[rng.random_range(0..ADJECTIVES.len())];
        let noun = NOUNS[rng.random_range(0..NOUNS.len())];
        let suffix = (existing_count + 1) % 100;
        format!("{}-{}-{:02}", adj, noun, suffix)
    }

    /// 生成 24 位高熵临时密码（仅包含无歧义字母与数字，避免 shell 转义问题）
    pub fn generate_ephemeral_password() -> String {
        const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let mut rng = rand::rng();
        let mut out = String::with_capacity(24);
        for i in 0..24 {
            if i > 0 && i % 6 == 0 {
                out.push('-');
            }
            let idx = rng.random_range(0..CHARSET.len());
            out.push(CHARSET[idx] as char);
        }
        out
    }

    pub fn now_str() -> String {
        Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
    }
}

fn mask_user(user: &str) -> String {
    let trimmed = user.trim();
    let char_count = trimmed.chars().count();
    if char_count == 0 {
        "***".to_string()
    } else if char_count <= 2 {
        let first = trimmed.chars().next().unwrap_or('*');
        format!("{}*", first)
    } else {
        let prefix: String = trimmed.chars().take(2).collect();
        format!("{}***", prefix)
    }
}

/// 单条中转服务的运行状态
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RelayStatus {
    #[default]
    Stopped,
    Starting,
    Running {
        local_port: u16,
        active_sessions: usize,
    },
    Error(String),
}

impl RelayStatus {
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    pub fn local_port(&self) -> Option<u16> {
        match self {
            Self::Running { local_port, .. } => Some(*local_port),
            _ => None,
        }
    }

    pub fn active_sessions(&self) -> usize {
        match self {
            Self::Running {
                active_sessions, ..
            } => *active_sessions,
            _ => 0,
        }
    }
}

/// 审计与连接日志条目（严格脱敏，不包含真实远端 IP 或真实密码）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayAuditLog {
    #[serde(default)]
    pub seq: u64,
    pub timestamp: String,
    pub codename: String,
    pub event: String,
    pub detail: String,
    pub is_error: bool,
}

/// 单条中转主机在内存中的实时运行态
#[derive(Debug, Clone, Default)]
pub struct RelayRuntimeState {
    pub status: RelayStatus,
    pub current_temp_password: Option<String>,
    pub dedicated_key_path: Option<String>,
    pub dedicated_pubkey_openssh: Option<String>,
    pub total_connections: u64,
    pub logs: Vec<RelayAuditLog>,
}

impl RelayRuntimeState {
    pub fn rotate_or_clear_temp_password(&mut self, next: Option<String>) {
        if let Some(mut old) = self.current_temp_password.take() {
            // 使用 write_volatile 逐字节覆写旧临时密码内存，防止编译器死代码消除 (DSE) 优化（修复 [MED-01]）
            unsafe {
                for byte in old.as_bytes_mut().iter_mut() {
                    std::ptr::write_volatile(byte, 0);
                }
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
        self.current_temp_password = next;
    }

    pub fn push_log(&mut self, codename: &str, event: impl Into<String>, detail: impl Into<String>, is_error: bool) {
        let entry = RelayAuditLog {
            seq: NEXT_AUDIT_LOG_SEQ.fetch_add(1, Ordering::Relaxed),
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            codename: codename.to_string(),
            event: event.into(),
            detail: detail.into(),
            is_error,
        };
        self.logs.insert(0, entry);
        if self.logs.len() > 80 {
            self.logs.truncate(80);
        }
    }
}

/// 复制给 Agent 的配置格式
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFormat {
    /// 完整 Agent 提示词卡片（含代号、127.0.0.1、端口、账号、临时密码/专用密钥路径、SSH 命令）
    AgentPromptCard,
    /// 纯 SSH 命令行
    SshCommandOnly,
}

impl CopyFormat {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AgentPromptCard => "复制 Agent 提示词配置",
            Self::SshCommandOnly => "复制纯 SSH 命令",
        }
    }
}

/// 全局所有操作二次确认动作定义
#[derive(Debug, Clone)]
pub enum PendingAction {
    StartRelay {
        id: Uuid,
        codename: String,
    },
    StopRelay {
        id: Uuid,
        codename: String,
        local_port: u16,
    },
    StopAllRelays {
        running_count: usize,
    },
    SaveHost {
        host: Box<RelayHost>,
        is_new: bool,
    },
    DeleteHost {
        id: Uuid,
        codename: String,
    },
    RotateCredentials {
        id: Uuid,
        codename: String,
        mode: AgentAuthMode,
    },
    ToggleAgentAuthMode {
        id: Uuid,
        codename: String,
        target_mode: AgentAuthMode,
    },
    CopyAgentConfig {
        id: Uuid,
        codename: String,
        format: CopyFormat,
    },
    CopyMcpConfig,
    ClearAllTofuKeys {
        pinned_count: usize,
    },
    BatchStartRelays {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
    },
    BatchStopRelays {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
    },
    BatchDeleteHosts {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
    },
    BatchSetAuthMode {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
        target_mode: AgentAuthMode,
    },
    BatchRotatePasswords {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
    },
    BatchClearTofuKeys {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
        pinned_count: usize,
    },
    BatchSetGroup {
        ids: Vec<Uuid>,
        codenames: Vec<String>,
        group: String,
    },
    ClearAuditLogs {
        log_count: usize,
    },
}

fn format_batch_codenames(codenames: &[String]) -> String {
    if codenames.is_empty() {
        return "0 台主机".to_string();
    }
    if codenames.len() <= 3 {
        format!("共 {} 台 ({})", codenames.len(), codenames.join("、"))
    } else {
        format!(
            "共 {} 台 ({} 等)",
            codenames.len(),
            codenames[..3].join("、")
        )
    }
}

impl PendingAction {
    pub fn title(&self) -> &'static str {
        match self {
            Self::StartRelay { .. } => "确认开启本地 SSH 中转服务",
            Self::StopRelay { .. } => "确认停止本地 SSH 中转服务",
            Self::StopAllRelays { .. } => "确认停止全部运行中的中转服务",
            Self::SaveHost { is_new: true, .. } => "确认新建 SSH 中转主机",
            Self::SaveHost { is_new: false, .. } => "确认保存主机与代理配置修改",
            Self::DeleteHost { .. } => "确认删除 SSH 中转主机",
            Self::RotateCredentials { .. } => "确认重置本地 Agent 专用凭证",
            Self::ToggleAgentAuthMode { .. } => "确认切换 Agent 认证方式",
            Self::CopyAgentConfig { .. } => "确认复制本地中转配置发给 Agent",
            Self::CopyMcpConfig => "确认复制零端口 stdio MCP 全部客户端指引",
            Self::ClearAllTofuKeys { .. } => "确认清除全部已绑定的 TOFU 主机指纹",
            Self::BatchStartRelays { .. } => "确认批量启动本地 SSH 中转服务",
            Self::BatchStopRelays { .. } => "确认批量停止本地 SSH 中转服务",
            Self::BatchDeleteHosts { .. } => "确认批量删除 SSH 中转主机",
            Self::BatchSetAuthMode { .. } => "确认批量切换 Agent 认证方式",
            Self::BatchRotatePasswords { .. } => "确认批量重置本地连接密码",
            Self::BatchClearTofuKeys { .. } => "确认批量清除已绑定的 TOFU 主机指纹",
            Self::BatchSetGroup { .. } => "确认批量设置主机分组",
            Self::ClearAuditLogs { .. } => "确认清空审计日志视图",
        }
    }

    pub fn codename(&self) -> String {
        match self {
            Self::StartRelay { codename, .. }
            | Self::StopRelay { codename, .. }
            | Self::DeleteHost { codename, .. }
            | Self::RotateCredentials { codename, .. }
            | Self::ToggleAgentAuthMode { codename, .. }
            | Self::CopyAgentConfig { codename, .. } => codename.clone(),
            Self::SaveHost { host, .. } => host.codename.clone(),
            Self::StopAllRelays { running_count } => format!("全部运行节点 ({} 条)", running_count),
            Self::CopyMcpConfig => "全局 stdio MCP 服务 (agent-gate mcp)".to_string(),
            Self::ClearAllTofuKeys { pinned_count } => {
                format!("已绑定主机公钥 ({} 台)", pinned_count)
            }
            Self::BatchStartRelays { codenames, .. }
            | Self::BatchStopRelays { codenames, .. }
            | Self::BatchDeleteHosts { codenames, .. }
            | Self::BatchSetAuthMode { codenames, .. }
            | Self::BatchRotatePasswords { codenames, .. }
            | Self::BatchClearTofuKeys { codenames, .. }
            | Self::BatchSetGroup { codenames, .. } => format_batch_codenames(codenames),
            Self::ClearAuditLogs { log_count } => format!("审计日志 ({} 条)", log_count),
        }
    }

    pub fn description(&self) -> String {
        match self {
            Self::StartRelay { codename, .. } => format!(
                "将按代号 [{}] 已保存的本机监听地址与固定端口启动 SSH 中转服务。真实主机地址与真实密码不会暴露。",
                codename
            ),
            Self::StopRelay {
                codename,
                local_port,
                ..
            } => format!(
                "将立即关闭代号 [{}] 在端口 {} 上的本地监听并断开当前活跃会话（已保存的本机端口与密码保持不变）。",
                codename, local_port
            ),
            Self::StopAllRelays { running_count } => format!(
                "将立即关闭当前全部 {} 条正在运行的本地 SSH 中转监听（各主机已保存的端口与密码保持不变）。",
                running_count
            ),
            Self::SaveHost { host, is_new } => {
                let action_word = if *is_new { "新增" } else { "更新" };
                format!(
                    "将{}代号为 [{}] 的主机配置（本机监听：{}，代理：{}，Agent 认证：{}），并使用 AES-256-GCM 加密写入本机安全仓库。",
                    action_word,
                    host.codename,
                    format_host_port(&host.local_bind_host, host.local_port),
                    host.proxy.badge_text(),
                    host.agent_auth_mode.label()
                )
            }
            Self::DeleteHost { codename, .. } => format!(
                "将从本机加密仓库永久删除代号 [{}] 的配置及专用密钥文件；若该条目正在运行将先停止其中转服务。",
                codename
            ),
            Self::RotateCredentials { codename, mode, .. } => match mode {
                AgentAuthMode::EphemeralPassword => format!(
                    "将为代号 [{}] 重新生成 24 位本地固定密码，旧密码将立即失效。",
                    codename
                ),
                AgentAuthMode::DedicatedKey => format!(
                    "将为代号 [{}] 重新生成本机专用 Ed25519 密钥对并覆盖旧密钥文件，旧私钥将立即无法登录。",
                    codename
                ),
            },
            Self::ToggleAgentAuthMode {
                codename,
                target_mode,
                ..
            } => format!(
                "将代号 [{}] 对 Agent 暴露的认证模式切换为「{}」并立即生效。",
                codename,
                target_mode.label()
            ),
            Self::CopyAgentConfig {
                codename, format, ..
            } => format!(
                "将复制代号 [{}] 的「{}」到系统剪贴板。复制内容仅含 127.0.0.1、本地随机端口与本地凭证，绝不包含真实地址与真实密码。",
                codename,
                format.label()
            ),
            Self::CopyMcpConfig => "将复制包含 Antigravity (~/.gemini/config/mcp_config.json)、Claude Code 与 Codex 的零监听端口 stdio MCP 全部客户端接入指引到剪贴板（不包含任何真实服务器地址或凭据）。".to_string(),
            Self::ClearAllTofuKeys { pinned_count } => format!(
                "将清除全部 {} 台主机在本地加密仓库中记录的远端 SSH 主机公钥指纹。下次连接对应主机时将重新执行首次信任绑定（TOFU），请在确认远端重装系统或更换 HostKey 后再执行。",
                pinned_count
            ),
            Self::BatchStartRelays { ids, .. } => format!(
                "将为所选 {} 台主机按各自已保存的固定端口与本地凭据批量启动本地 SSH 中转服务（已在运行或启动中的节点将自动跳过）。",
                ids.len()
            ),
            Self::BatchStopRelays { ids, .. } => format!(
                "将立即关闭所选 {} 台主机中正在运行的本地 SSH 中转监听并断开当前活跃会话（各主机已保存的端口与密码保持不变）。",
                ids.len()
            ),
            Self::BatchDeleteHosts { ids, .. } => format!(
                "将从本机加密仓库永久删除所选 {} 台主机配置及其专用密钥文件；运行中的中转服务会先自动停止，此操作不可撤销。",
                ids.len()
            ),
            Self::BatchSetAuthMode {
                ids, target_mode, ..
            } => format!(
                "将把所选 {} 台主机对 Agent 暴露的认证方式统一切换为「{}」，并同步热更新运行中的中转服务。",
                ids.len(),
                target_mode.label()
            ),
            Self::BatchRotatePasswords { ids, .. } => format!(
                "将为所选 {} 台主机全部重新生成 24 位本地固定密码并热更新运行中的中转服务，旧本地密码将立即失效。",
                ids.len()
            ),
            Self::BatchClearTofuKeys { pinned_count, .. } => format!(
                "将清除所选主机中已绑定的 {} 台远端 SSH 主机公钥指纹。下次连接对应主机时将重新执行首次信任绑定（TOFU）。",
                pinned_count
            ),
            Self::BatchSetGroup { ids, group, .. } => {
                let normalized = RelayHost::normalize_group(group);
                if normalized.is_empty() {
                    format!("将清除所选 {} 台主机的分组标记（移入「未分组」）。", ids.len())
                } else {
                    format!(
                        "将把所选 {} 台主机统一移入分组「{}」并写入加密仓库。",
                        ids.len(),
                        normalized
                    )
                }
            }
            Self::ClearAuditLogs { log_count } => format!(
                "将清空当前界面中展示的 {} 条本地中转与 MCP 审计日志（不影响正在运行的中转服务与磁盘归档日志文件）。",
                log_count
            ),
        }
    }

    pub fn confirm_button_label(&self) -> &'static str {
        match self {
            Self::DeleteHost { .. } => "删除",
            Self::BatchDeleteHosts { .. } => "批量删除",
            Self::ClearAllTofuKeys { .. } | Self::BatchClearTofuKeys { .. } => "清除指纹",
            Self::StopRelay { .. } | Self::StopAllRelays { .. } => "停止",
            Self::BatchStopRelays { .. } => "批量停止",
            Self::StartRelay { .. } => "启动",
            Self::BatchStartRelays { .. } => "批量启动",
            Self::BatchSetAuthMode { .. } => "批量切换",
            Self::BatchRotatePasswords { .. } => "批量重置",
            Self::BatchSetGroup { .. } => "应用分组",
            Self::ClearAuditLogs { .. } => "清空日志",
            Self::CopyAgentConfig { .. } | Self::CopyMcpConfig => "复制",
            _ => "确认",
        }
    }

    pub fn is_destructive(&self) -> bool {
        matches!(
            self,
            Self::DeleteHost { .. }
                | Self::StopRelay { .. }
                | Self::StopAllRelays { .. }
                | Self::ClearAllTofuKeys { .. }
                | Self::BatchStopRelays { .. }
                | Self::BatchDeleteHosts { .. }
                | Self::BatchRotatePasswords { .. }
                | Self::BatchClearTofuKeys { .. }
                | Self::ClearAuditLogs { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_codename_generation_and_real_endpoint_masking() {
        let c1 = RelayHost::generate_codename(0);
        let c2 = RelayHost::generate_codename(1);
        assert!(c1.ends_with("-01"));
        assert!(c2.ends_with("-02"));

        let mut host = RelayHost::new_template(0);
        host.real_host = "10.96.1.108".to_string();
        host.real_port = 2222;
        host.real_user = "root".to_string();
        let masked = host.masked_real_endpoint();
        assert_eq!(masked, "ro***@***.***.1.108:2222");
        assert!(!masked.contains("10.96"));
        assert!(!masked.contains("root"));

        host.real_host = "ssh.internal.example.com".to_string();
        let masked_domain = host.masked_real_endpoint();
        assert_eq!(masked_domain, "ro***@***.com:2222");
        assert!(!masked_domain.contains("internal"));
        assert!(!masked_domain.contains("example"));

        host.real_host = "secretcorp.com".to_string();
        let masked_two_label = host.masked_real_endpoint();
        assert_eq!(masked_two_label, "ro***@***.com:2222");
        assert!(!masked_two_label.contains("secretcorp"));

        host.real_host = "2001:db8:abcd::42".to_string();
        let masked_v6 = host.masked_real_endpoint();
        assert_eq!(masked_v6, "ro***@[***:42]:2222");
        assert!(!masked_v6.contains("2001"));
        assert!(!masked_v6.contains("abcd"));

        host.real_host = "[::ffff:10.96.1.108]".to_string();
        let masked_v4_mapped = host.masked_real_endpoint();
        assert_eq!(masked_v4_mapped, "ro***@[***::***.***.1.108]:2222");
        assert!(!masked_v4_mapped.contains("10.96"));
    }

    #[test]
    fn test_ephemeral_password_entropy_and_format() {
        let p1 = RelayHost::generate_ephemeral_password();
        let p2 = RelayHost::generate_ephemeral_password();
        assert_ne!(p1, p2);
        // 24 位字符 + 3 个分隔连字符 = 27 字符
        assert_eq!(p1.len(), 27);
        assert_eq!(p1.chars().filter(|&c| c == '-').count(), 3);
    }

    #[test]
    fn test_all_pending_actions_confirmation_metadata() {
        let id = Uuid::new_v4();
        let host = Box::new(RelayHost::new_template(2));
        let actions = vec![
            PendingAction::StartRelay {
                id,
                codename: "amber-falcon-03".to_string(),
            },
            PendingAction::StopRelay {
                id,
                codename: "amber-falcon-03".to_string(),
                local_port: 51234,
            },
            PendingAction::StopAllRelays { running_count: 3 },
            PendingAction::SaveHost {
                host: host.clone(),
                is_new: true,
            },
            PendingAction::DeleteHost {
                id,
                codename: "amber-falcon-03".to_string(),
            },
            PendingAction::RotateCredentials {
                id,
                codename: "amber-falcon-03".to_string(),
                mode: AgentAuthMode::EphemeralPassword,
            },
            PendingAction::ToggleAgentAuthMode {
                id,
                codename: "amber-falcon-03".to_string(),
                target_mode: AgentAuthMode::DedicatedKey,
            },
            PendingAction::CopyAgentConfig {
                id,
                codename: "amber-falcon-03".to_string(),
                format: CopyFormat::AgentPromptCard,
            },
            PendingAction::CopyMcpConfig,
            PendingAction::ClearAllTofuKeys { pinned_count: 2 },
            PendingAction::BatchStartRelays {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
            },
            PendingAction::BatchStopRelays {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
            },
            PendingAction::BatchDeleteHosts {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
            },
            PendingAction::BatchSetAuthMode {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
                target_mode: AgentAuthMode::DedicatedKey,
            },
            PendingAction::BatchRotatePasswords {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
            },
            PendingAction::BatchClearTofuKeys {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
                pinned_count: 1,
            },
            PendingAction::BatchSetGroup {
                ids: vec![id],
                codenames: vec!["amber-falcon-03".to_string()],
                group: "Prod/Web".to_string(),
            },
            PendingAction::ClearAuditLogs { log_count: 15 },
        ];

        for act in actions {
            assert!(!act.title().is_empty());
            assert!(!act.codename().is_empty());
            assert!(!act.description().is_empty());
            assert!(!act.confirm_button_label().is_empty());
        }
    }

    #[test]
    fn test_validate_loopback_bind_host_rejects_non_loopback() {
        assert_eq!(
            RelayHost::validate_loopback_bind_host("127.0.0.1").unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            RelayHost::validate_loopback_bind_host("127.0.0.2").unwrap(),
            "127.0.0.2"
        );
        assert_eq!(
            RelayHost::validate_loopback_bind_host("::1").unwrap(),
            "::1"
        );
        assert_eq!(
            RelayHost::validate_loopback_bind_host("[::1]").unwrap(),
            "::1"
        );
        assert_eq!(
            RelayHost::validate_loopback_bind_host("localhost").unwrap(),
            "127.0.0.1"
        );

        assert!(RelayHost::validate_loopback_bind_host("0.0.0.0").is_err());
        assert!(RelayHost::validate_loopback_bind_host("::").is_err());
        assert!(RelayHost::validate_loopback_bind_host("192.168.1.10").is_err());
        assert!(RelayHost::validate_loopback_bind_host("10.96.1.108").is_err());
        assert!(RelayHost::validate_loopback_bind_host("8.8.8.8").is_err());
        assert!(RelayHost::validate_loopback_bind_host("bad host").is_err());
    }

    #[test]
    fn test_normalize_group_and_legacy_json_compat() {
        assert_eq!(
            RelayHost::normalize_group("  /Prod / Web\\Edge/  "),
            "Prod/Web/Edge"
        );
        assert_eq!(RelayHost::normalize_group("/// \\ "), "");
        assert_eq!(RelayHost::normalize_group("AI/GPU"), "AI/GPU");

        // 老版本 vault.enc 条目不含 group / termius_host_id 字段时必须向前兼容反序列化
        let mut template = RelayHost::new_template(0);
        template.codename = "legacy-node-01".to_string();
        template.group = "ShouldBeRemoved".to_string();
        template.termius_host_id = Some("old-termius-id".to_string());
        let mut legacy_json = serde_json::to_value(&template).expect("serialize template");
        let obj = legacy_json.as_object_mut().expect("json object");
        obj.remove("group");
        obj.remove("termius_host_id");
        let parsed: RelayHost =
            serde_json::from_value(legacy_json).expect("legacy RelayHost JSON must deserialize");
        assert_eq!(parsed.codename, "legacy-node-01");
        assert_eq!(parsed.group, "");
        assert!(parsed.termius_host_id.is_none());
    }

    #[test]
    fn test_masked_real_endpoint_and_mask_user_multibyte_utf8_safe() {
        let mut host = RelayHost::new_template(0);
        host.real_host = "生产内网数据库节点".to_string();
        host.real_port = 2222;
        host.real_user = "运维".to_string();
        assert_eq!(host.masked_real_endpoint(), "运*@***库节点:2222");

        host.real_user = "管理员账号".to_string();
        host.real_host = "节".to_string();
        assert_eq!(host.masked_real_endpoint(), "管理***@***:2222");

        // 验证 allocate_unique_local_port 在 65535 已占用时不会产生端口冲突
        let mut used = std::collections::HashSet::new();
        used.insert(("127.0.0.1".to_string(), 65535));
        let p1 = RelayHost::allocate_unique_local_port("127.0.0.1", &used);
        assert_ne!(p1, 65535);
        used.insert(("127.0.0.1".to_string(), p1));
        let p2 = RelayHost::allocate_unique_local_port("127.0.0.1", &used);
        assert_ne!(p2, p1);
        assert_ne!(p2, 65535);
    }

    #[test]
    fn test_format_host_port_and_proxy_redacted_badge() {
        assert_eq!(format_host_port("127.0.0.1", 2222), "127.0.0.1:2222");
        assert_eq!(format_host_port("::1", 2222), "[::1]:2222");
        assert_eq!(format_host_port("[::1]", 2222), "[::1]:2222");
        assert_eq!(
            format_host_port("2001:db8::1", 22),
            "[2001:db8::1]:22"
        );

        let socks = ProxyConfig::Socks5 {
            host: "2001:db8::99".to_string(),
            port: 1080,
            username: Some("proxyuser".to_string()),
            password: Some("proxypass".to_string()),
        };
        assert_eq!(socks.badge_text(), "SOCKS5 [2001:db8::99]:1080");
        assert_eq!(socks.redacted_badge_text(), "SOCKS5 代理");
        assert!(!socks.redacted_badge_text().contains("2001"));
        assert!(!socks.redacted_badge_text().contains("1080"));
        assert!(!socks.redacted_badge_text().contains("proxyuser"));

        let http = ProxyConfig::HttpConnect {
            host: "10.88.99.7".to_string(),
            port: 8080,
            username: None,
            password: None,
        };
        assert_eq!(http.badge_text(), "HTTP 10.88.99.7:8080");
        assert_eq!(http.redacted_badge_text(), "HTTP CONNECT 代理");
        assert_eq!(ProxyConfig::None.redacted_badge_text(), "直连");
    }
}
