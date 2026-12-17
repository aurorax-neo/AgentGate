use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use russh::keys::ssh_key::{Algorithm, Certificate, EcdsaCurve, HashAlg, PrivateKey, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::server::{
    Auth, Msg as ServerMsg, PublicKeyOffer, Response as KbdResponse, Session as ServerSession,
    VerifiedPublicKey,
};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf,
    Disconnect, MethodKind, MethodSet, Preferred, Pty, Sig, SshId, client, server,
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::time::timeout;
use uuid::Uuid;

use crate::models::{AgentAuthMode, ProxyConfig, RealAuthConfig, RelayHost};
use crate::proxy::connect_via_proxy;

const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// 上游瞬断自动退避重试间隔（毫秒）：默认最多重试 2 次（共 3 次尝试）
pub const UPSTREAM_RETRY_BACKOFFS_MS: &[u64] = &[300, 800];

/// 上游瞬断重试策略档位（可在设置页实时调整，TOFU 与认证错误始终绝不重试）
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamRetryProfile {
    /// 关闭重试（仅尝试 1 次）
    Off,
    /// 标准退避重试（最多 2 次：300ms / 800ms）
    #[default]
    Standard,
    /// 增强退避重试（最多 3 次：300ms / 800ms / 1500ms）
    Aggressive,
}

impl UpstreamRetryProfile {
    pub fn backoffs(self) -> Vec<Duration> {
        match self {
            Self::Off => Vec::new(),
            Self::Standard => vec![Duration::from_millis(300), Duration::from_millis(800)],
            Self::Aggressive => vec![
                Duration::from_millis(300),
                Duration::from_millis(800),
                Duration::from_millis(1500),
            ],
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Off => "关闭重试 (0 次)",
            Self::Standard => "标准 (2 次 · 300ms / 800ms)",
            Self::Aggressive => "增强 (3 次 · 300ms / 800ms / 1500ms)",
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Standard => 1,
            Self::Aggressive => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Off,
            2 => Self::Aggressive,
            _ => Self::Standard,
        }
    }
}

static RUNTIME_RETRY_PROFILE: AtomicU8 = AtomicU8::new(1);

pub fn set_runtime_retry_profile(profile: UpstreamRetryProfile) {
    RUNTIME_RETRY_PROFILE.store(profile.to_u8(), Ordering::Relaxed);
}

pub fn runtime_retry_profile() -> UpstreamRetryProfile {
    UpstreamRetryProfile::from_u8(RUNTIME_RETRY_PROFILE.load(Ordering::Relaxed))
}

pub fn default_upstream_retry_backoffs() -> Vec<Duration> {
    UPSTREAM_RETRY_BACKOFFS_MS
        .iter()
        .copied()
        .map(Duration::from_millis)
        .collect()
}

/// 上游出站建连分类错误：用于严格区分瞬态网络抖动与安全红线错误
#[derive(Debug, thiserror::Error)]
pub enum UpstreamConnectError {
    /// 安全红线：TOFU 主机公钥指纹不匹配，严禁重试
    #[error("{0}")]
    HostKeyMismatch(String),
    /// 安全红线：真实远端认证凭据被拒绝、本地私钥解析失败或代理认证失败，严禁重试
    #[error("{0}")]
    AuthFailed(String),
    /// 参数或代理地址非法，不可重试
    #[error("{0}")]
    InvalidConfig(String),
    /// 瞬态网络/代理抖动或 TCP/SSH 握手超时，允许有限次退避重试
    #[error("{0}")]
    Transient(String),
}

impl UpstreamConnectError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transient(_))
    }
}

/// 全局后台 Tokio 运行时，供 GPUI 前台线程非阻塞调度 SSH 服务与代理任务
pub fn global_tokio_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("agentgate-ssh-worker")
            .build()
            .expect("初始化 AgentGate Tokio 运行时失败")
    })
}

/// 中转服务向 UI 推送的实时状态与审计事件
#[derive(Debug, Clone)]
pub enum RelayEvent {
    Started {
        host_id: Uuid,
        instance_id: Uuid,
        codename: String,
        local_port: u16,
    },
    Stopped {
        host_id: Uuid,
        instance_id: Uuid,
        codename: String,
        local_port: u16,
    },
    SessionsChanged {
        host_id: Uuid,
        active_sessions: usize,
        total_connections: u64,
    },
    HostKeyPinned {
        host_id: Uuid,
        codename: String,
        pubkey_openssh: String,
    },
    AuditLog {
        host_id: Uuid,
        codename: String,
        event: String,
        detail: String,
        is_error: bool,
    },
    Error {
        host_id: Uuid,
        instance_id: Uuid,
        codename: String,
        local_port: u16,
        message: String,
    },
}

/// 支持运行时热轮换的 Agent 本地认证凭证
#[derive(Debug, Clone)]
pub struct LiveCredentials {
    pub mode: AgentAuthMode,
    pub temp_password: Option<String>,
    pub dedicated_pubkey: Option<PublicKey>,
}

impl Drop for LiveCredentials {
    fn drop(&mut self) {
        if let Some(pwd) = self.temp_password.as_mut() {
            crate::storage::zeroize_string(pwd);
        }
    }
}

/// 单条本地中转允许的最大并发本地 SSH 会话数
const MAX_CONCURRENT_RELAY_SESSIONS: usize = 64;
/// 本地回环连接认证前宽限期（类似 OpenSSH LoginGraceTime，防止空闲 TCP 连接长期占满并发槽位，修复 [HIGH-02]）
const DEFAULT_LOCAL_LOGIN_GRACE_TIME: Duration = Duration::from_secs(15);
/// 单条未认证本地连接允许的最大失败认证次数（超出后立即断开释放并发槽位，修复 [HIGH-02]）
const MAX_LOCAL_AUTH_ATTEMPTS: u32 = 6;

/// 单条运行中中转实例的控制句柄
pub struct RunningRelayControl {
    pub instance_id: Uuid,
    pub local_port: u16,
    pub live_host: Arc<RwLock<RelayHost>>,
    pub live_creds: Arc<RwLock<LiveCredentials>>,
    shutdown_tx: watch::Sender<bool>,
}

impl RunningRelayControl {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub fn update_credentials(&self, creds: LiveCredentials) {
        if let Ok(mut guard) = self.live_creds.write() {
            *guard = creds;
        }
    }

    pub fn update_host(&self, host: RelayHost) {
        if let Ok(mut guard) = self.live_host.write() {
            *guard = host;
        }
    }
}

/// 启动单条主机的本地 SSH 中转服务（自动分配唯一运行实例 ID）
pub async fn start_host_relay(
    host: RelayHost,
    initial_creds: LiveCredentials,
    event_tx: mpsc::UnboundedSender<RelayEvent>,
) -> Result<RunningRelayControl> {
    start_host_relay_with_id(host, initial_creds, Uuid::new_v4(), event_tx).await
}

/// 启动单条主机的本地 SSH 中转服务（指定实例 ID 以隔离固定端口停止/重启事件，强制仅允许绑定本机回环地址）
pub async fn start_host_relay_with_id(
    host: RelayHost,
    initial_creds: LiveCredentials,
    instance_id: Uuid,
    event_tx: mpsc::UnboundedSender<RelayEvent>,
) -> Result<RunningRelayControl> {
    start_host_relay_with_id_and_seed(host, initial_creds, instance_id, None, event_tx).await
}

/// 启动单条主机的本地 SSH 中转服务，可选传入由 256-bit 金库主密钥 HMAC 派生的 Ed25519 HostKey 种子（修复 [LOW-02]）
pub async fn start_host_relay_with_id_and_seed(
    host: RelayHost,
    initial_creds: LiveCredentials,
    instance_id: Uuid,
    host_key_seed: Option<[u8; 32]>,
    event_tx: mpsc::UnboundedSender<RelayEvent>,
) -> Result<RunningRelayControl> {
    start_host_relay_internal(
        host,
        initial_creds,
        instance_id,
        host_key_seed,
        DEFAULT_LOCAL_LOGIN_GRACE_TIME,
        event_tx,
    )
    .await
}

async fn start_host_relay_internal(
    host: RelayHost,
    initial_creds: LiveCredentials,
    instance_id: Uuid,
    host_key_seed: Option<[u8; 32]>,
    login_grace_time: Duration,
    event_tx: mpsc::UnboundedSender<RelayEvent>,
) -> Result<RunningRelayControl> {
    let bind_host = RelayHost::validate_loopback_bind_host(&host.local_bind_host)
        .map_err(|e| anyhow!("{}", e))?;
    let listener = {
        let max_attempts = if host.local_port > 0 { 12usize } else { 1usize };
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            match TcpListener::bind((bind_host.as_str(), host.local_port)).await {
                Ok(l) => break l,
                Err(e) if e.kind() == ErrorKind::AddrInUse && attempt < max_attempts => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("绑定本机 {}:{} 端口失败", bind_host, host.local_port)
                    });
                }
            }
        }
    };
    let local_port = listener
        .local_addr()
        .context("读取本地监听端口失败")?
        .port();

    // 使用由金库主密钥 HMAC-SHA256 派生的秘密种子构建稳定本地 Ed25519 主机密钥；
    // 无主密钥上下文（如独立单测）时随机生成，绝不仅凭明文可见的 `host.id` 派生私钥（修复 [LOW-02]）
    let host_key = if let Some(mut seed) = host_key_seed {
        let ed_keypair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
        crate::storage::zeroize_slice(&mut seed);
        PrivateKey::from(ed_keypair)
    } else {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .context("生成本地中转临时 Ed25519 主机密钥失败")?
    };

    let mut server_cfg = server::Config {
        server_id: SshId::Standard(Cow::Borrowed("SSH-2.0-AgentGate_LocalRelay")),
        methods: MethodSet::from(
            &[
                MethodKind::Password,
                MethodKind::KeyboardInteractive,
                MethodKind::PublicKey,
            ][..],
        ),
        auth_rejection_time: Duration::from_millis(80),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        inactivity_timeout: Some(Duration::from_secs(1800)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 6,
        nodelay: true,
        ..Default::default()
    };
    server_cfg.preferred = Preferred::default();
    let server_cfg = Arc::new(server_cfg);

    let live_host = Arc::new(RwLock::new(host.clone()));
    let live_host_for_loop = live_host.clone();
    let live_creds = Arc::new(RwLock::new(initial_creds));
    let live_creds_for_loop = live_creds.clone();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let active_sessions = Arc::new(AtomicUsize::new(0));
    let total_connections = Arc::new(AtomicU64::new(0));
    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RELAY_SESSIONS));

    let host_id = host.id;
    let codename = host.codename.clone();
    let _ = event_tx.send(RelayEvent::Started {
        host_id,
        instance_id,
        codename: codename.clone(),
        local_port,
    });
    let listen_display = crate::models::format_host_port(&bind_host, local_port);
    let _ = event_tx.send(RelayEvent::AuditLog {
        host_id,
        codename: codename.clone(),
        event: "本地监听已启动".to_string(),
        detail: format!(
            "绑定 {} (代理: {})",
            listen_display,
            host.proxy.redacted_badge_text()
        ),
        is_error: false,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((socket, peer_addr)) => {
                            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                let cur_codename = live_host_for_loop
                                    .read()
                                    .map(|h| h.codename.clone())
                                    .unwrap_or_else(|_| codename.clone());
                                let _ = event_tx.send(RelayEvent::AuditLog {
                                    host_id,
                                    codename: cur_codename,
                                    event: "本地并发限流拒绝".to_string(),
                                    detail: format!(
                                        "来自 {} 的连接超过最大并发上限 ({})",
                                        peer_addr, MAX_CONCURRENT_RELAY_SESSIONS
                                    ),
                                    is_error: true,
                                });
                                drop(socket);
                                continue;
                            };
                            let _ = socket.set_nodelay(true);
                            let cfg = server_cfg.clone();
                            let host_lock = live_host_for_loop.clone();
                            let creds_clone = live_creds_for_loop.clone();
                            let tx = event_tx.clone();
                            let active_counter = active_sessions.clone();
                            let total_counter = total_connections.clone();
                            let mut client_shutdown = shutdown_rx.clone();

                            tokio::spawn(async move {
                                let _permit = permit;
                                let (auth_done_tx, auth_done_rx) = oneshot::channel::<()>();
                                let handler = LocalSshHandler::new(
                                    host_lock.clone(),
                                    creds_clone,
                                    peer_addr,
                                    tx.clone(),
                                    active_counter.clone(),
                                    total_counter.clone(),
                                    auth_done_tx,
                                );
                                let session_fut = server::run_stream(cfg, socket, handler);
                                let login_grace_fut = async move {
                                    tokio::select! {
                                        _ = auth_done_rx => std::future::pending::<()>().await,
                                        _ = tokio::time::sleep(login_grace_time) => {}
                                    }
                                };
                                tokio::select! {
                                    _ = client_shutdown.changed() => {}
                                    _ = login_grace_fut => {
                                        if let Ok(h) = host_lock.read() {
                                            let _ = tx.send(RelayEvent::AuditLog {
                                                host_id: h.id,
                                                codename: h.codename.clone(),
                                                event: "认证握手超时断开".to_string(),
                                                detail: format!(
                                                    "来自 {} 的本地连接在认证宽限期内未完成 SSH 认证，已主动断开释放并发槽位",
                                                    peer_addr
                                                ),
                                                is_error: true,
                                            });
                                        }
                                    }
                                    res = session_fut => {
                                        if let Err(err) = res
                                            && let Ok(h) = host_lock.read()
                                        {
                                            let _ = tx.send(RelayEvent::AuditLog {
                                                host_id: h.id,
                                                codename: h.codename.clone(),
                                                event: "会话断开".to_string(),
                                                detail: format!("本地连接结束 ({})", sanitize_error(&err.to_string(), &h)),
                                                is_error: false,
                                            });
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            let cur_codename = live_host_for_loop
                                .read()
                                .map(|h| h.codename.clone())
                                .unwrap_or_else(|_| codename.clone());
                            let _ = event_tx.send(RelayEvent::Error {
                                host_id,
                                instance_id,
                                codename: cur_codename,
                                local_port,
                                message: format!("本地端口接收连接异常: {}", e),
                            });
                            break;
                        }
                    }
                }
            }
        }

        let final_codename = live_host_for_loop
            .read()
            .map(|h| h.codename.clone())
            .unwrap_or(codename);
        let _ = event_tx.send(RelayEvent::Stopped {
            host_id,
            instance_id,
            codename: final_codename.clone(),
            local_port,
        });
        let _ = event_tx.send(RelayEvent::AuditLog {
            host_id,
            codename: final_codename,
            event: "本地监听已停止".to_string(),
            detail: format!("已释放 {}", listen_display),
            is_error: false,
        });
    });

    Ok(RunningRelayControl {
        instance_id,
        local_port,
        live_host,
        live_creds,
        shutdown_tx,
    })
}

/// 上游 SSH 客户端处理器（连接真实远端 SSH 主机）
pub(crate) struct UpstreamClientHandler {
    live_host: Option<Arc<RwLock<RelayHost>>>,
    event_tx: Option<mpsc::UnboundedSender<RelayEvent>>,
    host_key_mismatch: Arc<AtomicBool>,
}

/// 规范化用户粘贴或仓库存储的 SSH 私钥 PEM 文本：
/// 自动修复单行无换行粘贴（如 `-----BEGIN OPENSSH PRIVATE KEY-----XXX-----END OPENSSH PRIVATE KEY-----`）、
/// `\r\n` / 转义 `\n`、首尾引号、拖拽漏选连字符及非标准 Base64 折行宽度（OpenSSH 70 列 / RFC7468 64 列）
pub fn normalize_private_key_pem(raw: &str) -> String {
    normalize_private_key_pem_with_width(raw, None)
}

fn normalize_private_key_pem_with_width(raw: &str, custom_width: Option<usize>) -> String {
    let mut s = raw
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .to_string();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = s[1..s.len() - 1].trim().to_string();
    }
    s = s.replace("\r\n", "\n").replace('\r', "\n");
    if s.contains("BEGIN ") && (s.contains("\\n") || s.contains("\\r\\n")) {
        s = s.replace("\\r\\n", "\n").replace("\\n", "\n");
    }

    let mut search_offset = 0usize;
    while let Some(rel_begin) = s[search_offset..].find("BEGIN ") {
        let begin_kw_idx = search_offset + rel_begin;
        if !s[..begin_kw_idx].ends_with('-') {
            search_offset = begin_kw_idx + "BEGIN ".len();
            continue;
        }
        let label_start = begin_kw_idx + "BEGIN ".len();
        let after_begin = &s[label_start..];
        let Some(label_end_rel) = after_begin.find('-') else {
            break;
        };
        let label = after_begin[..label_end_rel].trim();
        if label.is_empty()
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ' ')
        {
            search_offset = label_start + label_end_rel + 1;
            continue;
        }
        let dashes_after_begin = after_begin[label_end_rel..]
            .chars()
            .take_while(|&c| c == '-')
            .count();
        if dashes_after_begin == 0 {
            search_offset = label_start + label_end_rel + 1;
            continue;
        }
        let body_start = label_start + label_end_rel + dashes_after_begin;
        let end_marker = format!("END {}", label);
        let Some(end_kw_rel) = s[body_start..].find(&end_marker) else {
            break;
        };
        let end_kw_idx = body_start + end_kw_rel;
        let dashes_before_end = s[body_start..end_kw_idx]
            .chars()
            .rev()
            .take_while(|&c| c == '-')
            .count();
        if dashes_before_end == 0 {
            search_offset = end_kw_idx + end_marker.len();
            continue;
        }
        let body_end = end_kw_idx - dashes_before_end;
        let raw_body = &s[body_start..body_end];

        let wrap_width = custom_width.unwrap_or_else(|| {
            if label.contains("OPENSSH") { 70 } else { 64 }
        });

        let mut rfc1421_headers = Vec::new();
        let mut b64_buf = String::with_capacity(raw_body.len());
        if raw_body.contains(':') && raw_body.contains('\n') {
            for line in raw_body.lines() {
                let t = line.trim();
                if t.contains(':') {
                    rfc1421_headers.push(t.to_string());
                } else {
                    b64_buf.extend(t.chars().filter(|c| !c.is_whitespace()));
                }
            }
        } else {
            b64_buf.extend(raw_body.chars().filter(|c| !c.is_whitespace()));
        }

        if b64_buf.is_empty() {
            break;
        }

        let header = format!("-----BEGIN {}-----", label);
        let footer = format!("-----END {}-----", label);
        let mut out = String::with_capacity(header.len() + footer.len() + b64_buf.len() + 64);
        out.push_str(&header);
        out.push('\n');
        if !rfc1421_headers.is_empty() {
            for h in &rfc1421_headers {
                out.push_str(h);
                out.push('\n');
            }
            out.push('\n');
        }
        let chars: Vec<char> = b64_buf.chars().collect();
        for chunk in chars.chunks(wrap_width) {
            for &ch in chunk {
                out.push(ch);
            }
            out.push('\n');
        }
        out.push_str(&footer);
        out.push('\n');
        return out;
    }

    s
}

/// 解析并校验真实远端 SSH 私钥（支持单行/多行 OpenSSH、PKCS#1、SEC1、PKCS#8 私钥及口令诊断）
pub fn decode_upstream_private_key(
    raw_pem: &str,
    passphrase: Option<&str>,
) -> Result<PrivateKey> {
    let pass_clean = passphrase
        .map(|p| p.trim_matches(['\r', '\n']))
        .filter(|p| !p.is_empty());

    struct ZeroizingStrings(Vec<String>);
    impl Drop for ZeroizingStrings {
        fn drop(&mut self) {
            for s in &mut self.0 {
                crate::storage::zeroize_string(s);
            }
        }
    }

    let raw_trimmed = raw_pem
        .trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let primary = normalize_private_key_pem(raw_pem);
    let alt_64 = normalize_private_key_pem_with_width(raw_pem, Some(64));
    let alt_70 = normalize_private_key_pem_with_width(raw_pem, Some(70));

    let mut candidates = ZeroizingStrings(Vec::with_capacity(4));
    for mut cand in [primary, raw_trimmed.clone(), alt_64, alt_70] {
        if !cand.is_empty() && !candidates.0.contains(&cand) {
            candidates.0.push(cand);
        } else {
            crate::storage::zeroize_string(&mut cand);
        }
    }
    let raw_trimmed_guard = ZeroizingStrings(vec![raw_trimmed]);

    let mut last_err_msg = String::from("Could not read key");
    for cand in &candidates.0 {
        if cand.contains("BEGIN OPENSSH PRIVATE KEY")
            && let Ok(pk) = PrivateKey::from_openssh(cand)
        {
            if !pk.is_encrypted() {
                return Ok(pk);
            }
            let Some(pw) = pass_clean else {
                return Err(anyhow!(
                    "该 OpenSSH 私钥受加密口令保护，请填写「真实私钥解密口令」"
                ));
            };
            return pk
                .decrypt(pw)
                .map_err(|_| anyhow!("OpenSSH 私钥解密失败，请核对「真实私钥解密口令」是否正确"));
        }

        match decode_secret_key(cand, pass_clean) {
            Ok(pk) => return Ok(pk),
            Err(e) => {
                if pass_clean.is_some()
                    && let Ok(pk) = decode_secret_key(cand, None)
                {
                    return Ok(pk);
                }
                last_err_msg = e.to_string();
            }
        }
    }

    let t = raw_trimmed_guard.0[0].trim();
    if t.starts_with("ssh-")
        || t.starts_with("ecdsa-sha2-")
        || t.starts_with("sk-ssh-")
        || t.starts_with("sk-ecdsa-")
    {
        return Err(anyhow!(
            "检测到输入为 SSH 公钥 (.pub)，请粘贴对应的私钥 PEM 全文（以 -----BEGIN ... PRIVATE KEY----- 开头）"
        ));
    }
    if t.starts_with("PuTTY-User-Key-File") {
        return Err(anyhow!(
            "暂不支持 PuTTY (.ppk) 格式私钥，请先通过 puttygen 或 ssh-keygen 转换为 OpenSSH / PEM 私钥"
        ));
    }
    if !t.contains("BEGIN ")
        && (t.starts_with("~/")
            || t.starts_with('/')
            || t.contains("\\.ssh\\")
            || t.ends_with(".pem")
            || t.ends_with("id_rsa")
            || t.ends_with("id_ed25519"))
    {
        return Err(anyhow!(
            "检测到输入为文件路径而非私钥内容，请打开该私钥文件并粘贴完整 PEM 文本"
        ));
    }
    if t.contains("ENCRYPTED") {
        if pass_clean.is_none() {
            return Err(anyhow!(
                "该私钥受加密口令保护，请填写「真实私钥解密口令」"
            ));
        }
        return Err(anyhow!(
            "加密私钥解密失败，请检查「真实私钥解密口令」是否正确 ({})",
            last_err_msg
        ));
    }

    Err(anyhow!(
        "私钥内容不完整或 Base64 已损坏，请粘贴完整的 -----BEGIN ... PRIVATE KEY----- 至 -----END ... PRIVATE KEY----- 文本 ({})",
        last_err_msg
    ))
}

/// 上游出站建连默认支持的主机公钥算法顺序
const DEFAULT_UPSTREAM_HOST_KEY_ALGS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    Algorithm::Rsa { hash: None },
];

/// 判断指定主机公钥算法是否在上游 SSH 客户端可协商支持范围内
pub(crate) fn is_supported_upstream_host_key_alg(alg: &Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256 | EcdsaCurve::NistP384 | EcdsaCurve::NistP521
            }
            | Algorithm::Rsa { .. }
    )
}

/// 将任意合法的 OpenSSH 主机公钥字符串（含带尾注释、多余空白、单段裸 Base64 wire blob、带主机名前缀的 known_hosts 行或 OpenSSH 主机证书）
/// 严格解析并规范化为无注释的裸主机公钥 `<algo> <base64>` 形式；无法解析则返回 `None`（修复 [LOW-02]）。
pub(crate) fn normalize_openssh_host_key(raw: &str) -> Option<(PublicKey, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut pk = if let Ok(k) = PublicKey::from_openssh(trimmed) {
        k
    } else if let Ok(cert) = Certificate::from_openssh(trimmed) {
        PublicKey::new(cert.public_key().clone(), "")
    } else if !trimmed.chars().any(char::is_whitespace) {
        // 兼容仅存单段 SSH wire Base64 blob 的历史/第三方记录
        let wire = data_encoding::BASE64.decode(trimmed.as_bytes()).ok()?;
        PublicKey::from_bytes(&wire).ok()?
    } else {
        // 兼容意外携带 hostname 前缀的 known_hosts 行（如 `[1.2.3.4]:2222 ecdsa-sha2-nistp256 AAAA...`）
        let mut parts = trimmed.split_whitespace();
        let _first = parts.next()?;
        let rest_algo = parts.next()?;
        let rest_b64 = parts.next()?;
        let candidate = format!("{} {}", rest_algo, rest_b64);
        if let Ok(k) = PublicKey::from_openssh(&candidate) {
            k
        } else if let Ok(cert) = Certificate::from_openssh(&candidate) {
            PublicKey::new(cert.public_key().clone(), "")
        } else {
            return None;
        }
    };

    // 剥离尾注释，确保规范化输出严格为 `<algo> <base64>`
    pk.set_comment("");
    let canonical = pk.to_openssh().ok()?;
    Some((pk, canonical))
}

/// 若已绑定合法 TOFU 公钥，则将其对应的主机密钥算法置顶，避免默认优先协商 ssh-ed25519
/// 导致与已绑定的 ecdsa-sha2-nistp256 / ssh-rsa 发生假性不匹配。
fn preferred_host_key_algorithms_for_pinned(pinned: Option<&str>) -> Cow<'static, [Algorithm]> {
    let Some((pk, _)) = pinned.and_then(normalize_openssh_host_key) else {
        return Cow::Borrowed(DEFAULT_UPSTREAM_HOST_KEY_ALGS);
    };
    let alg = pk.algorithm();
    if !is_supported_upstream_host_key_alg(&alg) {
        return Cow::Borrowed(DEFAULT_UPSTREAM_HOST_KEY_ALGS);
    }

    let mut order: Vec<Algorithm> = Vec::with_capacity(DEFAULT_UPSTREAM_HOST_KEY_ALGS.len() + 3);
    match alg {
        Algorithm::Rsa { .. } => {
            // RFC 8332: RSA 主机密钥优先协商 rsa-sha2-512 / rsa-sha2-256，兼容仅支持 ssh-rsa 的老旧设备
            order.push(Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            });
            order.push(Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            });
            order.push(Algorithm::Rsa { hash: None });
        }
        other => {
            order.push(other);
        }
    }
    for fallback in DEFAULT_UPSTREAM_HOST_KEY_ALGS {
        if !order.contains(fallback) {
            order.push(fallback.clone());
        }
    }
    Cow::Owned(order)
}

const MAX_KBD_INTERACTIVE_PROMPTS: usize = 8;

/// 使用真实密码执行上游 SSH 认证（先尝试 `password`，被拒时自动回退 PAM `keyboard-interactive`）
async fn authenticate_upstream_with_password(
    handle: &mut client::Handle<UpstreamClientHandler>,
    host: &RelayHost,
    password: &str,
    started: Instant,
) -> std::result::Result<(bool, String), UpstreamConnectError> {
    let mut pwd_clean = password.trim_matches(['\r', '\n']).to_string();
    let pwd_res = handle
        .authenticate_password(&host.real_user, pwd_clean.clone())
        .await
        .map_err(|e| {
            crate::storage::zeroize_string(&mut pwd_clean);
            let raw = e.to_string();
            let msg = sanitize_error(
                &format!(
                    "[阶段: SSH密码认证] 请求异常 (耗时: {}ms, 原因: {})",
                    started.elapsed().as_millis(),
                    raw
                ),
                host,
            );
            if raw.to_ascii_lowercase().contains("auth") || raw.contains("Permission denied") {
                UpstreamConnectError::AuthFailed(msg)
            } else {
                UpstreamConnectError::Transient(msg)
            }
        })?;
    if pwd_res.success() {
        crate::storage::zeroize_string(&mut pwd_clean);
        return Ok((true, String::new()));
    }

    let remaining_str = format!("{:?}", pwd_res);
    // 自动回退尝试 PAM keyboard-interactive 认证（限制 prompts 数量上限防止恶意服务端放大密码副本，修复 [MED-03]）
    let mut kbd_ok = false;
    if let Ok(mut resp) = handle
        .authenticate_keyboard_interactive_start(&host.real_user, None)
        .await
    {
        for _ in 0..4 {
            match resp {
                client::KeyboardInteractiveAuthResponse::Success => {
                    kbd_ok = true;
                    break;
                }
                client::KeyboardInteractiveAuthResponse::Failure { .. } => {
                    break;
                }
                client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                    if prompts.len() > MAX_KBD_INTERACTIVE_PROMPTS {
                        break;
                    }
                    let answers = if prompts.is_empty() {
                        Vec::new()
                    } else {
                        vec![pwd_clean.clone(); prompts.len()]
                    };
                    match handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                    {
                        Ok(next) => resp = next,
                        Err(_) => break,
                    }
                }
            }
        }
    }
    let pwd_state = if pwd_clean.is_empty() {
        "空密码"
    } else {
        "已提供非空密码"
    };
    crate::storage::zeroize_string(&mut pwd_clean);
    let root_hint = if host.real_user == "root"
        && remaining_str.contains("PublicKey")
        && remaining_str.contains("Password")
    {
        " [排查建议: 确认管理员密码无误，或检查远端 /etc/ssh/sshd_config 是否已允许密码登录]"
    } else {
        ""
    };
    Ok((
        kbd_ok,
        format!(
            "password 与 keyboard-interactive 均被拒绝 (凭据状态: {}, 服务端返回: {}){}",
            pwd_state,
            sanitize_error(&remaining_str, host),
            root_hint
        ),
    ))
}

/// 建立并认证到真实远端上游 SSH 主机的连接（供实时中转、MCP 出站建连与「上游测试」共同复用）
pub(crate) async fn connect_and_authenticate_upstream(
    host: &RelayHost,
    live_host_ref: Arc<RwLock<RelayHost>>,
    event_tx: Option<mpsc::UnboundedSender<RelayEvent>>,
) -> std::result::Result<(client::Handle<UpstreamClientHandler>, u128), UpstreamConnectError> {
    let started = Instant::now();
    let host_key_mismatch = Arc::new(AtomicBool::new(false));
    let mismatch_ref = host_key_mismatch.clone();

    let connect_fut = async {
        let tcp_stream = connect_via_proxy(&host.proxy, &host.real_host, host.real_port)
            .await
            .map_err(|e| {
                let raw = e.to_string();
                let clean = sanitize_error(&raw, host);
                if raw.contains("[阶段: 参数安全校验]") {
                    UpstreamConnectError::InvalidConfig(clean)
                } else if raw.contains("SOCKS5 代理用户名或密码认证失败")
                    || raw.contains("SOCKS5 代理拒绝了所有认证方式")
                    || raw.contains("HTTP/1.1 407")
                    || raw.contains("HTTP/1.0 407")
                {
                    UpstreamConnectError::AuthFailed(clean)
                } else {
                    UpstreamConnectError::Transient(clean)
                }
            })?;

        let effective_pinned = live_host_ref
            .read()
            .ok()
            .and_then(|h| h.pinned_host_key_openssh.clone())
            .or_else(|| host.pinned_host_key_openssh.clone());
        let preferred_key_algs =
            preferred_host_key_algorithms_for_pinned(effective_pinned.as_deref());

        let preferred = Preferred {
            kex: Cow::Borrowed(&[
                russh::kex::MLKEM768X25519_SHA256,
                russh::kex::CURVE25519,
                russh::kex::CURVE25519_PRE_RFC_8731,
                russh::kex::ECDH_SHA2_NISTP256,
                russh::kex::ECDH_SHA2_NISTP384,
                russh::kex::ECDH_SHA2_NISTP521,
                russh::kex::DH_GEX_SHA256,
                russh::kex::DH_G18_SHA512,
                russh::kex::DH_G17_SHA512,
                russh::kex::DH_G16_SHA512,
                russh::kex::DH_G15_SHA512,
                russh::kex::DH_G14_SHA256,
                russh::kex::DH_GEX_SHA1,
                russh::kex::DH_G14_SHA1,
                russh::kex::DH_G1_SHA1,
                russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]),
            key: preferred_key_algs,
            cipher: Cow::Borrowed(&[
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_128_GCM,
                russh::cipher::AES_256_CTR,
                russh::cipher::AES_192_CTR,
                russh::cipher::AES_128_CTR,
                russh::cipher::AES_256_CBC,
                russh::cipher::AES_192_CBC,
                russh::cipher::AES_128_CBC,
            ]),
            mac: Cow::Borrowed(&[
                russh::mac::HMAC_SHA512_ETM,
                russh::mac::HMAC_SHA256_ETM,
                russh::mac::HMAC_SHA512,
                russh::mac::HMAC_SHA256,
                russh::mac::HMAC_SHA1_ETM,
                russh::mac::HMAC_SHA1,
            ]),
            ..Preferred::DEFAULT
        };

        let client_cfg = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(1800)),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 6,
            nodelay: true,
            preferred,
            ..Default::default()
        });

        let mut handle = client::connect_stream(
            client_cfg,
            tcp_stream,
            UpstreamClientHandler {
                live_host: Some(live_host_ref),
                event_tx,
                host_key_mismatch: mismatch_ref,
            },
        )
        .await
        .map_err(|e| {
            let is_host_key_mismatch =
                host_key_mismatch.load(Ordering::SeqCst) || matches!(e, russh::Error::UnknownKey);
            let msg = sanitize_error(
                &format!(
                    "[阶段: SSH协议握手] {} (代理模式: {}, 耗时: {}ms, 原因: {})",
                    if is_host_key_mismatch {
                        "远端 SSH 主机公钥与已绑定 TOFU 指纹不匹配，已阻断连接"
                    } else {
                        "协商失败"
                    },
                    host.proxy.mode_label(),
                    started.elapsed().as_millis(),
                    e
                ),
                host,
            );
            if is_host_key_mismatch {
                UpstreamConnectError::HostKeyMismatch(msg)
            } else {
                UpstreamConnectError::Transient(msg)
            }
        })?;

        let (auth_ok, auth_diag) = match &host.real_auth {
            RealAuthConfig::Password { password } => {
                authenticate_upstream_with_password(&mut handle, host, password, started).await?
            }
            RealAuthConfig::PrivateKey {
                private_key_pem,
                passphrase,
                fallback_password,
            } => {
                let fallback_pwd = fallback_password
                    .as_deref()
                    .map(|s| s.trim_matches(['\r', '\n']))
                    .filter(|s| !s.is_empty());
                match decode_upstream_private_key(private_key_pem, passphrase.as_deref()) {
                    Ok(decoded_key) => {
                        let rsa_hash = if decoded_key.algorithm().is_rsa() {
                            handle
                                .best_supported_rsa_hash()
                                .await
                                .ok()
                                .flatten()
                                .flatten()
                        } else {
                            None
                        };
                        let key_res = handle
                            .authenticate_publickey(
                                &host.real_user,
                                PrivateKeyWithHashAlg::new(Arc::new(decoded_key), rsa_hash),
                            )
                            .await
                            .map_err(|e| {
                                let raw = e.to_string();
                                let msg = sanitize_error(
                                    &format!(
                                        "[阶段: SSH公钥认证] 请求异常 (耗时: {}ms, 原因: {})",
                                        started.elapsed().as_millis(),
                                        raw
                                    ),
                                    host,
                                );
                                if raw.to_ascii_lowercase().contains("auth")
                                    || raw.contains("Permission denied")
                                {
                                    UpstreamConnectError::AuthFailed(msg)
                                } else {
                                    UpstreamConnectError::Transient(msg)
                                }
                            })?;
                        if key_res.success() {
                            (true, String::new())
                        } else if let Some(fb) = fallback_pwd {
                            let server_allows_pwd = match &key_res {
                                client::AuthResult::Failure {
                                    remaining_methods, ..
                                } => {
                                    remaining_methods.is_empty()
                                        || remaining_methods.contains(&MethodKind::Password)
                                        || remaining_methods
                                            .contains(&MethodKind::KeyboardInteractive)
                                }
                                client::AuthResult::Success => false,
                            };
                            if server_allows_pwd {
                                match authenticate_upstream_with_password(
                                    &mut handle,
                                    host,
                                    fb,
                                    started,
                                )
                                .await
                                {
                                    Ok((true, _)) => (true, String::new()),
                                    Ok((false, pwd_diag)) => (
                                        false,
                                        format!(
                                            "公钥认证被拒绝 (服务端返回: {:?}); 自动回退密码认证也失败: {}",
                                            key_res, pwd_diag
                                        ),
                                    ),
                                    Err(UpstreamConnectError::Transient(detail))
                                        if detail.contains("Disconnect") =>
                                    {
                                        (
                                            false,
                                            format!(
                                                "公钥认证被拒绝 (服务端返回: {:?}); 回退密码认证时服务端断开连接 ({})",
                                                key_res, detail
                                            ),
                                        )
                                    }
                                    Err(err) => return Err(err),
                                }
                            } else {
                                (
                                    false,
                                    format!(
                                        "服务端返回: {:?}（远端不支持 password/keyboard-interactive，跳过回退密码）",
                                        key_res
                                    ),
                                )
                            }
                        } else {
                            (false, format!("服务端返回: {:?}", key_res))
                        }
                    }
                    Err(e) => {
                        if let Some(fb) = fallback_pwd {
                            let (pwd_ok, pwd_diag) =
                                authenticate_upstream_with_password(&mut handle, host, fb, started)
                                    .await?;
                            if pwd_ok {
                                (true, String::new())
                            } else {
                                (
                                    false,
                                    format!(
                                        "本地私钥解析失败 ({}); 自动回退密码认证也失败: {}",
                                        e, pwd_diag
                                    ),
                                )
                            }
                        } else {
                            return Err(UpstreamConnectError::AuthFailed(sanitize_error(
                                &format!("[阶段: 本地私钥解析] 解析真实远端私钥失败 ({})", e),
                                host,
                            )));
                        }
                    }
                }
            }
        };

        if !auth_ok {
            return Err(UpstreamConnectError::AuthFailed(sanitize_error(
                &format!(
                    "[阶段: SSH身份认证] 真实远端服务器拒绝了凭据 (耗时: {}ms, 详情: {})",
                    started.elapsed().as_millis(),
                    auth_diag
                ),
                host,
            )));
        }

        Ok((handle, started.elapsed().as_millis()))
    };

    match timeout(UPSTREAM_HANDSHAKE_TIMEOUT, connect_fut).await {
        Ok(res) => res,
        Err(_) => Err(UpstreamConnectError::Transient(sanitize_error(
            &format!(
                "[阶段: 上游总超时] 建立上游 SSH 隧道超过 {}s 限制 (代理模式: {})",
                UPSTREAM_HANDSHAKE_TIMEOUT.as_secs(),
                host.proxy.mode_label()
            ),
            host,
        ))),
    }
}

/// 带有限次退避重试的上游出站建连：
/// - 仅对 `UpstreamConnectError::Transient`（网络/代理抖动、TCP/SSH 握手超时等）执行退避重试；
/// - 若为 TOFU 主机公钥不匹配（`HostKeyMismatch`）、认证凭据拒绝（`AuthFailed`）或配置错误（`InvalidConfig`），
///   立即中止报错，绝不重试。
pub(crate) async fn connect_upstream_with_retry(
    host: &RelayHost,
    live_host_ref: Arc<RwLock<RelayHost>>,
    event_tx: Option<mpsc::UnboundedSender<RelayEvent>>,
    backoffs: &[Duration],
) -> std::result::Result<(client::Handle<UpstreamClientHandler>, u128), UpstreamConnectError> {
    let total_retries = backoffs.len();
    for (attempt, delay_opt) in backoffs
        .iter()
        .copied()
        .map(Some)
        .chain(std::iter::once(None))
        .enumerate()
    {
        match connect_and_authenticate_upstream(host, live_host_ref.clone(), event_tx.clone()).await
        {
            Ok(connected) => return Ok(connected),
            Err(err) => {
                let Some(delay) = delay_opt else {
                    return Err(err);
                };
                if !err.is_retryable() {
                    return Err(err);
                }
                if let Some(tx) = &event_tx {
                    let _ = tx.send(RelayEvent::AuditLog {
                        host_id: host.id,
                        codename: host.codename.clone(),
                        event: "上游瞬断重试".to_string(),
                        detail: format!(
                            "上游连接瞬态异常，{}ms 后进行第 {}/{} 次重试 ({})",
                            delay.as_millis(),
                            attempt + 1,
                            total_retries,
                            sanitize_error(&err.to_string(), host)
                        ),
                        is_error: false,
                    });
                }
                tokio::time::sleep(delay).await;
            }
        }
    }
    unreachable!("retry iterator always yields final None")
}

/// 主动测试指定主机的上游连接、代理穿透、SSH 协议握手与真实凭据认证，返回 `(耗时毫秒, 最新绑定主机公钥)`
pub async fn test_upstream_connection(host: RelayHost) -> Result<(u128, Option<String>)> {
    let live_host = Arc::new(RwLock::new(host.clone()));
    let (handle, elapsed_ms) = connect_and_authenticate_upstream(&host, live_host.clone(), None)
        .await
        .map_err(|e| anyhow!("{}", e))?;
    let _ = handle
        .disconnect(
            Disconnect::ByApplication,
            "AgentGate connectivity test complete",
            "en",
        )
        .await;
    let pinned_key = live_host
        .read()
        .ok()
        .and_then(|h| h.pinned_host_key_openssh.clone());
    Ok((elapsed_ms, pinned_key))
}

impl UpstreamClientHandler {
    #[cfg(test)]
    fn permissive_for_test() -> Self {
        Self {
            live_host: None,
            event_tx: None,
            host_key_mismatch: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl client::Handler for UpstreamClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let Some(live_host) = &self.live_host else {
            return Ok(true);
        };

        let presented_openssh = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                let mut clean = key.clone();
                clean.set_comment("");
                clean.to_openssh().ok()
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                // 校验主机证书有效时间窗口并提取其底层裸主机公钥执行 TOFU 校验（修复 [LOW-02]）
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if now_unix < cert.valid_after() || now_unix > cert.valid_before() {
                    self.host_key_mismatch.store(true, Ordering::SeqCst);
                    return Ok(false);
                }
                PublicKey::new(cert.public_key().clone(), "")
                    .to_openssh()
                    .ok()
            }
        };
        let Some(presented) = presented_openssh else {
            return Ok(false);
        };

        let existing_check = live_host
            .read()
            .ok()
            .map(|h| (h.id, h.codename.clone(), h.pinned_host_key_openssh.clone()));

        let Some((host_id, codename, pinned_opt)) = existing_check else {
            return Ok(false);
        };

        if let Some(pinned) = pinned_opt {
            let normalized_pinned = normalize_openssh_host_key(&pinned)
                .map(|(_, canonical)| canonical);

            let Some(canonical_pinned) = normalized_pinned else {
                self.host_key_mismatch.store(true, Ordering::SeqCst);
                if let Some(tx) = &self.event_tx {
                    let _ = tx.send(RelayEvent::AuditLog {
                        host_id,
                        codename,
                        event: "主机密钥校验拦截".to_string(),
                        detail: "已绑定的 TOFU 主机公钥格式无效，请在面板重置该主机指纹或重新同步 Termius"
                            .to_string(),
                        is_error: true,
                    });
                }
                return Ok(false);
            };

            let matched: bool = canonical_pinned
                .as_bytes()
                .ct_eq(presented.as_bytes())
                .into();
            if !matched {
                let pinned_alg = canonical_pinned
                    .split_whitespace()
                    .next()
                    .unwrap_or("unknown");
                let presented_alg = presented
                    .split_whitespace()
                    .next()
                    .unwrap_or("unknown");
                self.host_key_mismatch.store(true, Ordering::SeqCst);
                if let Some(tx) = &self.event_tx {
                    let _ = tx.send(RelayEvent::AuditLog {
                        host_id,
                        codename,
                        event: "主机密钥校验拦截".to_string(),
                        detail: format!(
                            "远端 SSH 主机公钥与已绑定指纹不匹配（已绑定算法: {}，远端返回算法: {}），已阻断连接以防范中间人攻击",
                            pinned_alg, presented_alg
                        ),
                        is_error: true,
                    });
                }
                return Ok(false);
            }
            // 若命中且磁盘旧记录包含注释/非标准格式，顺带归一化并触发持久化回写（修复 [MED-01]）
            if pinned != presented {
                if let Ok(mut guard) = live_host.write() {
                    guard.pinned_host_key_openssh = Some(presented.clone());
                }
                if let Some(tx) = &self.event_tx {
                    let _ = tx.send(RelayEvent::HostKeyPinned {
                        host_id,
                        codename,
                        pubkey_openssh: presented,
                    });
                }
            }
            Ok(true)
        } else {
            if let Ok(mut guard) = live_host.write() {
                guard.pinned_host_key_openssh = Some(presented.clone());
            }
            if let Some(tx) = &self.event_tx {
                let _ = tx.send(RelayEvent::HostKeyPinned {
                    host_id,
                    codename: codename.clone(),
                    pubkey_openssh: presented,
                });
                let _ = tx.send(RelayEvent::AuditLog {
                    host_id,
                    codename,
                    event: "首次绑定主机密钥".to_string(),
                    detail: "已完成上游 SSH 主机公钥 TOFU 绑定并写入加密仓库".to_string(),
                    is_error: false,
                });
            }
            Ok(true)
        }
    }
}

type UpstreamReplyWaiter = oneshot::Sender<(bool, oneshot::Sender<()>)>;
type PendingReplyMap = Arc<AsyncMutex<HashMap<ChannelId, VecDeque<UpstreamReplyWaiter>>>>;

/// 本地 SSH 服务端处理器（验证 Agent 凭证并将所有通道透明桥接到上游主机）
struct LocalSshHandler {
    live_host: Arc<RwLock<RelayHost>>,
    live_creds: Arc<RwLock<LiveCredentials>>,
    peer_addr: SocketAddr,
    event_tx: mpsc::UnboundedSender<RelayEvent>,
    active_sessions: Arc<AtomicUsize>,
    total_connections: Arc<AtomicU64>,
    session_counted: bool,
    auth_done_tx: Option<oneshot::Sender<()>>,
    failed_auth_attempts: u32,
    had_upstream_once: bool,
    upstream_failed: bool,
    upstream: Option<Arc<client::Handle<UpstreamClientHandler>>>,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Arc<ChannelWriteHalf<client::Msg>>>>>,
    pending_replies: PendingReplyMap,
}

/// 先对本地中转 `exec` 完整命令执行全量脱敏、再折叠控制字符并截取安全预览长度，
/// 彻底杜绝跨越第 100 字符边界的敏感凭据残片逃逸到审计日志与剪贴板（修复 [HIGH-02]）
pub(crate) fn format_sanitized_exec_preview(data: &[u8], host: &RelayHost) -> String {
    let raw_cmd = String::from_utf8_lossy(data);
    let sanitized = sanitize_error(&raw_cmd, host);
    sanitized
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(100)
        .collect()
}

impl LocalSshHandler {
    fn new(
        live_host: Arc<RwLock<RelayHost>>,
        live_creds: Arc<RwLock<LiveCredentials>>,
        peer_addr: SocketAddr,
        event_tx: mpsc::UnboundedSender<RelayEvent>,
        active_sessions: Arc<AtomicUsize>,
        total_connections: Arc<AtomicU64>,
        auth_done_tx: oneshot::Sender<()>,
    ) -> Self {
        Self {
            live_host,
            live_creds,
            peer_addr,
            event_tx,
            active_sessions,
            total_connections,
            session_counted: false,
            auth_done_tx: Some(auth_done_tx),
            failed_auth_attempts: 0,
            had_upstream_once: false,
            upstream_failed: false,
            upstream: None,
            channels: Arc::new(AsyncMutex::new(HashMap::new())),
            pending_replies: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    fn record_failed_auth_attempt(&mut self) -> Result<Auth, russh::Error> {
        self.failed_auth_attempts = self.failed_auth_attempts.saturating_add(1);
        if self.failed_auth_attempts >= MAX_LOCAL_AUTH_ATTEMPTS {
            self.emit_log(
                "本地认证失败过多断开",
                format!(
                    "来自 {} 的连接连续认证失败 {} 次，已强制断开释放并发槽位",
                    self.peer_addr, self.failed_auth_attempts
                ),
                true,
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::reject())
    }

    fn current_host(&self) -> RelayHost {
        self.live_host
            .read()
            .map(|h| h.clone())
            .expect("读取运行时主机配置锁失败")
    }

    fn is_valid_agent_user(&self, user: &str) -> bool {
        self.live_host
            .read()
            .map(|h| user == h.codename)
            .unwrap_or(false)
    }

    fn emit_log(&self, event: impl Into<String>, detail: impl Into<String>, is_error: bool) {
        if let Ok(h) = self.live_host.read() {
            let raw_detail = detail.into();
            let safe_detail: String = sanitize_error(&raw_detail, &h)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let _ = self.event_tx.send(RelayEvent::AuditLog {
                host_id: h.id,
                codename: h.codename.clone(),
                event: event.into(),
                detail: safe_detail,
                is_error,
            });
        }
    }

    async fn ensure_upstream(&mut self) -> Result<Arc<client::Handle<UpstreamClientHandler>>> {
        if self.upstream_failed {
            return Err(anyhow!("上游会话建立已失败"));
        }
        if let Some(existing) = &self.upstream {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
            self.upstream = None;
        }

        let host = self.current_host();
        let live_host_ref = self.live_host.clone();
        let event_tx = Some(self.event_tx.clone());
        let backoffs = runtime_retry_profile().backoffs();

        match connect_upstream_with_retry(&host, live_host_ref, event_tx, &backoffs).await {
            Ok((handle, _)) => {
                let shared = Arc::new(handle);
                self.had_upstream_once = true;
                self.upstream = Some(shared.clone());
                Ok(shared)
            }
            Err(e) => {
                // 首次登录阶段建连失败或不可恢复错误（TOFU 不匹配/认证拒绝/配置错误）才永久锁死；
                // 已建立过的多路复用长会话中途断线遇到瞬态网络故障时允许后续通道自愈重连（修复 [MED-04]）
                if !self.had_upstream_once || !e.is_retryable() {
                    self.upstream_failed = true;
                } else {
                    self.upstream = None;
                }
                Err(anyhow!("{}", e))
            }
        }
    }

    fn spawn_upstream_to_local_bridge(
        mut upstream_read: ChannelReadHalf,
        local_write: ChannelWriteHalf<ServerMsg>,
        server_handle: server::Handle,
        local_id: ChannelId,
        channels: Arc<AsyncMutex<HashMap<ChannelId, Arc<ChannelWriteHalf<client::Msg>>>>>,
        pending_replies: PendingReplyMap,
    ) {
        tokio::spawn(async move {
            while let Some(msg) = upstream_read.wait().await {
                match msg {
                    ChannelMsg::Success | ChannelMsg::Failure => {
                        let is_ok = matches!(msg, ChannelMsg::Success);
                        // RFC 4254 通道应答严格与 want_reply=true 请求 1:1 FIFO 对应：
                        // 仅弹出队首一条 waiter，若已超时关闭则直接丢弃该条迟到回包，避免错位派发给后续请求（修复 [LOW-01]）
                        let waiter = {
                            let mut map = pending_replies.lock().await;
                            if let Some(q) = map.get_mut(&local_id) {
                                let head = q.pop_front().filter(|tx| !tx.is_closed());
                                if q.is_empty() {
                                    map.remove(&local_id);
                                }
                                head
                            } else {
                                None
                            }
                        };
                        if let Some(reply_tx) = waiter {
                            let (ack_tx, ack_rx) = oneshot::channel();
                            if reply_tx.send((is_ok, ack_tx)).is_ok() {
                                let _ = ack_rx.await;
                            }
                        }
                    }
                    ChannelMsg::Data { data } => {
                        if local_write.data_bytes(data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if local_write.extended_data_bytes(ext, data).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        let _ = local_write.exit_status(exit_status).await;
                    }
                    ChannelMsg::ExitSignal {
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                    } => {
                        let _ = server_handle
                            .exit_signal_request(
                                local_id,
                                signal_name,
                                core_dumped,
                                error_message,
                                lang_tag,
                            )
                            .await;
                    }
                    ChannelMsg::XonXoff { client_can_do } => {
                        let _ = server_handle
                            .xon_xoff_request(local_id, client_can_do)
                            .await;
                    }
                    ChannelMsg::Eof => {
                        let _ = local_write.eof().await;
                    }
                    ChannelMsg::Close => {
                        let _ = local_write.close().await;
                        break;
                    }
                    _ => {}
                }
            }
            channels.lock().await.remove(&local_id);
            pending_replies.lock().await.remove(&local_id);
        });
    }
    /// 同步转发通道请求到上游并等待真实的 `CHANNEL_SUCCESS` / `CHANNEL_FAILURE` 后再回复本地客户端（修复 [MED-04]）
    async fn forward_request_with_reply<F, Fut>(
        &self,
        channel: ChannelId,
        session: &mut ServerSession,
        send_req: F,
    ) -> Option<bool>
    where
        F: FnOnce(Arc<ChannelWriteHalf<client::Msg>>) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<(), russh::Error>>,
    {
        let up = self.channels.lock().await.get(&channel).cloned();
        let Some(up) = up else {
            let _ = session.channel_failure(channel);
            return None;
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        self.pending_replies
            .lock()
            .await
            .entry(channel)
            .or_default()
            .push_back(reply_tx);

        if send_req(up).await.is_err() {
            let mut map = self.pending_replies.lock().await;
            if let Some(q) = map.get_mut(&channel) {
                q.pop_back();
                if q.is_empty() {
                    map.remove(&channel);
                }
            }
            let _ = session.channel_failure(channel);
            return Some(false);
        }

        match timeout(Duration::from_secs(10), reply_rx).await {
            Ok(Ok((true, ack_tx))) => {
                let _ = session.channel_success(channel);
                let _ = ack_tx.send(());
                Some(true)
            }
            Ok(Ok((false, ack_tx))) => {
                let _ = session.channel_failure(channel);
                let _ = ack_tx.send(());
                Some(false)
            }
            _ => {
                let _ = session.channel_failure(channel);
                Some(false)
            }
        }
    }
}

impl Drop for LocalSshHandler {
    fn drop(&mut self) {
        if self.session_counted {
            let prev = self.active_sessions.fetch_sub(1, Ordering::SeqCst);
            let active = prev.saturating_sub(1);
            let total = self.total_connections.load(Ordering::SeqCst);
            if let Ok(h) = self.live_host.read() {
                let _ = self.event_tx.send(RelayEvent::SessionsChanged {
                    host_id: h.id,
                    active_sessions: active,
                    total_connections: total,
                });
            }
        }
    }
}

impl server::Handler for LocalSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.is_valid_agent_user(user) {
            self.emit_log(
                "Agent 认证拒绝",
                format!("未知本地用户名 `{}` (来自 {})", user, self.peer_addr),
                true,
            );
            return self.record_failed_auth_attempt();
        }

        let (mode_allowed, matched) = {
            let guard = self.live_creds.read().ok();
            if let Some(creds) = guard {
                if creds.mode != AgentAuthMode::EphemeralPassword {
                    (false, false)
                } else if let Some(expected) = &creds.temp_password {
                    let ok = expected
                        .trim()
                        .as_bytes()
                        .ct_eq(password.trim().as_bytes())
                        .into();
                    (true, ok)
                } else {
                    (true, false)
                }
            } else {
                (false, false)
            }
        };

        if !mode_allowed {
            self.emit_log(
                "Agent 密码认证拒绝",
                format!(
                    "本地用户 `{}` 尝试密码登录，但当前主机已强制启用专用密钥模式",
                    user
                ),
                true,
            );
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: false,
            });
        }

        if matched {
            self.emit_log(
                "Agent 密码认证通过",
                format!("本地用户 `{}` 自 {} 通过本地密码验证", user, self.peer_addr),
                false,
            );
            Ok(Auth::Accept)
        } else {
            self.emit_log(
                "Agent 密码认证拒绝",
                format!("本地用户 `{}` 本地密码不匹配", user),
                true,
            );
            self.record_failed_auth_attempt()
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<KbdResponse<'a>>,
    ) -> Result<Auth, Self::Error> {
        let mode_and_has_pwd = self.live_creds.read().ok().map(|c| {
            (
                c.mode,
                c.mode == AgentAuthMode::EphemeralPassword
                    && c.temp_password.as_ref().is_some_and(|p| !p.trim().is_empty()),
            )
        });
        let fallback_methods = || {
            let methods = match mode_and_has_pwd.map(|(m, _)| m) {
                Some(AgentAuthMode::DedicatedKey) => MethodSet::from(&[MethodKind::PublicKey][..]),
                Some(AgentAuthMode::EphemeralPassword) => {
                    MethodSet::from(&[MethodKind::Password][..])
                }
                None => MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
            };
            Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            }
        };
        if !self.is_valid_agent_user(user) {
            self.emit_log(
                "Agent 认证拒绝",
                format!(
                    "未知本地用户名 `{}` 尝试 keyboard-interactive (来自 {})",
                    user, self.peer_addr
                ),
                true,
            );
            return self.record_failed_auth_attempt();
        }
        let has_pwd = mode_and_has_pwd.is_some_and(|(_, ok)| ok);
        if !has_pwd {
            return Ok(fallback_methods());
        }
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed(""),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Borrowed(&[(Cow::Borrowed("Password: "), false)]),
            }),
            Some(mut resp) => {
                struct ZeroizingStrGuard(String);
                impl Drop for ZeroizingStrGuard {
                    fn drop(&mut self) {
                        crate::storage::zeroize_string(&mut self.0);
                    }
                }
                let entered = ZeroizingStrGuard(
                    resp.next()
                        .and_then(|bytes| std::str::from_utf8(&bytes).ok().map(str::to_string))
                        .unwrap_or_default(),
                );
                if entered.0.trim().is_empty() {
                    self.emit_log(
                        "Agent 密码认证拒绝",
                        format!("本地用户 `{}` keyboard-interactive 提供空白密码", user),
                        true,
                    );
                    return self.record_failed_auth_attempt();
                }
                self.auth_password(user, &entered.0).await
            }
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.is_valid_agent_user(user) {
            return Ok(Auth::reject());
        }
        let matched = {
            let guard = self.live_creds.read().ok();
            if let Some(creds) = guard {
                creds.mode == AgentAuthMode::DedicatedKey
                    && creds
                        .dedicated_pubkey
                        .as_ref()
                        .is_some_and(|expected| expected == offer.public_key)
            } else {
                false
            }
        };
        if matched {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.is_valid_agent_user(user) {
            return self.record_failed_auth_attempt();
        }
        let (mode_allowed, matched) = {
            let guard = self.live_creds.read().ok();
            if let Some(creds) = guard {
                if creds.mode != AgentAuthMode::DedicatedKey {
                    (false, false)
                } else {
                    let ok = creds
                        .dedicated_pubkey
                        .as_ref()
                        .is_some_and(|expected| expected == key.public_key);
                    (true, ok)
                }
            } else {
                (false, false)
            }
        };
        if !mode_allowed {
            self.emit_log(
                "Agent 密钥认证拒绝",
                format!(
                    "本地用户 `{}` 尝试公钥登录，但当前主机为临时密码模式",
                    user
                ),
                true,
            );
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(
                    &[MethodKind::Password, MethodKind::KeyboardInteractive][..],
                )),
                partial_success: false,
            });
        }
        if matched {
            self.emit_log(
                "Agent 密钥认证通过",
                format!(
                    "本地用户 `{}` 自 {} 通过专用 Ed25519 密钥验证",
                    user, self.peer_addr
                ),
                false,
            );
            Ok(Auth::Accept)
        } else {
            self.emit_log(
                "Agent 密钥认证拒绝",
                format!("本地用户 `{}` 提供的公钥与专用密钥不匹配", user),
                true,
            );
            self.record_failed_auth_attempt()
        }
    }

    async fn auth_succeeded(&mut self, session: &mut ServerSession) -> Result<(), Self::Error> {
        if let Some(tx) = self.auth_done_tx.take() {
            let _ = tx.send(());
        }
        let host = self.current_host();
        if !self.session_counted {
            self.session_counted = true;
            let active = self.active_sessions.fetch_add(1, Ordering::SeqCst) + 1;
            let total = self.total_connections.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = self.event_tx.send(RelayEvent::SessionsChanged {
                host_id: host.id,
                active_sessions: active,
                total_connections: total,
            });
        }

        if let Err(err) = self.ensure_upstream().await {
            let clean_msg = sanitize_error(&err.to_string(), &host);
            self.emit_log("上游连接失败", clean_msg, true);
            let _ = session
                .handle()
                .disconnect(
                    Disconnect::ByApplication,
                    "AgentGate upstream relay connection failed".to_string(),
                    "en".to_string(),
                )
                .await;
        } else {
            self.emit_log(
                "上游隧道已就绪",
                format!("已通过 {} 建立加密中转会话", host.proxy.redacted_badge_text()),
                false,
            );
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<ServerMsg>,
        reply: server::ChannelOpenHandle,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let local_id = channel.id();
        let (local_read, local_write) = channel.split();
        drop(local_read);
        let host = self.current_host();

        let upstream = match self.ensure_upstream().await {
            Ok(u) => u,
            Err(err) => {
                let clean = sanitize_error(&err.to_string(), &host);
                self.emit_log("打开会话通道失败", clean, true);
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };

        match upstream.channel_open_session().await {
            Ok(up_chan) => {
                let (upstream_read, upstream_write) = up_chan.split();
                self.channels
                    .lock()
                    .await
                    .insert(local_id, Arc::new(upstream_write));
                reply.accept().await;
                Self::spawn_upstream_to_local_bridge(
                    upstream_read,
                    local_write,
                    session.handle(),
                    local_id,
                    self.channels.clone(),
                    self.pending_replies.clone(),
                );
            }
            Err(err) => {
                if upstream.is_closed() {
                    self.upstream = None;
                }
                self.emit_log(
                    "上游会话通道拒绝",
                    sanitize_error(&err.to_string(), &host),
                    true,
                );
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<ServerMsg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        drop(channel);
        // 默认拒绝 AI Agent 发起的 direct-tcpip (`ssh -L` / `-W` / `-D`) 横向端口转发，防止利用跳板扫描远端内网或元数据服务（修复 [HIGH-04]）
        self.emit_log(
            "端口转发已拦截",
            format!(
                "已根据默认安全隔离策略拒绝 direct-tcpip 请求 -> {}:{} (来源 {}:{})",
                host_to_connect, port_to_connect, originator_address, originator_port
            ),
            true,
        );
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<ServerMsg>,
        socket_path: &str,
        reply: server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        drop(channel);
        self.emit_log(
            "端口转发已拦截",
            format!(
                "已根据默认安全隔离策略拒绝 direct-streamlocal Unix Socket 转发 -> {}",
                socket_path
            ),
            true,
        );
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut ServerSession,
    ) -> Result<bool, Self::Error> {
        self.emit_log(
            "端口转发已拦截",
            format!(
                "已根据默认安全隔离策略拒绝远端端口转发 (tcpip-forward -R) -> {}:{}",
                address, *port
            ),
            true,
        );
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        socket_path: &str,
        _session: &mut ServerSession,
    ) -> Result<bool, Self::Error> {
        self.emit_log(
            "端口转发已拦截",
            format!(
                "已根据默认安全隔离策略拒绝远端 Unix Socket 转发 (streamlocal-forward) -> {}",
                socket_path
            ),
            true,
        );
        Ok(false)
    }

    async fn channel_open_x11(
        &mut self,
        channel: Channel<ServerMsg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        drop(channel);
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.forward_request_with_reply(channel, session, |up| async move {
            up.request_pty(true, term, col_width, row_height, pix_width, pix_height, modes)
                .await
        })
        .await;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        // 显式返回 CHANNEL_FAILURE 拒绝 X11 转发请求，防止 MobaXterm / PuTTY 因等待 x11-req 回复而吞掉后续 shell 的 CHANNEL_SUCCESS 导致终端卡死
        let _ = session.channel_failure(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.emit_log("交互终端", "Agent 请求打开交互式 Shell", false);
        if self
            .forward_request_with_reply(channel, session, |up| async move {
                up.request_shell(true).await
            })
            .await
            == Some(false)
        {
            self.emit_log("交互终端被拒绝", "上游服务器拒绝了交互式 Shell 请求", true);
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let host = self.current_host();
        let cmd_preview = format_sanitized_exec_preview(data, &host);
        self.emit_log("执行命令", format!("exec: {}", cmd_preview), false);

        if self
            .forward_request_with_reply(channel, session, |up| async move {
                up.exec(true, data).await
            })
            .await
            == Some(false)
        {
            self.emit_log("命令执行被拒绝", "上游服务器拒绝了该 exec 请求", true);
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.emit_log("子系统请求", format!("subsystem: {}", name), false);
        if self
            .forward_request_with_reply(channel, session, |up| async move {
                up.request_subsystem(true, name).await
            })
            .await
            == Some(false)
        {
            self.emit_log(
                "子系统被拒绝",
                format!("上游服务器未启用或拒绝了子系统 `{}`", name),
                true,
            );
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        // 按 RFC 4254 §6.4 向远端同步等待 CHANNEL_SUCCESS / CHANNEL_FAILURE 并如实透传（如 AcceptEnv 拒绝或通道断开，修复 [LOW-01]）
        self.forward_request_with_reply(channel, session, |up| async move {
            up.set_env(true, variable_name, variable_value).await
        })
        .await;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        // RFC 4254 §6.7 规定 window-change 上游固定为 want_reply=FALSE，故检查发送结果而非入队等待上游回执（修复 [LOW-01]）
        let up = self.channels.lock().await.get(&channel).cloned();
        if let Some(up) = up {
            if up
                .window_change(col_width, row_height, pix_width, pix_height)
                .await
                .is_ok()
            {
                let _ = session.channel_success(channel);
            } else {
                let _ = session.channel_failure(channel);
            }
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let up = self.channels.lock().await.get(&channel).cloned();
        if let Some(up) = up {
            let _ = up.signal(signal).await;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let up = self.channels.lock().await.get(&channel).cloned();
        if let Some(up) = up {
            let _ = up.data_bytes(Bytes::copy_from_slice(data)).await;
        }
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let up = self.channels.lock().await.get(&channel).cloned();
        if let Some(up) = up {
            let _ = up
                .extended_data_bytes(code, Bytes::copy_from_slice(data))
                .await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        let up = self.channels.lock().await.get(&channel).cloned();
        if let Some(up) = up {
            let _ = up.eof().await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        self.pending_replies.lock().await.remove(&channel);
        let removed = self.channels.lock().await.remove(&channel);
        if let Some(up) = removed {
            let _ = up.close().await;
        }
        Ok(())
    }
}

struct MergedHostSecrets<'a> {
    strings: Vec<(String, &'static str, bool)>,
    loopback_host_ports: Vec<(String, &'static str)>,
    ipv6_targets: Vec<(std::net::Ipv6Addr, &'static str)>,
    users: Vec<&'a str>,
    real_ports: Vec<u16>,
    proxy_ports: Vec<u16>,
}

impl Drop for MergedHostSecrets<'_> {
    fn drop(&mut self) {
        for (needle, _, _) in &mut self.strings {
            crate::storage::zeroize_string(needle);
        }
        for (needle, _) in &mut self.loopback_host_ports {
            crate::storage::zeroize_string(needle);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SanitizeMode {
    /// 单主机报错文本：严格拦截本机回环地址、真实用户与高位独立端口数字
    SingleHostError,
    /// 多主机报错与元数据/审计日志：拦截真实主机（含回环），跳过裸本机代理回环与无上下文高位端口
    MultiHostError,
    /// 远端命令输出与文件下载：仅精确脱敏凭据、非回环主机/代理、显式端点端口与明确用户上下文，避免误伤业务数据（修复 [HIGH-02]）
    BusinessOutput,
}

/// 过滤任何可能包含真实主机地址（含大小写/IPv6 任意压缩与全展开变体）、端口、真实用户名、密码/私钥或代理凭据的单主机报错文本
pub fn sanitize_error(raw: &str, host: &RelayHost) -> String {
    sanitize_str_with_mode(raw, std::slice::from_ref(host), SanitizeMode::SingleHostError)
}

/// 跨全部受管主机配置的错误与元数据文本脱敏（要求端口显式上下文，避免全库高位端口误伤日期或普通数字）
pub fn sanitize_error_all(raw: &str, hosts: &[RelayHost]) -> String {
    let mode = if hosts.len() <= 1 {
        SanitizeMode::SingleHostError
    } else {
        SanitizeMode::MultiHostError
    };
    sanitize_str_with_mode(raw, hosts, mode)
}

/// 跨全部受管主机配置的业务输出文本脱敏（供 MCP `ssh_exec` stdout/stderr 与 UTF-8 下载分支复用：
/// 保留零凭据/零真实地址泄露红线，同时避免误伤 `:22`、通用系统用户名与本机回环业务配置）
pub fn sanitize_output_all(raw: &str, hosts: &[RelayHost]) -> String {
    sanitize_str_with_mode(raw, hosts, SanitizeMode::BusinessOutput)
}

fn is_loopback_proxy_host(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_common_system_username(user: &str) -> bool {
    matches!(
        user.to_ascii_lowercase().as_str(),
        "root"
            | "git"
            | "admin"
            | "user"
            | "ubuntu"
            | "debian"
            | "centos"
            | "alpine"
            | "ec2-user"
            | "deploy"
            | "ops"
            | "www-data"
            | "nginx"
            | "postgres"
            | "mysql"
            | "redis"
            | "nobody"
            | "daemon"
            | "bin"
            | "sys"
            | "guest"
    )
}

fn push_loopback_endpoint_patterns(
    user_host_list: &mut Vec<(String, &'static str, bool)>,
    host_port_list: &mut Vec<(String, &'static str)>,
    raw_host: &str,
    port: u16,
    user: Option<&str>,
    host_mask: &'static str,
) {
    let trimmed = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.is_empty() {
        return;
    }
    let mut forms = vec![trimmed.to_string()];
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        let canon = ip.to_string();
        if !forms.iter().any(|f| f.eq_ignore_ascii_case(&canon)) {
            forms.push(canon);
        }
    }
    for form in forms {
        let is_v6 = form.contains(':');
        if port > 0 && port != 22 {
            let pair_mask = if host_mask == "<redacted-proxy>" {
                "<redacted-proxy>:<redacted-proxy-port>"
            } else {
                "<redacted-host>:<redacted-port>"
            };
            if is_v6 {
                host_port_list.push((format!("[{}]:{}", form, port), pair_mask));
            }
            host_port_list.push((format!("{}:{}", form, port), pair_mask));
        }
        if let Some(u) = user.map(str::trim).filter(|u| !u.is_empty()) {
            let u_mask = if host_mask == "<redacted-proxy>" {
                "<redacted-proxy-user>@<redacted-proxy>"
            } else {
                "<redacted-user>@<redacted-host>"
            };
            if is_v6 {
                user_host_list.push((format!("{}@[{}]", u, form), u_mask, true));
            }
            user_host_list.push((format!("{}@{}", u, form), u_mask, true));
        }
    }
}

fn collect_hosts_secret_replacements(
    hosts: &[RelayHost],
    min_len: usize,
    mode: SanitizeMode,
) -> MergedHostSecrets<'_> {
    let mut replacements: Vec<(String, &'static str, bool)> = Vec::new();
    let mut loopback_host_ports: Vec<(String, &'static str)> = Vec::new();
    let mut ipv6_targets: Vec<(std::net::Ipv6Addr, &'static str)> = Vec::new();
    let mut users: Vec<&str> = Vec::new();
    let mut real_ports: Vec<u16> = Vec::new();
    let mut proxy_ports: Vec<u16> = Vec::new();

    for host in hosts {
        let mut push_secret =
            |list: &mut Vec<(String, &'static str, bool)>,
             val: &str,
             mask: &'static str,
             ci: bool| {
                if val.len() >= min_len {
                    list.push((val.to_string(), mask, ci));
                }
                let trimmed = val.trim();
                if trimmed.len() >= min_len && trimmed != val {
                    list.push((trimmed.to_string(), mask, ci));
                }
                if ci {
                    let unwrapped = trimmed.trim_start_matches('[').trim_end_matches(']');
                    if unwrapped.len() >= min_len && unwrapped != trimmed {
                        list.push((unwrapped.to_string(), mask, true));
                    }
                    if let Ok(ip) = unwrapped.parse::<std::net::IpAddr>() {
                        let canonical = ip.to_string();
                        if canonical.len() >= min_len {
                            list.push((canonical, mask, true));
                        }
                        if let std::net::IpAddr::V6(v6) = ip {
                            ipv6_targets.push((v6, mask));
                            let segs = v6.segments();
                            list.push((segs.map(|s| format!("{:04x}", s)).join(":"), mask, true));
                            list.push((segs.map(|s| format!("{:x}", s)).join(":"), mask, true));
                        }
                    }
                }
            };

        let trimmed_user = host.real_user.trim();
        if mode != SanitizeMode::BusinessOutput || !is_loopback_proxy_host(&host.real_host) {
            push_secret(&mut replacements, &host.real_host, "<redacted-host>", true);
        } else {
            // 业务输出/文件下载模式下，不把全局 `127.0.0.1` / `localhost` 整串抹除（防止污染远端 `/etc/hosts`），
            // 改为精准脱敏该回环主机的 `host:real_port`（带数字右边界检查）与 `real_user@host` 组合（修复 [HIGH-02]）。
            push_loopback_endpoint_patterns(
                &mut replacements,
                &mut loopback_host_ports,
                &host.real_host,
                host.real_port,
                (!trimmed_user.is_empty()).then_some(trimmed_user),
                "<redacted-host>",
            );
        }

        if !trimmed_user.is_empty() {
            users.push(trimmed_user);
        }
        if host.real_port > 0 {
            real_ports.push(host.real_port);
        }

        match &host.real_auth {
            RealAuthConfig::Password { password } => {
                push_secret(&mut replacements, password, "<redacted-secret>", false);
            }
            RealAuthConfig::PrivateKey {
                private_key_pem,
                passphrase,
                fallback_password,
            } => {
                if let Some(p) = passphrase.as_deref() {
                    push_secret(&mut replacements, p, "<redacted-secret>", false);
                }
                if let Some(fb) = fallback_password.as_deref() {
                    push_secret(&mut replacements, fb, "<redacted-secret>", false);
                }
                push_secret(
                    &mut replacements,
                    private_key_pem,
                    "<redacted-private-key>",
                    false,
                );
                let mut normalized = normalize_private_key_pem(private_key_pem);
                push_secret(
                    &mut replacements,
                    &normalized,
                    "<redacted-private-key>",
                    false,
                );
                for line in private_key_pem.lines().chain(normalized.lines()) {
                    let t = line.trim();
                    if t.len() >= 12 {
                        replacements.push((t.to_string(), "<redacted-private-key>", false));
                    }
                }
                crate::storage::zeroize_string(&mut normalized);
            }
        }

        match &host.proxy {
            ProxyConfig::None => {}
            ProxyConfig::Socks5 {
                host: ph,
                port: pp,
                username,
                password,
            }
            | ProxyConfig::HttpConnect {
                host: ph,
                port: pp,
                username,
                password,
            } => {
                if *pp > 0 {
                    proxy_ports.push(*pp);
                }
                // 在业务输出与多主机脱敏模式下，本机回环代理地址（127.0.0.1 / ::1 / localhost）不属于远端机密拓扑，
                // 跳过整串地址替换（仅在单主机连接错误模式下整串替换），并在业务输出模式下精准替换 `proxy:port` 组合（修复 [HIGH-02]）。
                if mode == SanitizeMode::SingleHostError || !is_loopback_proxy_host(ph) {
                    push_secret(&mut replacements, ph, "<redacted-proxy>", true);
                } else {
                    push_loopback_endpoint_patterns(
                        &mut replacements,
                        &mut loopback_host_ports,
                        ph,
                        *pp,
                        username.as_deref(),
                        "<redacted-proxy>",
                    );
                }
                if let Some(pu) = username.as_deref() {
                    push_secret(&mut replacements, pu, "<redacted-proxy-user>", false);
                }
                if let Some(pw) = password.as_deref() {
                    push_secret(&mut replacements, pw, "<redacted-proxy-secret>", false);
                }
            }
        }
    }

    // 跨全库按长度降序并完全去重，防止短子串（如 10.0.0.1 vs 10.0.0.10 或短用户名）先破坏长密文匹配导致残留泄露
    replacements.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.2.cmp(&b.2))
    });
    replacements.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);

    loopback_host_ports.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    loopback_host_ports.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));

    ipv6_targets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    ipv6_targets.dedup();

    users.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    users.dedup();

    real_ports.sort_by(|a, b| b.cmp(a));
    real_ports.dedup();

    proxy_ports.sort_by(|a, b| b.cmp(a));
    proxy_ports.dedup();

    MergedHostSecrets {
        strings: replacements,
        loopback_host_ports,
        ipv6_targets,
        users,
        real_ports,
        proxy_ports,
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_user_identity_context(
    bytes: &[u8],
    start: usize,
    end: usize,
    allow_quote_ctx: bool,
) -> bool {
    // 右侧紧跟 `@`（如 `u@host`）
    if end < bytes.len() && bytes[end] == b'@' {
        return true;
    }
    if allow_quote_ctx && start > 0 && end < bytes.len() {
        let l = bytes[start - 1];
        let r = bytes[end];
        if (l == b'\'' && r == b'\'')
            || (l == b'"' && r == b'"')
            || (l == b'`' && r == b'`')
            || (l == b'(' && r == b')')
        {
            return true;
        }
    }
    // 业务输出下仍放行 POSIX `id` 输出中的数字前缀括号用户名（如 `uid=1000(user)` / `gid=1000(user)`，修复 [LOW-03]）
    if start >= 2
        && end < bytes.len()
        && bytes[start - 1] == b'('
        && bytes[end] == b')'
        && bytes[start - 2].is_ascii_digit()
    {
        return true;
    }
    // 左侧存在显式用户上下文前缀（含 macOS `/Users/`、Windows `\Users\` 与 `LOGNAME=`，修复 [LOW-03]）
    let before = &bytes[..start];
    const PREFIXES: &[&[u8]] = &[
        b"user=",
        b"user ",
        b"username=",
        b"username ",
        b"logname=",
        b"for ",
        b"login ",
        b"/home/",
        b"/users/",
        b"\\users\\",
    ];
    PREFIXES.iter().any(|p| {
        before.len() >= p.len()
            && before[before.len() - p.len()..].eq_ignore_ascii_case(p)
    })
}

/// 标识符边界敏感的真实用户名原地脱敏（未命中时零分配/零拷贝，业务模式下对通用系统账号要求显式用户上下文，修复 [HIGH-02]）
fn redact_user_occurrences_in_place(
    input: &mut String,
    user: &str,
    mask: &str,
    mode: SanitizeMode,
) {
    if user.is_empty() || !input.contains(user) {
        return;
    }
    let bytes = input.as_bytes();
    let ubytes = user.as_bytes();
    let is_business = mode == SanitizeMode::BusinessOutput;
    let require_ctx = if is_business {
        user.len() <= 4 || is_common_system_username(user)
    } else {
        user.len() <= 2
    };
    let allow_quote_ctx = !is_business;
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if i + ubytes.len() <= bytes.len() && &bytes[i..i + ubytes.len()] == ubytes {
            let end = i + ubytes.len();
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
            if prev_ok
                && next_ok
                && (!require_ctx || has_user_identity_context(bytes, i, end, allow_quote_ctx))
            {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..i]);
                buf.push_str(mask);
                last_copied = end;
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    if let Some(mut buf) = out {
        buf.push_str(&input[last_copied..]);
        *input = buf;
    }
}

fn redact_user_occurrences_bytes_in_place(input: &mut Vec<u8>, user: &str, mask: &[u8]) {
    let ubytes = user.as_bytes();
    if ubytes.is_empty() {
        return;
    }
    let Some(first) = find_bytes(input, ubytes) else {
        return;
    };
    // 非 UTF-8 二进制载荷中，对 <= 4 字节短用户名或通用系统账号（如 `root`/`git`/`admin`）仅在显式用户上下文中替换
    let require_ctx = user.len() <= 4 || is_common_system_username(user);
    let mut out: Option<Vec<u8>> = None;
    let mut last_copied = 0usize;
    let mut i = first;
    while i + ubytes.len() <= input.len() {
        if &input[i..i + ubytes.len()] == ubytes {
            let end = i + ubytes.len();
            let prev_ok = i == 0 || !is_ident_byte(input[i - 1]);
            let next_ok = end == input.len() || !is_ident_byte(input[end]);
            if prev_ok && next_ok && (!require_ctx || has_user_identity_context(input, i, end, false)) {
                let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                buf.extend_from_slice(&input[last_copied..i]);
                buf.extend_from_slice(mask);
                last_copied = end;
                i = end;
                continue;
            }
            i += 1;
        } else if let Some(rel) = find_bytes(&input[i..], ubytes) {
            i += rel;
        } else {
            break;
        }
    }
    if let Some(mut buf) = out {
        buf.extend_from_slice(&input[last_copied..]);
        *input = buf;
    }
}

fn is_ipv6_token_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b':' || b == b'.'
}

fn match_ipv6_target(
    addr: std::net::Ipv6Addr,
    targets: &[(std::net::Ipv6Addr, &'static str)],
) -> Option<&'static str> {
    targets
        .iter()
        .find_map(|(t, mask)| (*t == addr).then_some(*mask))
}

/// 解析可能带有句末句号（`.`）、行尾冒号（`:`）、BSD `.port` 或非方括号 `:port` 的 IPv6 Token，
/// 命中 `targets` 时返回 `(IPv6 主体字节长度, 脱敏掩码)` 并保留尾部后缀供后续端口脱敏器处理（修复 [HIGH-01]）。
fn match_ipv6_token_with_suffix(
    token: &str,
    targets: &[(std::net::Ipv6Addr, &'static str)],
) -> Option<(usize, &'static str)> {
    if let Some(mask) = token
        .parse::<std::net::Ipv6Addr>()
        .ok()
        .and_then(|addr| match_ipv6_target(addr, targets))
    {
        return Some((token.len(), mask));
    }
    // 1. 先仅剥离尾随英文句号（保留 `2001:db8::` 合法尾部 `::`）
    let no_dots = token.trim_end_matches('.');
    if !no_dots.is_empty()
        && no_dots.len() < token.len()
        && let Some(mask) = no_dots
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .and_then(|addr| match_ipv6_target(addr, targets))
    {
        return Some((no_dots.len(), mask));
    }
    // 2. 再尝试剥离单个尾冒号（如 `2001:0db8::0001: refused` 或 `2001:0db8:::`）
    if let Some(no_colon) = no_dots.strip_suffix(':')
        && let Some(mask) = no_colon
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .and_then(|addr| match_ipv6_target(addr, targets))
    {
        return Some((no_colon.len(), mask));
    }
    // 3. 兼容 BSD/tcpdump/netstat `2001:0db8::0001.22` 或 `::ffff:192.0.2.1.22`
    if let Some((addr_part, port_part)) = no_dots.rsplit_once('.')
        && !port_part.is_empty()
        && port_part.len() <= 5
        && port_part.bytes().all(|b| b.is_ascii_digit())
        && port_part.parse::<u16>().is_ok_and(|p| p > 0)
        && let Some(mask) = addr_part
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .and_then(|addr| match_ipv6_target(addr, targets))
    {
        return Some((addr_part.len(), mask));
    }
    // 4. 兼容 Linux `ss`/日志中常见的非方括号 `2001:0db8::0001:2222`
    if let Some((addr_part, port_part)) = no_dots.rsplit_once(':')
        && !port_part.is_empty()
        && port_part.len() <= 5
        && port_part.bytes().all(|b| b.is_ascii_digit())
        && port_part.parse::<u16>().is_ok_and(|p| p > 0)
        && let Some(mask) = addr_part
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .and_then(|addr| match_ipv6_target(addr, targets))
    {
        return Some((addr_part.len(), mask));
    }
    None
}

/// 单趟扫描并脱敏等价于 `targets` 中任意 IPv6 的文本表示（支持句末标点与 `.port`/`:port` 后缀，未命中零分配，修复 [HIGH-01]）
fn redact_ipv6_equivalents_multi_in_place(
    input: &mut String,
    targets: &[(std::net::Ipv6Addr, &'static str)],
) {
    if targets.is_empty() || !input.contains(':') {
        return;
    }
    let bytes = input.as_bytes();
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ipv6_token_byte(bytes[i]) {
            let start = i;
            let mut colon_cnt = 0usize;
            while i < bytes.len() && is_ipv6_token_byte(bytes[i]) {
                if bytes[i] == b':' {
                    colon_cnt += 1;
                }
                i += 1;
            }
            if colon_cnt >= 2 {
                let full_slice = &input[start..i];
                if let Some((addr_len, mask)) = match_ipv6_token_with_suffix(full_slice, targets) {
                    let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                    buf.push_str(&input[last_copied..start]);
                    buf.push_str(mask);
                    buf.push_str(&full_slice[addr_len..]);
                    last_copied = i;
                    continue;
                }
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            i += ch.len_utf8();
        }
    }
    if let Some(mut buf) = out {
        buf.push_str(&input[last_copied..]);
        *input = buf;
    }
}

fn redact_ipv6_equivalents_bytes_multi_in_place(
    input: &mut Vec<u8>,
    targets: &[(std::net::Ipv6Addr, &'static str)],
) {
    if targets.is_empty() || !input.contains(&b':') {
        return;
    }
    let mut out: Option<Vec<u8>> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        if is_ipv6_token_byte(input[i]) {
            let start = i;
            let mut colon_cnt = 0usize;
            while i < input.len() && is_ipv6_token_byte(input[i]) {
                if input[i] == b':' {
                    colon_cnt += 1;
                }
                i += 1;
            }
            if colon_cnt >= 2
                && let Ok(s) = std::str::from_utf8(&input[start..i])
                && let Some((addr_len, mask)) = match_ipv6_token_with_suffix(s, targets)
            {
                let buf = out.get_or_insert_with(|| Vec::with_capacity(input.len()));
                buf.extend_from_slice(&input[last_copied..start]);
                buf.extend_from_slice(mask.as_bytes());
                buf.extend_from_slice(&s.as_bytes()[addr_len..]);
                last_copied = i;
                continue;
            }
        } else {
            i += 1;
        }
    }
    if let Some(mut buf) = out {
        buf.extend_from_slice(&input[last_copied..]);
        *input = buf;
    }
}

fn has_redacted_endpoint_prefix(before: &[u8]) -> bool {
    const ENDPOINT_TAGS: &[&[u8]] = &[
        b"<redacted-host>",
        b"[<redacted-host>]",
        b"<redacted-proxy>",
        b"[<redacted-proxy>]",
    ];
    ENDPOINT_TAGS.iter().any(|tag| before.ends_with(tag))
}

fn replace_ascii_ci_non_digit_boundary_bytes_in_place(
    input: &mut Vec<u8>,
    needle: &[u8],
    replacement: &[u8],
) {
    if needle.is_empty() || needle.len() > input.len() {
        return;
    }
    let Some(first) = find_bytes_ascii_ci(input, needle) else {
        return;
    };
    let mut rebuilt: Option<Vec<u8>> = None;
    let mut last_copied = 0usize;
    let mut i = first;
    while i + needle.len() <= input.len() {
        if input[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let end = i + needle.len();
            let next_is_digit = end < input.len() && input[end].is_ascii_digit();
            if !next_is_digit {
                let buf = rebuilt.get_or_insert_with(|| Vec::with_capacity(input.len()));
                buf.extend_from_slice(&input[last_copied..i]);
                buf.extend_from_slice(replacement);
                last_copied = end;
                i = end;
                continue;
            }
            i += 1;
        } else if let Some(rel) = find_bytes_ascii_ci(&input[i..], needle) {
            i += rel;
        } else {
            break;
        }
    }
    if let Some(mut buf) = rebuilt {
        buf.extend_from_slice(&input[last_copied..]);
        *input = buf;
    }
}

fn replace_ascii_ci_non_digit_boundary_str_in_place(
    input: &mut String,
    needle: &str,
    replacement: &str,
) {
    if needle.is_empty() || needle.len() > input.len() {
        return;
    }
    if find_bytes_ascii_ci(input.as_bytes(), needle.as_bytes()).is_none() {
        return;
    }
    let mut raw = std::mem::take(input).into_bytes();
    replace_ascii_ci_non_digit_boundary_bytes_in_place(
        &mut raw,
        needle.as_bytes(),
        replacement.as_bytes(),
    );
    *input = String::from_utf8(raw)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
}

/// 跨字节流的单主机敏感内容脱敏（委托全量脱敏实现）
pub fn sanitize_bytes(raw: &[u8], host: &RelayHost) -> Vec<u8> {
    sanitize_bytes_all(raw, std::slice::from_ref(host))
}

/// 跨全部受管主机配置的字节流脱敏（供 MCP `ssh_download` 的 Base64 / 本地落盘分支复用：
/// 防跨主机真实地址与凭据横向泄露，同时未命中零拷贝并要求端口显式上下文，修复 [HIGH-01] / [HIGH-02]）
pub fn sanitize_bytes_all(raw: &[u8], hosts: &[RelayHost]) -> Vec<u8> {
    if let Ok(text) = std::str::from_utf8(raw) {
        return sanitize_output_all(text, hosts).into_bytes();
    }

    let mut out = redact_pem_blocks_bytes(raw);
    if hosts.is_empty() {
        return out;
    }
    let collected = collect_hosts_secret_replacements(hosts, 2, SanitizeMode::BusinessOutput);
    for (needle, mask, case_insensitive) in &collected.strings {
        if needle.is_empty() {
            continue;
        }
        if *case_insensitive {
            replace_bytes_ascii_ci_in_place(&mut out, needle.as_bytes(), mask.as_bytes());
        } else {
            replace_bytes_all_in_place(&mut out, needle.as_bytes(), mask.as_bytes());
        }
    }
    for (needle, mask) in &collected.loopback_host_ports {
        replace_ascii_ci_non_digit_boundary_bytes_in_place(
            &mut out,
            needle.as_bytes(),
            mask.as_bytes(),
        );
    }
    redact_ipv6_equivalents_bytes_multi_in_place(&mut out, &collected.ipv6_targets);
    for user in &collected.users {
        redact_user_occurrences_bytes_in_place(&mut out, user, b"<redacted-user>");
    }
    for &port in &collected.real_ports {
        redact_port_occurrences_bytes_in_place(&mut out, port, b"<redacted-port>");
    }
    for &pp in &collected.proxy_ports {
        redact_port_occurrences_bytes_in_place(&mut out, pp, b"<redacted-proxy-port>");
    }
    out
}

#[inline]
fn find_bytes_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return None;
    }
    let first_lo = needle[0].to_ascii_lowercase();
    let first_hi = needle[0].to_ascii_uppercase();
    let last_idx = nlen - 1;
    let last_lo = needle[last_idx].to_ascii_lowercase();
    let last_hi = needle[last_idx].to_ascii_uppercase();
    let end = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= end {
        let b = haystack[i];
        if b == first_lo || b == first_hi {
            let tail = haystack[i + last_idx];
            if (tail == last_lo || tail == last_hi)
                && haystack[i..i + nlen].eq_ignore_ascii_case(needle)
            {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn replace_ascii_case_insensitive_in_place(input: &mut String, needle: &str, replacement: &str) {
    if needle.is_empty() || needle.len() > input.len() {
        return;
    }
    let in_bytes = input.as_bytes();
    let n_bytes = needle.as_bytes();
    let Some(first) = find_bytes_ascii_ci(in_bytes, n_bytes) else {
        return;
    };
    let mut out = Vec::with_capacity(in_bytes.len());
    let mut cursor = 0usize;
    let mut next_match = Some(first);
    while let Some(rel) = next_match {
        let pos = cursor + rel;
        out.extend_from_slice(&in_bytes[cursor..pos]);
        out.extend_from_slice(replacement.as_bytes());
        cursor = pos + n_bytes.len();
        next_match = find_bytes_ascii_ci(&in_bytes[cursor..], n_bytes);
    }
    out.extend_from_slice(&in_bytes[cursor..]);
    *input =
        String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
}

fn replace_bytes_ascii_ci_in_place(input: &mut Vec<u8>, needle: &[u8], replacement: &[u8]) {
    if needle.is_empty() || needle.len() > input.len() {
        return;
    }
    let Some(first) = find_bytes_ascii_ci(input, needle) else {
        return;
    };
    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut next_match = Some(first);
    while let Some(rel) = next_match {
        let pos = cursor + rel;
        out.extend_from_slice(&input[cursor..pos]);
        out.extend_from_slice(replacement);
        cursor = pos + needle.len();
        next_match = find_bytes_ascii_ci(&input[cursor..], needle);
    }
    out.extend_from_slice(&input[cursor..]);
    *input = out;
}

fn redact_port_occurrences_bytes_in_place(input: &mut Vec<u8>, port: u16, mask: &[u8]) {
    if port == 0 {
        return;
    }
    let port_str = port.to_string();
    let pbytes = port_str.as_bytes();

    // 非 UTF-8 二进制载荷中，`:port` / `.port` 仅在紧跟已脱敏主机/代理占位符时替换，
    // 防止任意二进制字节流中的 `:22` / `:8080` 被误篡改（修复 [HIGH-02]）
    for sep in *b":." {
        let mut sep_needle = Vec::with_capacity(1 + pbytes.len());
        sep_needle.push(sep);
        sep_needle.extend_from_slice(pbytes);
        let Some(first) = find_bytes(input, &sep_needle) else {
            continue;
        };
        let mut rebuilt: Option<Vec<u8>> = None;
        let mut last_copied = 0usize;
        let mut i = first;
        while i + sep_needle.len() <= input.len() {
            if &input[i..i + sep_needle.len()] == sep_needle.as_slice() {
                let end = i + sep_needle.len();
                let next_is_digit = end < input.len() && input[end].is_ascii_digit();
                if !next_is_digit && has_redacted_endpoint_prefix(&input[..i]) {
                    let buf = rebuilt.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    buf.extend_from_slice(&input[last_copied..i]);
                    buf.push(sep);
                    buf.extend_from_slice(mask);
                    last_copied = end;
                    i = end;
                    continue;
                }
                i += 1;
            } else if let Some(rel) = find_bytes(&input[i..], &sep_needle) {
                i += rel;
            } else {
                break;
            }
        }
        if let Some(mut buf) = rebuilt {
            buf.extend_from_slice(&input[last_copied..]);
            *input = buf;
        }
    }

    if port == 22 {
        return;
    }
    for prefix in [b"port ".as_slice(), b"port=".as_slice()] {
        let mut needle = Vec::with_capacity(prefix.len() + pbytes.len());
        needle.extend_from_slice(prefix);
        needle.extend_from_slice(pbytes);
        let Some(first) = find_bytes_ascii_ci(input, &needle) else {
            continue;
        };
        let mut rebuilt: Option<Vec<u8>> = None;
        let mut last_copied = 0usize;
        let mut j = first;
        while j + needle.len() <= input.len() {
            if input[j..j + needle.len()].eq_ignore_ascii_case(&needle) {
                let end = j + needle.len();
                let next_is_digit = end < input.len() && input[end].is_ascii_digit();
                if !next_is_digit {
                    let buf = rebuilt.get_or_insert_with(|| Vec::with_capacity(input.len()));
                    buf.extend_from_slice(&input[last_copied..j + prefix.len()]);
                    buf.extend_from_slice(mask);
                    last_copied = end;
                    j = end;
                    continue;
                }
                j += 1;
            } else if let Some(rel) = find_bytes_ascii_ci(&input[j..], &needle) {
                j += rel;
            } else {
                break;
            }
        }
        if let Some(mut buf) = rebuilt {
            buf.extend_from_slice(&input[last_copied..]);
            *input = buf;
        }
    }
}

#[inline]
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last_idx = nlen - 1;
    let last = needle[last_idx];
    let mut offset = 0usize;
    let limit = haystack.len() - nlen + 1;
    while offset < limit {
        let rel = haystack[offset..limit].iter().position(|&b| b == first)?;
        let pos = offset + rel;
        if haystack[pos + last_idx] == last && &haystack[pos..pos + nlen] == needle {
            return Some(pos);
        }
        offset = pos + 1;
    }
    None
}

fn replace_bytes_all_in_place(input: &mut Vec<u8>, needle: &[u8], replacement: &[u8]) {
    if needle.is_empty() || needle.len() > input.len() {
        return;
    }
    let Some(first) = find_bytes(input, needle) else {
        return;
    };
    let mut out = Vec::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut next_match = Some(first);
    while let Some(rel) = next_match {
        let pos = cursor + rel;
        out.extend_from_slice(&input[cursor..pos]);
        out.extend_from_slice(replacement);
        cursor = pos + needle.len();
        next_match = find_bytes(&input[cursor..], needle);
    }
    out.extend_from_slice(&input[cursor..]);
    *input = out;
}

fn redact_pem_blocks_bytes(raw: &[u8]) -> Vec<u8> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";
    const PRIV_TAG: &[u8] = b"PRIVATE KEY";
    const MASK: &[u8] = b"<redacted-private-key>";

    if find_bytes(raw, BEGIN).is_none() {
        return raw.to_vec();
    }

    let mut out = raw.to_vec();
    let mut cursor = 0usize;
    while let Some(rel_start) = find_bytes(&out[cursor..], BEGIN) {
        let start = cursor + rel_start;
        let header_search = start + BEGIN.len();
        let header_end = find_bytes(&out[header_search..], DASHES)
            .map(|r| header_search + r + DASHES.len());
        let header_is_private = header_end
            .is_some_and(|he| find_bytes(&out[start..he], PRIV_TAG).is_some());

        if let Some(end_rel) = find_bytes(&out[start..], END) {
            let end_search = start + end_rel + END.len();
            if let Some(dash_rel) = find_bytes(&out[end_search..], DASHES) {
                let block_end = end_search + dash_rel + DASHES.len();
                if find_bytes(&out[start..block_end], PRIV_TAG).is_some() {
                    out.splice(start..block_end, MASK.iter().copied());
                    cursor = start + MASK.len();
                } else {
                    cursor = block_end;
                }
                continue;
            }
        }

        if header_is_private {
            out.splice(start..out.len(), MASK.iter().copied());
            break;
        }
        cursor = header_end.unwrap_or(start + BEGIN.len());
    }
    out
}

/// 跨受管主机配置的统一文本脱敏核心（未命中零分配、单趟 IPv6 扫描、按模式精确区分报错脱敏与业务输出脱敏）
fn sanitize_str_with_mode(raw: &str, hosts: &[RelayHost], mode: SanitizeMode) -> String {
    let mut out = redact_pem_blocks(raw);
    if hosts.is_empty() {
        return out;
    }
    let collected = collect_hosts_secret_replacements(hosts, 1, mode);
    for (needle, mask, case_insensitive) in &collected.strings {
        if needle.is_empty() {
            continue;
        }
        if *case_insensitive {
            replace_ascii_case_insensitive_in_place(&mut out, needle, mask);
        } else if out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), mask);
        }
    }
    for (needle, mask) in &collected.loopback_host_ports {
        replace_ascii_ci_non_digit_boundary_str_in_place(&mut out, needle, mask);
    }
    redact_ipv6_equivalents_multi_in_place(&mut out, &collected.ipv6_targets);
    for user in &collected.users {
        redact_user_occurrences_in_place(&mut out, user, "<redacted-user>", mode);
    }
    for &port in &collected.real_ports {
        redact_port_occurrences_in_place(&mut out, port, "<redacted-port>", mode);
    }
    for &pp in &collected.proxy_ports {
        redact_port_occurrences_in_place(&mut out, pp, "<redacted-proxy-port>", mode);
    }
    out
}

fn redact_pem_blocks(raw: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";
    const DASHES: &str = "-----";
    const MASK: &str = "<redacted-private-key>";

    let mut out = raw.to_string();
    if !out.contains(BEGIN) {
        return out;
    }
    let mut cursor = 0usize;
    while let Some(rel_start) = out[cursor..].find(BEGIN) {
        let start = cursor + rel_start;
        let header_search = start + BEGIN.len();
        let header_end = out[header_search..]
            .find(DASHES)
            .map(|rel| header_search + rel + DASHES.len());
        let header_is_private = header_end
            .is_some_and(|he| out[start..he].contains("PRIVATE KEY"));

        if let Some(end_marker_rel) = out[start..].find(END) {
            let end_search = start + end_marker_rel + END.len();
            if let Some(end_dashes_rel) = out[end_search..].find(DASHES) {
                let block_end = end_search + end_dashes_rel + DASHES.len();
                if out[start..block_end].contains("PRIVATE KEY") {
                    out.replace_range(start..block_end, MASK);
                    cursor = start + MASK.len();
                } else {
                    cursor = block_end;
                }
                continue;
            }
        }

        // 若输出在私钥块中间被截断（缺失 -----END ），依然强制抹除尾部防泄露
        if header_is_private {
            out.replace_range(start..out.len(), MASK);
            break;
        }
        cursor = header_end.unwrap_or(start + BEGIN.len());
    }
    out
}

/// 端口脱敏：校验右边界非数字且未命中零分配；业务输出模式下 `:port`/`.port` 仅在紧跟脱敏主机占位符时替换，
/// 且跳过默认端口 22 的独立 `Port 22` 替换，防止篡改时间戳/MAC/代码行号/sshd_config（修复 [HIGH-02]）
fn redact_port_occurrences_in_place(
    input: &mut String,
    port: u16,
    mask: &str,
    mode: SanitizeMode,
) {
    if port == 0 {
        return;
    }
    let port_str = port.to_string();
    if !input.contains(&port_str) {
        return;
    }

    let is_business = mode == SanitizeMode::BusinessOutput;
    const PREFIXES: &[&str] = &[
        ":",
        ".",
        "port ",
        "Port ",
        "PORT ",
        "port=",
        "Port=",
        "PORT=",
        "端口 ",
        "端口:",
        "端口: ",
    ];
    for &prefix in PREFIXES {
        if is_business && port == 22 && prefix != ":" && prefix != "." {
            continue;
        }
        let needle = format!("{}{}", prefix, port_str);
        if !input.contains(&needle) {
            continue;
        }
        let nbytes = needle.as_bytes();
        let bytes = input.as_bytes();
        let mut rebuilt: Option<String> = None;
        let mut last_copied = 0usize;
        let mut i = 0usize;
        while let Some(rel) = input[i..].find(&needle) {
            let pos = i + rel;
            let end = pos + nbytes.len();
            let next_is_digit = end < bytes.len() && bytes[end].is_ascii_digit();
            let prefix_allowed = if prefix == "." || (prefix == ":" && is_business) {
                has_redacted_endpoint_prefix(&bytes[..pos])
            } else {
                true
            };
            if !next_is_digit && prefix_allowed {
                let buf = rebuilt.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..pos + prefix.len()]);
                buf.push_str(mask);
                last_copied = end;
                i = end;
            } else {
                i = pos + 1;
                while i < bytes.len() && !input.is_char_boundary(i) {
                    i += 1;
                }
            }
        }
        if let Some(mut buf) = rebuilt {
            buf.push_str(&input[last_copied..]);
            *input = buf;
        }
    }

    // 仅在单主机错误消息模式下对 >= 1000 高位端口做无上下文独立数字脱敏，避免跨全库污染日期（如 2026）/PID/JSON 数值
    if mode == SanitizeMode::SingleHostError && port >= 1000 && input.contains(&port_str) {
        let bytes = input.as_bytes();
        let pbytes = port_str.as_bytes();
        let mut rebuilt: Option<String> = None;
        let mut last_copied = 0usize;
        let mut i = 0usize;
        while let Some(rel) = input[i..].find(&port_str) {
            let pos = i + rel;
            let prev_is_digit = pos > 0 && bytes[pos - 1].is_ascii_digit();
            let next_idx = pos + pbytes.len();
            let next_is_digit = next_idx < bytes.len() && bytes[next_idx].is_ascii_digit();
            if !prev_is_digit && !next_is_digit {
                let buf = rebuilt.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..pos]);
                buf.push_str(mask);
                last_copied = next_idx;
                i = next_idx;
            } else {
                i = pos + 1;
            }
        }
        if let Some(mut buf) = rebuilt {
            buf.push_str(&input[last_copied..]);
            *input = buf;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ProxyConfig;

    /// 模拟远端真实 SSH 服务器（用于端到端测试 AgentGate 的认证隔离与命令转发）
    struct MockRemoteSshServer {
        expected_user: String,
        expected_password: String,
    }

    impl server::Handler for MockRemoteSshServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == self.expected_user && password == self.expected_password {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<ServerMsg>,
            reply: server::ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            drop(channel);
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let cmd = String::from_utf8_lossy(data);
            let _ = session.channel_success(channel);
            let handle = session.handle();
            let response = format!("REMOTE_EXEC_OK:{}\n", cmd.trim());
            let _ = handle.data(channel, Bytes::from(response)).await;
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(Pty, u32)],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let _ = session.channel_success(channel);
            Ok(())
        }

        async fn env_request(
            &mut self,
            channel: ChannelId,
            _variable_name: &str,
            _variable_value: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            // 模拟 Debian sshd 默认拒绝未在 AcceptEnv 中的环境变量
            let _ = session.channel_failure(channel);
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let _ = session.channel_success(channel);
            let handle = session.handle();
            let _ = handle.data(channel, Bytes::from("SHELL_READY$ ")).await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if name == "mock_sftp" {
                let _ = session.channel_success(channel);
                let handle = session.handle();
                let _ = handle.data(channel, Bytes::from("SFTP_READY\n")).await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            } else {
                let _ = session.channel_failure(channel);
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let input = String::from_utf8_lossy(data);
            let handle = session.handle();
            let reply = format!("ECHO:{}", input);
            let _ = handle.data(channel, Bytes::from(reply)).await;
            if input.contains("exit") {
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_end_to_end_ssh_relay_with_ephemeral_password_and_dedicated_key() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(20),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });

        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "real_prod_root".to_string(),
                        expected_password: "RealRootPassword#2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let host = RelayHost {
            id: Uuid::new_v4(),
            codename: "cobalt-nexus-01".to_string(),
            label: "模拟远端测试机".to_string(),
            group: String::new(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 0,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: "127.0.0.1".to_string(),
            real_port: remote_port,
            real_user: "real_prod_root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "RealRootPassword#2026".to_string(),
            },
            proxy: ProxyConfig::None,
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: RelayHost::now_str(),
            updated_at: RelayHost::now_str(),
        };

        let temp_password = RelayHost::generate_ephemeral_password();
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let control = start_host_relay(
            host.clone(),
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(temp_password.clone()),
                dedicated_pubkey: None,
            },
            event_tx,
        )
        .await
        .expect("start host relay");

        assert!(control.local_port > 0);
        assert_ne!(control.local_port, remote_port);

        let client_cfg = Arc::new(client::Config::default());
        let mut bad_session = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect local relay");
        let bad_auth = bad_session
            .authenticate_password("cobalt-nexus-01", "wrong-password")
            .await
            .expect("bad auth call");
        assert!(!bad_auth.success());

        let mut good_session = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect local relay 2");
        let good_auth = good_session
            .authenticate_password("cobalt-nexus-01", &temp_password)
            .await
            .expect("good auth call");
        assert!(good_auth.success());

        let mut channel = good_session
            .channel_open_session()
            .await
            .expect("open session channel");
        channel
            .exec(true, b"uname -a")
            .await
            .expect("send exec request");

        let mut stdout_buf = Vec::new();
        let mut exit_code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout_buf.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(
            String::from_utf8_lossy(&stdout_buf),
            "REMOTE_EXEC_OK:uname -a\n"
        );
        assert_eq!(exit_code, Some(0));

        let dedicated_priv =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("gen ed25519");
        let dedicated_pub = dedicated_priv.public_key().clone();
        control.update_credentials(LiveCredentials {
            mode: AgentAuthMode::DedicatedKey,
            temp_password: None,
            dedicated_pubkey: Some(dedicated_pub),
        });

        let mut key_session = client::connect(
            client_cfg,
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect local relay with key");
        let key_auth = key_session
            .authenticate_publickey(
                "cobalt-nexus-01",
                PrivateKeyWithHashAlg::new(Arc::new(dedicated_priv), None),
            )
            .await
            .expect("pubkey auth");
        assert!(key_auth.success());

        let mut chan2 = key_session.channel_open_session().await.expect("open chan2");
        chan2.exec(true, b"whoami").await.expect("exec whoami");
        let mut out2 = Vec::new();
        while let Some(msg) = chan2.wait().await {
            match msg {
                ChannelMsg::Data { data } => out2.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(String::from_utf8_lossy(&out2), "REMOTE_EXEC_OK:whoami\n");

        // 验证交互式 PTY + env + Shell + 双向终端流不会卡死
        let mut shell_chan = key_session
            .channel_open_session()
            .await
            .expect("open interactive shell chan");
        shell_chan
            .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
            .await
            .expect("request pty");
        shell_chan
            .set_env(false, "LANG", "zh_CN.UTF-8")
            .await
            .expect("set env");
        shell_chan
            .request_shell(true)
            .await
            .expect("request shell");
        shell_chan
            .data(&b"hello_pty\nexit\n"[..])
            .await
            .expect("send interactive input");

        let mut shell_out = Vec::new();
        let mut got_pty_success = 0usize;
        while let Some(msg) = timeout(Duration::from_secs(3), shell_chan.wait())
            .await
            .expect("interactive shell should not hang")
        {
            match msg {
                ChannelMsg::Success => got_pty_success += 1,
                ChannelMsg::Data { data } => shell_out.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(got_pty_success, 2, "both pty-req and shell should receive CHANNEL_SUCCESS");
        let shell_str = String::from_utf8_lossy(&shell_out);
        assert!(shell_str.contains("SHELL_READY$ "));
        assert!(shell_str.contains("ECHO:hello_pty"));

        control.stop();
    }

    #[tokio::test]
    async fn test_credential_hot_rotation_username_isolation_and_error_sanitization() {
        // 1. 验证错误日志脱敏绝不泄露真实 IP、真实用户名和真实密码
        let host = RelayHost {
            id: Uuid::new_v4(),
            codename: "cipher-harbor-05".to_string(),
            label: "生产核心节点".to_string(),
            group: String::new(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 0,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: "10.96.1.104".to_string(),
            real_port: 22,
            real_user: "prod_super_admin".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "UltraSecretProdPwd!2026".to_string(),
            },
            proxy: ProxyConfig::Socks5 {
                host: "10.0.99.88".to_string(),
                port: 1080,
                username: Some("corp_socks_u".to_string()),
                password: Some("corp_socks_p".to_string()),
            },
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: RelayHost::now_str(),
            updated_at: RelayHost::now_str(),
        };
        let raw_err =
            "Failed to authenticate prod_super_admin@10.96.1.104 via proxy corp_socks_u:corp_socks_p@10.0.99.88 with UltraSecretProdPwd!2026";
        let sanitized = sanitize_error(raw_err, &host);
        assert!(!sanitized.contains("10.96.1.104"));
        assert!(!sanitized.contains("prod_super_admin"));
        assert!(!sanitized.contains("UltraSecretProdPwd!2026"));
        assert!(!sanitized.contains("10.0.99.88"));
        assert!(!sanitized.contains("corp_socks_u"));
        assert!(!sanitized.contains("corp_socks_p"));
        assert!(sanitized.contains("<redacted-host>"));
        assert!(sanitized.contains("<redacted-user>"));
        assert!(sanitized.contains("<redacted-secret>"));
        assert!(sanitized.contains("<redacted-proxy>"));

        // 2. 验证真实用户名无法登录本地中转端口，以及临时密码热轮换后旧密码立即失效
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "prod_super_admin".to_string(),
                        expected_password: "UltraSecretProdPwd!2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let mut relay_host = host.clone();
        relay_host.real_host = "127.0.0.1".to_string();
        relay_host.real_port = remote_port;
        relay_host.proxy = ProxyConfig::None;

        let pwd_v1 = RelayHost::generate_ephemeral_password();
        let pwd_v2 = RelayHost::generate_ephemeral_password();
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let control = start_host_relay(
            relay_host,
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(pwd_v1.clone()),
                dedicated_pubkey: None,
            },
            event_tx,
        )
        .await
        .expect("start relay");

        let client_cfg = Arc::new(client::Config::default());

        // 使用真实用户名 prod_super_admin + 正确的临时密码，必须被本地中转拒绝
        let mut wrong_user_sess = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect wrong user");
        let wrong_user_auth = wrong_user_sess
            .authenticate_password("prod_super_admin", &pwd_v1)
            .await
            .expect("auth wrong user");
        assert!(!wrong_user_auth.success());

        // 使用通用用户名 agent + 正确的临时密码，同样必须被拒绝（仅允许唯一 codename）
        let mut agent_user_sess = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect agent user");
        let agent_user_auth = agent_user_sess
            .authenticate_password("agent", &pwd_v1)
            .await
            .expect("auth agent user");
        assert!(!agent_user_auth.success());

        // 热轮换临时密码为 pwd_v2
        control.update_credentials(LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some(pwd_v2.clone()),
            dedicated_pubkey: None,
        });

        // 旧临时密码 pwd_v1 必须立即失效
        let mut old_pwd_sess = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect old pwd");
        let old_pwd_auth = old_pwd_sess
            .authenticate_password("cipher-harbor-05", &pwd_v1)
            .await
            .expect("auth old pwd");
        assert!(!old_pwd_auth.success());

        // 新临时密码 pwd_v2 立即生效
        let mut new_pwd_sess = client::connect(
            client_cfg,
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect new pwd");
        let new_pwd_auth = new_pwd_sess
            .authenticate_password("cipher-harbor-05", &pwd_v2)
            .await
            .expect("auth new pwd");
        assert!(new_pwd_auth.success());

        control.stop();
    }

    #[tokio::test]
    async fn test_real_system_openssh_cli_via_socks5_proxy_end_to_end() {
        use crate::storage::EncryptedStorage;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        // 1. 启动模拟远端真实 SSH 主机
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "hidden_real_root".to_string(),
                        expected_password: "HiddenRealPassword!2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        // 2. 启动本地模拟 SOCKS5 代理服务器（带用户名密码认证）
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks5");
        let socks_port = socks_listener.local_addr().expect("socks5 addr").port();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = socks_listener.accept().await {
                tokio::spawn(async move {
                    let mut greeting = [0u8; 4];
                    if client.read_exact(&mut greeting).await.is_err() {
                        return;
                    }
                    let _ = client.write_all(&[0x05, 0x02]).await;
                    let mut ver = [0u8; 1];
                    let _ = client.read_exact(&mut ver).await;
                    let mut ulen = [0u8; 1];
                    let _ = client.read_exact(&mut ulen).await;
                    let mut ubuf = vec![0u8; ulen[0] as usize];
                    let _ = client.read_exact(&mut ubuf).await;
                    let mut plen = [0u8; 1];
                    let _ = client.read_exact(&mut plen).await;
                    let mut pbuf = vec![0u8; plen[0] as usize];
                    let _ = client.read_exact(&mut pbuf).await;
                    if ubuf != b"proxy_u" || pbuf != b"proxy_p" {
                        let _ = client.write_all(&[0x01, 0x01]).await;
                        return;
                    }
                    let _ = client.write_all(&[0x01, 0x00]).await;

                    let mut req = [0u8; 10];
                    if client.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let port = u16::from_be_bytes([req[8], req[9]]);
                    if let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", port)).await {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });

        // 3. 使用 EncryptedStorage 生成 0600 专用 Ed25519 密钥并启动 AgentGate 中转
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp_dir.path()).expect("storage");
        let mut host = RelayHost {
            id: Uuid::new_v4(),
            codename: "titan-sentry-07".to_string(),
            label: "SOCKS5 全链路测试机".to_string(),
            group: String::new(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 0,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: "127.0.0.1".to_string(),
            real_port: remote_port,
            real_user: "hidden_real_root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "HiddenRealPassword!2026".to_string(),
            },
            proxy: ProxyConfig::Socks5 {
                host: "127.0.0.1".to_string(),
                port: socks_port,
                username: Some("proxy_u".to_string()),
                password: Some("proxy_p".to_string()),
            },
            agent_auth_mode: AgentAuthMode::DedicatedKey,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: RelayHost::now_str(),
            updated_at: RelayHost::now_str(),
        };
        let (key_path, _) = storage
            .ensure_dedicated_agent_key(&mut host, false)
            .expect("ensure key");
        let priv_key = PrivateKey::from_openssh(
            host.dedicated_key_openssh_pem.as_deref().expect("pem"),
        )
        .expect("parse key");

        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let control = start_host_relay(
            host.clone(),
            LiveCredentials {
                mode: AgentAuthMode::DedicatedKey,
                temp_password: None,
                dedicated_pubkey: Some(priv_key.public_key().clone()),
            },
            event_tx,
        )
        .await
        .expect("start relay");

        // 4. 调用操作系统真实的 `ssh` 命令连接本地中转端口并执行远端命令
        let null_dev = crate::prompt_tpl::platform_null_known_hosts();
        let local_port = control.local_port;
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new("ssh")
                .args([
                    "-i",
                    &key_path.to_string_lossy(),
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    &format!("UserKnownHostsFile={}", null_dev),
                    "-p",
                    &local_port.to_string(),
                    "titan-sentry-07@127.0.0.1",
                    "hostname && id",
                ])
                .output()
                .expect("run system ssh binary")
        })
        .await
        .expect("join ssh task");

        assert!(
            output.status.success(),
            "system ssh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout, "REMOTE_EXEC_OK:hostname && id\n");

        control.stop();
    }

    #[tokio::test]
    async fn test_upstream_host_key_tofu_pinning_and_mitm_rejection() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let legitimate_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("legit key");
        let expected_pubkey_openssh = legitimate_key
            .public_key()
            .to_openssh()
            .expect("legit pubkey openssh");

        let remote_cfg = Arc::new(server::Config {
            keys: vec![legitimate_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "root".to_string(),
                        expected_password: "RootPass!2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let host = RelayHost {
            id: Uuid::new_v4(),
            codename: "tofu-guard-01".to_string(),
            label: "TOFU 测试节点".to_string(),
            group: String::new(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 0,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: "127.0.0.1".to_string(),
            real_port: remote_port,
            real_user: "root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "RootPass!2026".to_string(),
            },
            proxy: ProxyConfig::None,
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: RelayHost::now_str(),
            updated_at: RelayHost::now_str(),
        };

        let temp_pwd = RelayHost::generate_ephemeral_password();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let control = start_host_relay(
            host.clone(),
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(temp_pwd.clone()),
                dedicated_pubkey: None,
            },
            event_tx,
        )
        .await
        .expect("start relay");

        let client_cfg = Arc::new(client::Config::default());
        let mut sess1 = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect 1");
        let auth1 = sess1
            .authenticate_password("tofu-guard-01", &temp_pwd)
            .await
            .expect("auth 1");
        assert!(auth1.success());
        let mut chan1 = sess1.channel_open_session().await.expect("open chan 1");
        chan1.exec(true, b"echo tofu").await.expect("exec 1");
        while let Some(msg) = chan1.wait().await {
            if matches!(msg, ChannelMsg::Close) {
                break;
            }
        }

        // 验证首次连接已自动绑定远端主机公钥并通过事件发出
        let pinned_in_live = control
            .live_host
            .read()
            .expect("read live_host")
            .pinned_host_key_openssh
            .clone();
        assert_eq!(pinned_in_live.as_deref(), Some(expected_pubkey_openssh.as_str()));

        let mut saw_pin_event = false;
        while let Ok(ev) = event_rx.try_recv() {
            if let RelayEvent::HostKeyPinned { pubkey_openssh, .. } = ev {
                assert_eq!(pubkey_openssh, expected_pubkey_openssh);
                saw_pin_event = true;
            }
        }
        assert!(saw_pin_event, "应当触发 HostKeyPinned 事件");

        // 篡改已绑定的主机公钥为另一把伪造密钥，验证下次连接被 check_server_key 阻断
        let fake_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("fake key");
        let mut tampered_host = control.live_host.read().expect("read").clone();
        tampered_host.pinned_host_key_openssh =
            Some(fake_key.public_key().to_openssh().expect("fake openssh"));
        control.update_host(tampered_host);

        let mut sess2 = client::connect(
            client_cfg,
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect 2");
        let _ = sess2
            .authenticate_password("tofu-guard-01", &temp_pwd)
            .await;
        let chan2_res = sess2.channel_open_session().await;
        assert!(
            chan2_res.is_err(),
            "当远端主机公钥与已绑定指纹不匹配时，必须拒绝建立会话通道"
        );

        control.stop();
    }

    #[tokio::test]
    async fn test_non_loopback_bind_rejected_and_direct_tcpip_blocked() {
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let mut bad_host = RelayHost::new_template(0);
        bad_host.local_bind_host = "0.0.0.0".to_string();
        bad_host.local_port = 0;
        let err_res = start_host_relay(
            bad_host,
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some("test-pwd".to_string()),
                dedicated_pubkey: None,
            },
            event_tx.clone(),
        )
        .await;
        assert!(
            err_res.is_err(),
            "绑定 0.0.0.0 非回环地址必须在启动层被强制拦截"
        );

        // 启动合法回环监听并验证 direct-tcpip 被 AdministrativelyProhibited 拦截
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "root".to_string(),
                        expected_password: "RootPass!2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let mut host = RelayHost::new_template(1);
        host.codename = "guard-tcpip-01".to_string();
        host.local_bind_host = "127.0.0.1".to_string();
        host.local_port = 0;
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "root".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "RootPass!2026".to_string(),
        };

        let temp_pwd = RelayHost::generate_ephemeral_password();
        let control = start_host_relay(
            host,
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(temp_pwd.clone()),
                dedicated_pubkey: None,
            },
            event_tx,
        )
        .await
        .expect("start loopback relay");

        let client_cfg = Arc::new(client::Config::default());
        let mut sess = client::connect(
            client_cfg,
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect relay");
        let auth = sess
            .authenticate_password("guard-tcpip-01", &temp_pwd)
            .await
            .expect("auth");
        assert!(auth.success());

        let tcpip_res = sess
            .channel_open_direct_tcpip("169.254.169.254", 80, "127.0.0.1", 55123)
            .await;
        assert!(
            tcpip_res.is_err(),
            "Agent 发起的 direct-tcpip 端口转发必须被默认拦截"
        );

        // 模拟 MobaXterm 连接序列：在同一会话通道连续发送 pty-req (want_reply=1) -> x11-req (want_reply=1) -> shell (want_reply=1)
        // 验证 x11-req 立即返回 CHANNEL_FAILURE，不会吞掉后续 shell 的 CHANNEL_SUCCESS，且交互式输入输出不卡死
        let mut moba_chan = sess
            .channel_open_session()
            .await
            .expect("open mobaxterm session");
        moba_chan
            .request_pty(true, "xterm", 120, 36, 0, 0, &[])
            .await
            .expect("moba pty-req");
        moba_chan
            .request_x11(true, false, "MIT-MAGIC-COOKIE-1", "0123456789abcdef", 0)
            .await
            .expect("moba x11-req");
        moba_chan
            .request_shell(true)
            .await
            .expect("moba shell-req");
        moba_chan
            .data(&b"moba_cmd_ok\nexit\n"[..])
            .await
            .expect("moba send input");

        let mut seen_success = 0usize;
        let mut seen_failure = 0usize;
        let mut moba_out = Vec::new();
        while let Some(msg) = timeout(Duration::from_secs(3), moba_chan.wait())
            .await
            .expect("MobaXterm sequence should not hang")
        {
            match msg {
                ChannelMsg::Success => seen_success += 1,
                ChannelMsg::Failure => seen_failure += 1,
                ChannelMsg::Data { data } => moba_out.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(seen_success, 2, "pty-req and shell must both receive CHANNEL_SUCCESS");
        assert_eq!(seen_failure, 1, "x11-req must explicitly receive CHANNEL_FAILURE");
        assert!(String::from_utf8_lossy(&moba_out).contains("ECHO:moba_cmd_ok"));

        // 验证 test_upstream_connection 可准确探测上游成功与失败耗时
        let mut probe_host = RelayHost::new_template(2);
        probe_host.real_host = "127.0.0.1".to_string();
        probe_host.real_port = remote_port;
        probe_host.real_user = "root".to_string();
        probe_host.real_auth = RealAuthConfig::Password {
            password: "RootPass!2026".to_string(),
        };
        let (_elapsed, pinned) = test_upstream_connection(probe_host.clone())
            .await
            .expect("upstream test should succeed");
        assert!(pinned.is_some(), "upstream test should capture TOFU host key");

        probe_host.real_auth = RealAuthConfig::Password {
            password: "WrongPass".to_string(),
        };
        assert!(
            test_upstream_connection(probe_host).await.is_err(),
            "upstream test with wrong password must return Err"
        );

        control.stop();
    }

    #[tokio::test]
    async fn test_keyboard_interactive_auth_fixed_port_restart_and_subsystem_reply_forwarding() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "ops_root".to_string(),
                        expected_password: "OpsRealPassword#2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let fixed_port = RelayHost::allocate_free_local_port("127.0.0.1");
        let mut host = RelayHost::new_template(3);
        host.codename = "kbd-fixed-01".to_string();
        host.local_bind_host = "127.0.0.1".to_string();
        host.local_port = fixed_port;
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "ops_root".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "OpsRealPassword#2026".to_string(),
        };
        let local_pwd = host.agent_password.clone();

        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let inst_1 = Uuid::new_v4();
        let ctrl_1 = start_host_relay_with_id(
            host.clone(),
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(local_pwd.clone()),
                dedicated_pubkey: None,
            },
            inst_1,
            event_tx.clone(),
        )
        .await
        .expect("start inst 1");
        assert_eq!(ctrl_1.local_port, fixed_port);
        assert_eq!(ctrl_1.instance_id, inst_1);

        // 模拟 UI 固定端口「停止 -> 立即重启」：旧实例异步释放端口期间新实例自动重试绑定并携带独立 instance_id
        ctrl_1.stop();
        let inst_2 = Uuid::new_v4();
        let ctrl_2 = start_host_relay_with_id(
            host.clone(),
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(local_pwd.clone()),
                dedicated_pubkey: None,
            },
            inst_2,
            event_tx,
        )
        .await
        .expect("restart inst 2 on same fixed port");
        assert_eq!(ctrl_2.local_port, fixed_port);
        assert_eq!(ctrl_2.instance_id, inst_2);
        assert_ne!(inst_1, inst_2);

        tokio::time::sleep(Duration::from_millis(60)).await;
        let mut stopped_instances = Vec::new();
        while let Ok(ev) = event_rx.try_recv() {
            if let RelayEvent::Stopped { instance_id, .. } = ev {
                stopped_instances.push(instance_id);
            }
        }
        assert!(
            stopped_instances.contains(&inst_1) && !stopped_instances.contains(&inst_2),
            "only inst_1 should have emitted Stopped; inst_2 must remain alive"
        );

        // 验证 keyboard-interactive 挑战应答认证在新实例上正常协商通过
        let client_cfg = Arc::new(client::Config::default());
        let mut sess = client::connect(
            client_cfg,
            ("127.0.0.1", fixed_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect restarted relay");
        let kbd_start = sess
            .authenticate_keyboard_interactive_start("kbd-fixed-01", None)
            .await
            .expect("kbd start");
        assert!(
            matches!(
                kbd_start,
                client::KeyboardInteractiveAuthResponse::InfoRequest { .. }
            ),
            "server MethodSet must advertise keyboard-interactive and issue prompt"
        );
        let kbd_done = sess
            .authenticate_keyboard_interactive_respond(vec![local_pwd])
            .await
            .expect("kbd respond");
        assert!(
            matches!(kbd_done, client::KeyboardInteractiveAuthResponse::Success),
            "keyboard-interactive password response must succeed"
        );

        // 验证远端未启用子系统时立即收到 ChannelMsg::Failure（不伪造 CHANNEL_SUCCESS 导致客户端死等）
        let mut bad_sub_chan = sess.channel_open_session().await.expect("open bad sub");
        bad_sub_chan
            .request_subsystem(true, "disabled_subsys")
            .await
            .expect("req bad subsys");
        let first_reply = timeout(Duration::from_secs(2), bad_sub_chan.wait())
            .await
            .expect("bad subsystem must not hang")
            .expect("channel msg");
        assert!(
            matches!(first_reply, ChannelMsg::Failure),
            "missing upstream subsystem must forward CHANNEL_FAILURE"
        );
        let _ = bad_sub_chan.close().await;

        // 验证远端支持子系统时正常返回 ChannelMsg::Success 与下行数据流
        let mut ok_sub_chan = sess.channel_open_session().await.expect("open ok sub");
        ok_sub_chan
            .request_subsystem(true, "mock_sftp")
            .await
            .expect("req mock_sftp");
        let mut got_sub_ok = false;
        let mut sub_data = Vec::new();
        while let Some(msg) = timeout(Duration::from_secs(2), ok_sub_chan.wait())
            .await
            .expect("mock_sftp should not hang")
        {
            match msg {
                ChannelMsg::Success => got_sub_ok = true,
                ChannelMsg::Data { data } => sub_data.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert!(got_sub_ok);
        assert_eq!(String::from_utf8_lossy(&sub_data), "SFTP_READY\n");

        ctrl_2.stop();
    }

    #[tokio::test]
    async fn test_single_line_and_malformed_private_key_pem_normalization_and_upstream_auth() {
        use russh::keys::ssh_key::LineEnding;

        // 1. 生成真实 OpenSSH Ed25519 私钥，并构造单行无换行粘贴格式：
        // `-----BEGIN OPENSSH PRIVATE KEY-----XXXXXXX-----END OPENSSH PRIVATE KEY-----`
        let upstream_priv =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("gen ed25519");
        let expected_pub = upstream_priv.public_key().clone();
        let openssh_pem = upstream_priv
            .to_openssh(LineEnding::LF)
            .expect("to_openssh")
            .to_string();
        let crushed_single_line = openssh_pem.replace(['\r', '\n'], "");
        assert!(!crushed_single_line.contains('\n'));
        assert!(crushed_single_line.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(crushed_single_line.ends_with("-----END OPENSSH PRIVATE KEY-----"));

        // 验证单行无换行格式、首尾漏选连字符格式、转义 \n 格式均可无损解析还原
        let decoded_crushed = decode_upstream_private_key(&crushed_single_line, None)
            .expect("crushed single-line OpenSSH PEM must decode cleanly");
        assert_eq!(decoded_crushed.public_key(), &expected_pub);

        let partial_dash = crushed_single_line
            .trim_start_matches('-')
            .trim_end_matches('-');
        let partial_dash_pem = format!("--{}--", partial_dash);
        let decoded_partial = decode_upstream_private_key(&partial_dash_pem, None)
            .expect("partial-dash single-line OpenSSH PEM must decode cleanly");
        assert_eq!(decoded_partial.public_key(), &expected_pub);

        let escaped_nl_pem = format!("\"{}\"", openssh_pem.replace('\n', "\\n"));
        let decoded_escaped = decode_upstream_private_key(&escaped_nl_pem, None)
            .expect("escaped \\n PEM must decode cleanly");
        assert_eq!(decoded_escaped.public_key(), &expected_pub);

        // 验证无口令私钥即使误填口令也可容错通过
        let decoded_with_extra_pass =
            decode_upstream_private_key(&crushed_single_line, Some("unused-pass"))
                .expect("unencrypted key should tolerate extraneous passphrase");
        assert_eq!(decoded_with_extra_pass.public_key(), &expected_pub);

        // 2. 验证带口令加密的 OpenSSH 私钥（含单行无换行粘贴）
        let encrypted_priv = upstream_priv
            .clone()
            .encrypt(&mut rand::rng(), b"StrongKeyPass#2026")
            .expect("encrypt openssh key");
        let encrypted_crushed = encrypted_priv
            .to_openssh(LineEnding::LF)
            .expect("enc to_openssh")
            .replace(['\r', '\n'], "");
        let missing_pw_err = decode_upstream_private_key(&encrypted_crushed, None)
            .expect_err("encrypted key without passphrase must fail");
        assert!(missing_pw_err.to_string().contains("口令"));

        let wrong_pw_err = decode_upstream_private_key(&encrypted_crushed, Some("WrongPass"))
            .expect_err("encrypted key with wrong passphrase must fail");
        assert!(wrong_pw_err.to_string().contains("口令"));

        let decrypted_ok =
            decode_upstream_private_key(&encrypted_crushed, Some("StrongKeyPass#2026\n"))
                .expect("encrypted single-line key with valid passphrase must succeed");
        assert_eq!(decrypted_ok.public_key(), &expected_pub);

        // 3. 验证常见误填场景的中文精准提示（误粘 .pub 公钥 / 文件路径 / PuTTY .ppk）
        let pub_line = expected_pub.to_openssh().expect("pub openssh");
        let pub_err = decode_upstream_private_key(&pub_line, None).unwrap_err();
        assert!(pub_err.to_string().contains("公钥"));

        let path_err = decode_upstream_private_key("~/.ssh/id_ed25519", None).unwrap_err();
        assert!(path_err.to_string().contains("路径"));

        let ppk_err =
            decode_upstream_private_key("PuTTY-User-Key-File-3: ssh-ed25519", None).unwrap_err();
        assert!(ppk_err.to_string().contains("PuTTY"));

        // 4. 启动仅接受公钥认证的真实上游 SSH 服务端，端到端验证单行无换行私钥通过 test_upstream_connection
        struct PubkeyOnlyServer {
            expected_pub: PublicKey,
        }
        impl server::Handler for PubkeyOnlyServer {
            type Error = russh::Error;
            async fn auth_publickey(
                &mut self,
                user: &str,
                key: VerifiedPublicKey<'_>,
            ) -> Result<Auth, Self::Error> {
                if user == "ubuntu" && key.public_key == &self.expected_pub {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }

        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().expect("remote addr").port();
        let server_host_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![server_host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                let exp = expected_pub.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(cfg, socket, PubkeyOnlyServer { expected_pub: exp })
                        .await;
                });
            }
        });

        let mut host = RelayHost::new_template(9);
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "ubuntu".to_string();
        host.real_auth = RealAuthConfig::PrivateKey {
            private_key_pem: crushed_single_line,
            passphrase: None,
            fallback_password: None,
        };
        let (_ms, pinned) = test_upstream_connection(host)
            .await
            .expect("single-line OpenSSH private key must pass upstream connectivity test");
        assert!(pinned.is_some());
    }

    #[tokio::test]
    async fn test_upstream_transient_retry_recovers_on_relay_and_mcp() {
        // 1. 模拟前 2 次连接瞬断（立即关闭 TCP），第 3 次成功建立 SSH 会话
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind flaky");
        let port = listener.local_addr().expect("addr").port();
        let server_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
        let cfg = Arc::new(server::Config {
            keys: vec![server_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = attempts.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n <= 2 {
                    // 模拟上游网络/代理抖动瞬断
                    drop(socket);
                    continue;
                }
                let c = cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "flaky_admin".to_string(),
                        expected_password: "FlakySecret#2026".to_string(),
                    };
                    let _ = server::run_stream(c, socket, handler).await;
                });
            }
        });

        let mut host = RelayHost::new_template(10);
        host.codename = "retry-node-01".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = port;
        host.real_user = "flaky_admin".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "FlakySecret#2026".to_string(),
        };

        let live_host = Arc::new(RwLock::new(host.clone()));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let backoffs = [Duration::from_millis(20), Duration::from_millis(40)];
        let (handle, _) =
            connect_upstream_with_retry(&host, live_host, Some(tx), &backoffs)
                .await
                .expect("should recover on 3rd attempt after 2 transient drops");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        let _ = handle
            .disconnect(Disconnect::ByApplication, "done", "en")
            .await;

        let mut retry_logs = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if let RelayEvent::AuditLog { event, .. } = ev
                && event == "上游瞬断重试"
            {
                retry_logs += 1;
            }
        }
        assert_eq!(retry_logs, 2, "expected 2 retry audit logs");

        // 2. 验证 LocalSshHandler::ensure_upstream 通过本地中转在 1 次瞬断后透明恢复，不会直接断开
        let flaky_relay_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let flaky_relay_port = flaky_relay_listener.local_addr().unwrap().port();
        let server_key2 =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key 2");
        let cfg2 = Arc::new(server::Config {
            keys: vec![server_key2],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let relay_attempts = Arc::new(AtomicUsize::new(0));
        let relay_attempts_srv = relay_attempts.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = flaky_relay_listener.accept().await {
                let n = relay_attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    drop(socket);
                    continue;
                }
                let c = cfg2.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "flaky_admin".to_string(),
                        expected_password: "FlakySecret#2026".to_string(),
                    };
                    let _ = server::run_stream(c, socket, handler).await;
                });
            }
        });

        let mut relay_host = host.clone();
        relay_host.real_port = flaky_relay_port;
        let temp_pwd = RelayHost::generate_ephemeral_password();
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        let ctrl = start_host_relay(
            relay_host,
            LiveCredentials {
                mode: AgentAuthMode::EphemeralPassword,
                temp_password: Some(temp_pwd.clone()),
                dedicated_pubkey: None,
            },
            ev_tx,
        )
        .await
        .expect("start relay");

        let mut sess = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", ctrl.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect local relay");
        let auth = sess
            .authenticate_password("retry-node-01", &temp_pwd)
            .await
            .expect("auth");
        assert!(auth.success());
        let mut ch = sess.channel_open_session().await.expect("open session after retry");
        ch.exec(true, b"echo recovered").await.expect("exec");
        let mut out = Vec::new();
        while let Some(msg) = ch.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        assert_eq!(String::from_utf8_lossy(&out), "REMOTE_EXEC_OK:echo recovered\n");
        assert_eq!(relay_attempts.load(Ordering::SeqCst), 2);
        ctrl.stop();
    }

    #[tokio::test]
    async fn test_tofu_mismatch_and_auth_failure_never_retry_and_port_redaction() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let real_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("real server key");
        let fake_pinned_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("fake pinned key");
        let fake_pinned_pub = fake_pinned_key.public_key().to_openssh().expect("openssh");

        let cfg = Arc::new(server::Config {
            keys: vec![real_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = attempts.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                let c = cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "real_sec_user".to_string(),
                        expected_password: "CorrectPassword#2026".to_string(),
                    };
                    let _ = server::run_stream(c, socket, handler).await;
                });
            }
        });

        let backoffs = [Duration::from_millis(50), Duration::from_millis(100)];

        // 1. TOFU 指纹不匹配必须立即报错，绝不重试（attempt == 1）
        let mut tofu_host = RelayHost::new_template(11);
        tofu_host.codename = "tofu-no-retry".to_string();
        tofu_host.real_host = "127.0.0.1".to_string();
        tofu_host.real_port = port;
        tofu_host.real_user = "real_sec_user".to_string();
        tofu_host.real_auth = RealAuthConfig::Password {
            password: "CorrectPassword#2026".to_string(),
        };
        tofu_host.pinned_host_key_openssh = Some(fake_pinned_pub);

        let err_tofu = connect_upstream_with_retry(
            &tofu_host,
            Arc::new(RwLock::new(tofu_host.clone())),
            None,
            &backoffs,
        )
        .await
        .err()
        .expect("TOFU mismatch must fail");
        assert!(
            matches!(err_tofu, UpstreamConnectError::HostKeyMismatch(_)),
            "expected HostKeyMismatch, got {:?}",
            err_tofu
        );
        assert!(!err_tofu.is_retryable());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "TOFU mismatch must never retry"
        );
        let tofu_msg = err_tofu.to_string();
        assert!(!tofu_msg.contains(&port.to_string()));

        // 2. 真实密码错误必须立即报错，绝不重试（总连接次数从 1 -> 2，即本轮仅 1 次）
        let mut wrong_pwd_host = tofu_host.clone();
        wrong_pwd_host.pinned_host_key_openssh = None;
        wrong_pwd_host.real_auth = RealAuthConfig::Password {
            password: "WrongPassword#999".to_string(),
        };
        let err_pwd = connect_upstream_with_retry(
            &wrong_pwd_host,
            Arc::new(RwLock::new(wrong_pwd_host.clone())),
            None,
            &backoffs,
        )
        .await
        .err()
        .expect("wrong password must fail");
        assert!(
            matches!(err_pwd, UpstreamConnectError::AuthFailed(_)),
            "expected AuthFailed, got {:?}",
            err_pwd
        );
        assert!(!err_pwd.is_retryable());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "wrong password must never retry"
        );
        let pwd_msg = err_pwd.to_string();
        assert!(!pwd_msg.contains("WrongPassword#999"));
        assert!(!pwd_msg.contains("real_sec_user"));
        assert!(!pwd_msg.contains(&port.to_string()));

        // 3. 验证私钥与端口脱敏（含非标准端口、私钥 PEM 与代理端口）
        let priv_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("priv key");
        let pem = priv_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("pem")
            .to_string();
        let mut key_host = wrong_pwd_host.clone();
        key_host.real_host = "10.88.77.66".to_string();
        key_host.real_port = 22022;
        key_host.real_auth = RealAuthConfig::PrivateKey {
            private_key_pem: pem.clone(),
            passphrase: Some("KeyPass!777".to_string()),
            fallback_password: Some("FallbackSecret!888".to_string()),
        };
        key_host.proxy = ProxyConfig::Socks5 {
            host: "192.168.99.2".to_string(),
            port: 10808,
            username: Some("px_u".to_string()),
            password: Some("px_p".to_string()),
        };
        let leaky = format!(
            "connect real_sec_user@10.88.77.66:22022 port 22022 via 192.168.99.2:10808 px_u/px_p key={} pass=KeyPass!777 fallback=FallbackSecret!888",
            pem
        );
        let cleaned = sanitize_error(&leaky, &key_host);
        for secret in [
            "10.88.77.66",
            "22022",
            "real_sec_user",
            "192.168.99.2",
            "10808",
            "px_u",
            "px_p",
            "KeyPass!777",
            "FallbackSecret!888",
            "OPENSSH PRIVATE KEY",
        ] {
            assert!(
                !cleaned.contains(secret),
                "sanitize_error leaked `{}` in `{}`",
                secret,
                cleaned
            );
        }
    }

    #[tokio::test]
    async fn test_agent_auth_mode_strict_enforcement() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().unwrap().port();
        let remote_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = remote_listener.accept().await {
                let cfg = remote_cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "strict_root".to_string(),
                        expected_password: "StrictRoot#2026".to_string(),
                    };
                    let _ = server::run_stream(cfg, socket, handler).await;
                });
            }
        });

        let mut host = RelayHost::new_template(12);
        host.codename = "strict-mode-01".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "strict_root".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "StrictRoot#2026".to_string(),
        };

        let temp_pwd = RelayHost::generate_ephemeral_password();
        let dedicated_priv =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("gen ed25519");
        let dedicated_pub = dedicated_priv.public_key().clone();

        // 刻意同时传入 temp_password 与 dedicated_pubkey，验证模式字段强制互斥
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let control = start_host_relay(
            host,
            LiveCredentials {
                mode: AgentAuthMode::DedicatedKey,
                temp_password: Some(temp_pwd.clone()),
                dedicated_pubkey: Some(dedicated_pub.clone()),
            },
            event_tx,
        )
        .await
        .expect("start strict relay");

        let client_cfg = Arc::new(client::Config::default());

        // 1. DedicatedKey 模式下，即使密码完全匹配也必须拒绝密码认证
        let mut s_pwd_denied = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect");
        let pwd_res = s_pwd_denied
            .authenticate_password("strict-mode-01", &temp_pwd)
            .await
            .expect("pwd auth call");
        assert!(
            !pwd_res.success(),
            "DedicatedKey mode must reject password auth even if temp_password matches"
        );

        // 2. DedicatedKey 模式下公钥认证必须成功
        let mut s_key_ok = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect");
        let key_res = s_key_ok
            .authenticate_publickey(
                "strict-mode-01",
                PrivateKeyWithHashAlg::new(Arc::new(dedicated_priv.clone()), None),
            )
            .await
            .expect("key auth call");
        assert!(key_res.success());

        // 3. 热切换为 EphemeralPassword 模式（仍同时携带两份凭证），此时公钥认证必须被拒绝、密码认证必须通过
        control.update_credentials(LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some(temp_pwd.clone()),
            dedicated_pubkey: Some(dedicated_pub),
        });

        let mut s_key_denied = client::connect(
            client_cfg.clone(),
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect");
        let key_denied_res = s_key_denied
            .authenticate_publickey(
                "strict-mode-01",
                PrivateKeyWithHashAlg::new(Arc::new(dedicated_priv), None),
            )
            .await
            .expect("key auth call 2");
        assert!(
            !key_denied_res.success(),
            "EphemeralPassword mode must reject publickey auth even if dedicated_pubkey matches"
        );

        let mut s_pwd_ok = client::connect(
            client_cfg,
            ("127.0.0.1", control.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect");
        let pwd_ok_res = s_pwd_ok
            .authenticate_password("strict-mode-01", &temp_pwd)
            .await
            .expect("pwd auth call 2");
        assert!(pwd_ok_res.success());

        control.stop();
    }

    #[test]
    fn test_redact_pem_blocks_after_certificate_and_truncated_key_and_binary_bytes() {
        let mut host = RelayHost::new_template(13);
        host.real_host = "10.22.33.44".to_string();
        host.real_port = 2222;
        host.real_user = "ops_secret_user".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "UltraPwd#9988".to_string(),
        };

        // 1. 证书 PEM 块后紧跟私钥 PEM 块，私钥必须被完整脱敏，证书可保留
        let combined = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOC\n-----END CERTIFICATE-----\n\
                        -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----\n";
        let sanitized = sanitize_error(combined, &host);
        assert!(sanitized.contains("BEGIN CERTIFICATE"));
        assert!(!sanitized.contains("OPENSSH PRIVATE KEY"));
        assert!(!sanitized.contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="));
        assert!(sanitized.contains("<redacted-private-key>"));

        // 2. 在私钥中途截断（无 -----END ）的文本也必须脱敏
        let truncated = "prefix\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAAS";
        let sanitized_trunc = sanitize_error(truncated, &host);
        assert!(!sanitized_trunc.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAAS"));
        assert!(sanitized_trunc.contains("<redacted-private-key>"));

        // 3. 非 UTF-8 二进制流中夹带真实 IP/密码/私钥时必须脱敏，普通无敏感二进制应原样保持
        let mut leaky_bin = vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE];
        leaky_bin.extend_from_slice(b"host=10.22.33.44 user=ops_secret_user pwd=UltraPwd#9988 ");
        leaky_bin.extend_from_slice(
            b"-----BEGIN RSA PRIVATE KEY-----\nSECRET_KEY_BODY\n-----END RSA PRIVATE KEY-----",
        );
        let cleaned_bin = sanitize_bytes(&leaky_bin, &host);
        let cleaned_lossy = String::from_utf8_lossy(&cleaned_bin);
        assert!(!cleaned_lossy.contains("10.22.33.44"));
        assert!(!cleaned_lossy.contains("ops_secret_user"));
        assert!(!cleaned_lossy.contains("UltraPwd#9988"));
        assert!(!cleaned_lossy.contains("SECRET_KEY_BODY"));

        let clean_png_like = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0x42];
        assert_eq!(sanitize_bytes(&clean_png_like, &host), clean_png_like);

        // 4. 混合大小写域名、IPv6 压缩/大小写变体与非 UTF-8 二进制中的非标准高位端口必须全部脱敏（修复 [MED-02]）
        let mut ci_host = RelayHost::new_template(13);
        ci_host.real_host = "Prod-DB.Internal.CORP".to_string();
        ci_host.real_port = 22456;
        ci_host.real_user = "ops_ci".to_string();
        ci_host.proxy = ProxyConfig::HttpConnect {
            host: "2001:0DB8::0001".to_string(),
            port: 18080,
            username: None,
            password: None,
        };
        let mixed_text = "connected to prod-db.internal.corp:22456 via 2001:db8::1 port 18080";
        let clean_mixed = sanitize_error(mixed_text, &ci_host);
        assert!(!clean_mixed.to_ascii_lowercase().contains("prod-db.internal.corp"));
        assert!(!clean_mixed.to_ascii_lowercase().contains("2001:db8::1"));
        assert!(!clean_mixed.contains("22456"));
        assert!(!clean_mixed.contains("18080"));

        let mut bin_with_ports = vec![0xFF, 0xFE, 0x00];
        bin_with_ports.extend_from_slice(b"host=prod-db.internal.corp:22456 proxy=[2001:db8::1]:18080");
        let clean_bin_ports = sanitize_bytes(&bin_with_ports, &ci_host);
        let lossy_ports = String::from_utf8_lossy(&clean_bin_ports);
        assert!(!lossy_ports.to_ascii_lowercase().contains("prod-db.internal.corp"));
        assert!(!lossy_ports.to_ascii_lowercase().contains("2001:db8::1"));
        assert!(!lossy_ports.contains("22456"));
        assert!(!lossy_ports.contains("18080"));
    }

    #[tokio::test]
    async fn test_tofu_pinned_non_ed25519_algorithm_negotiation_and_normalization() {
        // 启动同时持有 Ed25519 + ECDSA-P256 + RSA-2048 三把主机密钥的真实多算法上游 SSH 服务端
        let ed_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("gen ed25519");
        let ecdsa_key = PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .expect("gen ecdsa p256");
        let rsa_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Rsa { hash: None }).expect("gen rsa");

        let ecdsa_pub = ecdsa_key.public_key().to_openssh().expect("ecdsa openssh");
        let rsa_pub = rsa_key.public_key().to_openssh().expect("rsa openssh");
        let rsa_raw_b64 = rsa_pub
            .split_whitespace()
            .nth(1)
            .expect("rsa base64")
            .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind multi-key");
        let port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(server::Config {
            keys: vec![ed_key, ecdsa_key, rsa_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let c = cfg.clone();
                tokio::spawn(async move {
                    let handler = MockRemoteSshServer {
                        expected_user: "ops_multi".to_string(),
                        expected_password: "MultiKeyPass#2026".to_string(),
                    };
                    let _ = server::run_stream(c, socket, handler).await;
                });
            }
        });

        let mut base_host = RelayHost::new_template(14);
        base_host.codename = "multi-alg-01".to_string();
        base_host.real_host = "127.0.0.1".to_string();
        base_host.real_port = port;
        base_host.real_user = "ops_multi".to_string();
        base_host.real_auth = RealAuthConfig::Password {
            password: "MultiKeyPass#2026".to_string(),
        };

        // 1. 绑定了 Termius 风格的带注释 ECDSA-P256 公钥：
        // 必须优先协商 ecdsa-sha2-nistp256（而不是默认 ssh-ed25519），并剥离尾注释后校验通过
        let mut ecdsa_host = base_host.clone();
        ecdsa_host.pinned_host_key_openssh = Some(format!("  {} root@foreign-vps  ", ecdsa_pub));
        let (_ms1, norm1) = test_upstream_connection(ecdsa_host)
            .await
            .expect("pinned ECDSA key with comment must negotiate ECDSA and pass TOFU");
        assert_eq!(norm1.as_deref(), Some(ecdsa_pub.as_str()));

        // 2. 绑定了单段裸 Base64 SSH wire 格式的 RSA 公钥：
        // 必须解析出 ssh-rsa 算法，优先协商 rsa-sha2-512/rsa-sha2-256/ssh-rsa 并校验通过
        let mut rsa_host = base_host.clone();
        rsa_host.pinned_host_key_openssh = Some(rsa_raw_b64);
        let (_ms2, norm2) = test_upstream_connection(rsa_host)
            .await
            .expect("pinned single-token base64 RSA key must negotiate RSA and pass TOFU");
        assert_eq!(norm2.as_deref(), Some(rsa_pub.as_str()));

        // 3. 绑定了另一把伪造的 ECDSA-P256 公钥：仍必须精准报 HostKeyMismatch 阻断 MITM
        let fake_ecdsa = PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .expect("fake ecdsa");
        let mut mitm_host = base_host.clone();
        mitm_host.pinned_host_key_openssh =
            Some(fake_ecdsa.public_key().to_openssh().expect("fake openssh"));
        let err_mitm = connect_and_authenticate_upstream(
            &mitm_host,
            Arc::new(RwLock::new(mitm_host.clone())),
            None,
        )
        .await
        .err()
        .expect("MITM ECDSA key must be rejected");
        assert!(matches!(err_mitm, UpstreamConnectError::HostKeyMismatch(_)));

        // 4. 绑定了损坏的非法格式公钥字符串：必须 fail-closed 拦截
        let mut bad_fmt_host = base_host;
        bad_fmt_host.pinned_host_key_openssh = Some("corrupted-not-a-valid-key".to_string());
        let err_bad = connect_and_authenticate_upstream(
            &bad_fmt_host,
            Arc::new(RwLock::new(bad_fmt_host.clone())),
            None,
        )
        .await
        .err()
        .expect("corrupted pinned host key must fail closed");
        assert!(matches!(err_bad, UpstreamConnectError::HostKeyMismatch(_)));
    }

    struct RejectKeyAllowFallbackServer {
        expected_user: String,
        expected_password: String,
        kbd_only: bool,
    }

    impl server::Handler for RejectKeyAllowFallbackServer {
        type Error = russh::Error;

        async fn auth_publickey_offered(
            &mut self,
            _user: &str,
            _public_key: PublicKeyOffer<'_>,
        ) -> Result<Auth, Self::Error> {
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::PublicKey);
            if self.kbd_only {
                methods.push(MethodKind::KeyboardInteractive);
            } else {
                methods.push(MethodKind::Password);
            }
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _public_key: VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::PublicKey);
            if self.kbd_only {
                methods.push(MethodKind::KeyboardInteractive);
            } else {
                methods.push(MethodKind::Password);
            }
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<Auth, Self::Error> {
            if !self.kbd_only && user == self.expected_user && password == self.expected_password {
                return Ok(Auth::Accept);
            }
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::PublicKey);
            if self.kbd_only {
                methods.push(MethodKind::KeyboardInteractive);
            } else {
                methods.push(MethodKind::Password);
            }
            Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            })
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            user: &str,
            _submethods: &str,
            response: Option<KbdResponse<'a>>,
        ) -> Result<Auth, Self::Error> {
            if !self.kbd_only || user != self.expected_user {
                return Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                });
            }
            match response {
                None => Ok(Auth::Partial {
                    name: Cow::Borrowed("PAM"),
                    instructions: Cow::Borrowed(""),
                    prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
                }),
                Some(mut resp) => {
                    let answer = resp
                        .next()
                        .map(|b| String::from_utf8_lossy(&b).to_string())
                        .unwrap_or_default();
                    if answer == self.expected_password {
                        Ok(Auth::Accept)
                    } else {
                        Ok(Auth::Reject {
                            proceed_with_methods: None,
                            partial_success: false,
                        })
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn test_upstream_private_key_rejected_falls_back_to_password_and_kbd_interactive() {
        let wrong_client_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("wrong key");
        let wrong_pem = wrong_client_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("pem")
            .to_string();

        // 0. 向后兼容：旧版无 fallback_password 字段的 JSON 反序列化为 None 且不输出该字段
        let legacy_json = serde_json::json!({
            "type": "private_key",
            "private_key_pem": wrong_pem,
            "passphrase": null
        });
        let decoded: RealAuthConfig =
            serde_json::from_value(legacy_json).expect("legacy PrivateKey JSON must deserialize");
        assert!(matches!(
            decoded,
            RealAuthConfig::PrivateKey {
                fallback_password: None,
                ..
            }
        ));
        let re_json = serde_json::to_string(&decoded).expect("serialize");
        assert!(!re_json.contains("fallback_password"));

        let spawn_server = |kbd_only: bool| async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().unwrap().port();
            let server_key =
                PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
            let cfg = Arc::new(server::Config {
                keys: vec![server_key],
                auth_rejection_time: Duration::from_millis(10),
                auth_rejection_time_initial: Some(Duration::from_millis(0)),
                ..Default::default()
            });
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_ref = attempts.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    attempts_ref.fetch_add(1, Ordering::SeqCst);
                    let c = cfg.clone();
                    tokio::spawn(async move {
                        let handler = RejectKeyAllowFallbackServer {
                            expected_user: "root".to_string(),
                            expected_password: "FallbackRealPass#2026".to_string(),
                            kbd_only,
                        };
                        let _ = server::run_stream(c, socket, handler).await;
                    });
                }
            });
            (port, attempts)
        };

        // 1. 服务端拒绝公钥并返回 MethodSet([PublicKey, Password]) 时，同会话自动回退密码认证成功
        let (pwd_port, pwd_attempts) = spawn_server(false).await;
        let mut host = RelayHost::new_template(15);
        host.codename = "us-ccsa-sim".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = pwd_port;
        host.real_user = "root".to_string();
        host.real_auth = RealAuthConfig::PrivateKey {
            private_key_pem: wrong_pem.clone(),
            passphrase: None,
            fallback_password: Some("FallbackRealPass#2026".to_string()),
        };
        let (_ms, pinned) = test_upstream_connection(host.clone())
            .await
            .expect("rejected publickey must automatically fall back to fallback_password");
        assert!(pinned.is_some());

        // 2. 服务端仅允许 keyboard-interactive 时，公钥被拒后自动回退 PAM keyboard-interactive 成功
        let (kbd_port, _kbd_attempts) = spawn_server(true).await;
        let mut kbd_host = host.clone();
        kbd_host.real_port = kbd_port;
        let (_ms2, pinned2) = test_upstream_connection(kbd_host)
            .await
            .expect("rejected publickey must automatically fall back to keyboard-interactive");
        assert!(pinned2.is_some());

        // 3. 公钥与回退密码同时错误：必须立即返回 AuthFailed、绝不重试，且错误文本脱敏不包含回退密码
        let before = pwd_attempts.load(Ordering::SeqCst);
        let mut bad_fb_host = host.clone();
        bad_fb_host.real_auth = RealAuthConfig::PrivateKey {
            private_key_pem: wrong_pem.clone(),
            passphrase: None,
            fallback_password: Some("WrongFallbackSecret!999".to_string()),
        };
        let err = connect_upstream_with_retry(
            &bad_fb_host,
            Arc::new(RwLock::new(bad_fb_host.clone())),
            None,
            &[Duration::from_millis(30), Duration::from_millis(60)],
        )
        .await
        .err()
        .expect("wrong key + wrong fallback password must fail");
        assert!(matches!(err, UpstreamConnectError::AuthFailed(_)));
        assert_eq!(
            pwd_attempts.load(Ordering::SeqCst) - before,
            1,
            "auth failure after fallback must never retry"
        );
        assert!(
            !err.to_string().contains("WrongFallbackSecret!999"),
            "fallback password must be redacted in error: {}",
            err
        );

        // 4. 未配置 fallback_password 时，公钥被拒立即返回 AuthFailed
        let mut no_fb_host = host;
        no_fb_host.real_auth = RealAuthConfig::PrivateKey {
            private_key_pem: wrong_pem,
            passphrase: None,
            fallback_password: None,
        };
        let err_no_fb = connect_and_authenticate_upstream(
            &no_fb_host,
            Arc::new(RwLock::new(no_fb_host.clone())),
            None,
        )
        .await
        .err()
        .expect("rejected key without fallback must fail");
        assert!(matches!(err_no_fb, UpstreamConnectError::AuthFailed(_)));
    }

    #[test]
    fn test_sanitize_expanded_ipv6_short_user_binary_integrity_and_cert_key() {
        // 1. 验证 [HIGH-02]：压缩态 IPv6 real_host 必须脱敏所有全展开/前导零/混合展开变体
        let mut v6_host = RelayHost::new_template(40);
        v6_host.real_host = "2001:db8::1".to_string();
        v6_host.real_port = 8080;
        v6_host.real_user = "u".to_string();
        let raw_v6 = "connect to 2001:0db8:0000:0000:0000:0000:0000:0001 and 2001:db8:0:0:0:0:0:1 and 2001:0DB8::0001: refused";
        let clean_v6 = sanitize_error(raw_v6, &v6_host);
        for leaked in [
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0:0:0:0:1",
            "2001:0DB8::0001",
        ] {
            assert!(!clean_v6.contains(leaked), "v6 leaked `{}` in `{}`", leaked, clean_v6);
        }

        // 2. 验证 [MED-01]：短用户名 `u` 与 `root` 不误伤普通单词 (`usr`/`curl`/`chroot`)，但显式用户上下文仍严格脱敏
        let clean_cmd = sanitize_error("chroot /usr/bin/curl ok; auth failed for u@2001:db8::1 user=u", &v6_host);
        assert!(clean_cmd.contains("chroot /usr/bin/curl ok"), "ordinary words corrupted: {}", clean_cmd);
        assert!(!clean_cmd.contains("u@"), "u@ context leaked: {}", clean_cmd);
        assert!(!clean_cmd.contains("user=u"), "user=u context leaked: {}", clean_cmd);

        let mut root_host = RelayHost::new_template(41);
        root_host.real_host = "198.51.100.5".to_string();
        root_host.real_port = 8080;
        root_host.real_user = "root".to_string();
        root_host.real_auth = RealAuthConfig::Password {
            password: "BinSecret#7788".to_string(),
        };
        let clean_root_txt = sanitize_error("chroot /var/lib/buildroot ok; login for root failed", &root_host);
        assert!(clean_root_txt.contains("chroot /var/lib/buildroot"), "compound words corrupted: {}", clean_root_txt);
        assert!(clean_root_txt.contains("for <redacted-user>"));

        // 3. 验证 [MED-01]：非 UTF-8 二进制文件（如含随机 ASCII "root" / "8080" 片段）不被误损坏，但带显式上下文或强凭据仍脱敏
        let bin_archive = b"\x1f\x8b\x08\x00\xff\xferoot\x008080\xfe\xffEND".to_vec();
        assert_eq!(
            sanitize_bytes(&bin_archive, &root_host),
            bin_archive,
            "clean binary archive must stay byte-for-byte intact"
        );
        let mut bin_with_leak = vec![0x89, 0x50, 0x4E, 0x47, 0xFF, 0xFE];
        bin_with_leak.extend_from_slice(b"url=198.51.100.5:8080 user=root pwd=BinSecret#7788");
        let cleaned_bin = sanitize_bytes(&bin_with_leak, &root_host);
        let lossy = String::from_utf8_lossy(&cleaned_bin);
        assert!(!lossy.contains("198.51.100.5"));
        assert!(!lossy.contains(":8080"));
        assert!(!lossy.contains("user=root"));
        assert!(!lossy.contains("BinSecret#7788"));

        // 4. 验证 [LOW-02]：OpenSSH 主机证书提取底层裸主机公钥，畸形证书字符串返回 None
        let host_priv = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let ca_priv = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let mut cert_builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            host_priv.public_key(),
            0,
            u64::MAX,
        )
        .unwrap();
        cert_builder
            .cert_type(russh::keys::ssh_key::certificate::CertType::Host)
            .unwrap();
        cert_builder.valid_principal("example.internal").unwrap();
        let cert = cert_builder.sign(&ca_priv).unwrap();
        let cert_str = cert.to_openssh().unwrap();
        let (_, extracted) =
            normalize_openssh_host_key(&cert_str).expect("valid OpenSSH host cert must extract bare key");
        let mut bare_expected = host_priv.public_key().clone();
        bare_expected.set_comment("");
        assert_eq!(extracted, bare_expected.to_openssh().unwrap());
        assert!(
            normalize_openssh_host_key("ssh-ed25519-cert-v01@openssh.com NOT_A_REAL_CERT").is_none()
        );
    }

    struct RejectExecServer;

    impl server::Handler for RejectExecServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "netadmin" && password == "NetPass!123" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<ServerMsg>,
            reply: server::ChannelOpenHandle,
            _session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            drop(channel);
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            _data: &[u8],
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            let _ = session.channel_failure(channel);
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_relay_propagates_upstream_exec_channel_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let upstream_port = listener.local_addr().unwrap().port();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let _ = server::run_stream(cfg, sock, RejectExecServer).await;
            }
        });

        let mut host = RelayHost::new_template(42);
        host.codename = "net-switch-01".to_string();
        host.local_port = 0;
        host.real_host = "127.0.0.1".to_string();
        host.real_port = upstream_port;
        host.real_user = "netadmin".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "NetPass!123".to_string(),
        };
        let local_pwd = host.agent_password.clone();
        let live_creds = LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some(local_pwd.clone()),
            dedicated_pubkey: None,
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctrl = start_host_relay_with_id(host, live_creds, Uuid::new_v4(), tx)
            .await
            .expect("start relay");

        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", ctrl.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect relay");
        assert!(
            handle
                .authenticate_password("net-switch-01", &local_pwd)
                .await
                .unwrap()
                .success()
        );
        let mut ch = handle.channel_open_session().await.expect("open session");
        ch.exec(true, b"uname -a").await.expect("send exec");
        let reply = timeout(Duration::from_secs(3), ch.wait())
            .await
            .expect("must not hang waiting for exec failure");
        assert!(
            matches!(reply, Some(ChannelMsg::Failure)),
            "relay must propagate upstream CHANNEL_FAILURE, got {:?}",
            reply
        );
        ctrl.stop();
    }

    #[tokio::test]
    async fn test_password_auth_error_does_not_claim_zero_length_and_exec_log_is_sanitized() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let upstream_port = listener.local_addr().unwrap().port();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let c = cfg.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(c, sock, RejectExecServer).await;
                });
            }
        });

        // 1. 验证 [MED-05]：非空密码认证被拒时不再误报“密码长度: 0 字符”且不泄露密码原文
        let mut wrong_host = RelayHost::new_template(43);
        wrong_host.codename = "pwd-diag-01".to_string();
        wrong_host.real_host = "127.0.0.1".to_string();
        wrong_host.real_port = upstream_port;
        wrong_host.real_user = "netadmin".to_string();
        wrong_host.real_auth = RealAuthConfig::Password {
            password: "WrongNonEmptyPassword#99".to_string(),
        };
        let err = connect_and_authenticate_upstream(
            &wrong_host,
            Arc::new(RwLock::new(wrong_host.clone())),
            None,
        )
        .await
        .err()
        .expect("wrong password must fail");
        let err_str = err.to_string();
        assert!(
            !err_str.contains("密码长度: 0 字符"),
            "must not report zero-length password after zeroize: {}",
            err_str
        );
        assert!(
            err_str.contains("已提供非空密码"),
            "diagnostic should indicate non-empty password state: {}",
            err_str
        );
        assert!(
            !err_str.contains("WrongNonEmptyPassword#99"),
            "password must never appear in error: {}",
            err_str
        );

        // 2. 验证 [MED-01]：LocalSshHandler::emit_log 对 exec_request 中的真实地址与凭据进行集中脱敏
        let mut ok_host = wrong_host.clone();
        ok_host.local_port = 0;
        ok_host.real_auth = RealAuthConfig::Password {
            password: "NetPass!123".to_string(),
        };
        let local_pwd = ok_host.agent_password.clone();
        let live_creds = LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some(local_pwd.clone()),
            dedicated_pubkey: None,
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ctrl = start_host_relay_with_id(ok_host, live_creds, Uuid::new_v4(), tx)
            .await
            .expect("start relay");

        let mut handle = client::connect(
            Arc::new(client::Config::default()),
            ("127.0.0.1", ctrl.local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("connect relay");
        assert!(
            handle
                .authenticate_password("pwd-diag-01", &local_pwd)
                .await
                .unwrap()
                .success()
        );
        let mut ch = handle.channel_open_session().await.expect("open session");
        let leaky_cmd = format!(
            "curl http://netadmin:NetPass!123@127.0.0.1:{}/secret",
            upstream_port
        );
        ch.exec(true, leaky_cmd.as_bytes()).await.expect("send exec");
        let _ = timeout(Duration::from_secs(2), ch.wait()).await;
        ctrl.stop();

        let mut found_exec_log = false;
        while let Ok(ev) = rx.try_recv() {
            if let RelayEvent::AuditLog { event, detail, .. } = ev {
                assert!(
                    !detail.contains("NetPass!123"),
                    "audit log leaked real password: {} -> {}",
                    event,
                    detail
                );
                assert!(
                    !detail.contains("netadmin"),
                    "audit log leaked real user: {} -> {}",
                    event,
                    detail
                );
                if event == "执行命令" {
                    found_exec_log = true;
                    assert!(
                        !detail.contains("127.0.0.1"),
                        "exec_request log leaked real_host: {}",
                        detail
                    );
                }
            }
        }
        assert!(found_exec_log, "expected sanitized 执行命令 audit log");
    }

    #[test]
    fn test_sanitize_all_redacts_cross_host_secrets_and_prevents_prefix_leak() {
        let mut host_a = RelayHost::new_template(0);
        host_a.codename = "alpha-01".to_string();
        host_a.real_host = "10.0.0.1".to_string();
        host_a.real_port = 22;
        host_a.real_user = "ops".to_string();
        host_a.real_auth = RealAuthConfig::Password {
            password: "AlphaPass#1".to_string(),
        };

        let mut host_b = RelayHost::new_template(1);
        host_b.codename = "beta-02".to_string();
        host_b.real_host = "10.0.0.10".to_string();
        host_b.real_port = 22222;
        host_b.real_user = "ops_admin".to_string();
        host_b.real_auth = RealAuthConfig::Password {
            password: "BetaCrossSecret#99".to_string(),
        };
        host_b.proxy = ProxyConfig::Socks5 {
            host: "2001:db8::55".to_string(),
            port: 10808,
            username: Some("proxy_b_user".to_string()),
            password: Some("ProxyBPass!88".to_string()),
        };

        let hosts = [host_a, host_b];
        let raw = "peers: 10.0.0.10:22222 user=ops_admin pwd=BetaCrossSecret#99 proxy=[2001:0db8:0000:0000::55]:10808 puser=proxy_b_user ppass=ProxyBPass!88";
        let sanitized = sanitize_error_all(raw, &hosts);
        for forbidden in [
            "10.0.0.10",
            "10.0.0.1",
            "<redacted-host>0",
            "22222",
            "ops_admin",
            "<redacted-user>_admin",
            "BetaCrossSecret#99",
            "2001:0db8",
            "10808",
            "proxy_b_user",
            "ProxyBPass!88",
        ] {
            assert!(
                !sanitized.contains(forbidden),
                "sanitize_error_all leaked `{}` in: {}",
                forbidden,
                sanitized
            );
        }

        // 非 UTF-8 二进制载荷同样必须完成跨主机全量脱敏
        let mut raw_bin = vec![0xFFu8, 0xFE, 0x00];
        raw_bin.extend_from_slice(raw.as_bytes());
        let safe_bin = sanitize_bytes_all(&raw_bin, &hosts);
        let safe_lossy = String::from_utf8_lossy(&safe_bin);
        for forbidden in [
            "10.0.0.10",
            "<redacted-host>0",
            "22222",
            "ops_admin",
            "BetaCrossSecret#99",
            "2001:0db8",
            "10808",
            "proxy_b_user",
            "ProxyBPass!88",
        ] {
            assert!(
                !safe_lossy.contains(forbidden),
                "sanitize_bytes_all leaked `{}` in: {}",
                forbidden,
                safe_lossy
            );
        }
    }

    #[test]
    fn test_sanitize_output_preserves_loopback_proxy_and_dates_while_redacting_secrets() {
        // 构造包含默认本机代理 (127.0.0.1:7890)、高位端口 (2026 / 8080) 与 30 台多协议主机的金库
        let mut hosts = Vec::with_capacity(30);
        for i in 0..30 {
            let mut h = RelayHost::new_template(i);
            h.codename = format!("fleet-{:02}", i);
            h.real_host = if i % 3 == 0 {
                format!("2001:db8::{:x}", i + 10)
            } else {
                format!("198.51.100.{}", i + 10)
            };
            h.real_port = if i == 0 {
                2026
            } else if i == 1 {
                8080
            } else {
                22000 + i as u16
            };
            h.real_user = format!("svc_user_{}", i);
            h.real_auth = RealAuthConfig::Password {
                password: format!("FleetSecretPass#{}", i),
            };
            h.proxy = ProxyConfig::Socks5 {
                host: "127.0.0.1".to_string(),
                port: 7890,
                username: Some("local_px_user".to_string()),
                password: Some("LocalPxSecret!9".to_string()),
            };
            hosts.push(h);
        }

        // 1. 业务输出中的 127.0.0.1、日期年份 2026、普通 PID 7890 与右边界不同的 :80800 必须原样保留；
        //    同时真实远端 IP/展开 IPv6、显式端口上下文 (:22002 / port 2026) 与所有凭据仍严格脱敏（修复 [HIGH-02]）
        let business_out = "127.0.0.1 localhost\n\
            date=2026-12-16 pid=7890 listen=0.0.0.0:80800\n\
            leak_ip=198.51.100.11:22002 port 2026 v6=2001:0db8:0000:0000:0000:0000:0000:000a\n\
            leak_cred=FleetSecretPass#5 px=LocalPxSecret!9\n";
        let clean = sanitize_output_all(business_out, &hosts);
        assert!(clean.contains("127.0.0.1 localhost"), "loopback corrupted: {}", clean);
        assert!(clean.contains("date=2026-12-16"), "date corrupted: {}", clean);
        assert!(clean.contains("pid=7890"), "pid corrupted: {}", clean);
        assert!(clean.contains("0.0.0.0:80800"), "port prefix boundary corrupted: {}", clean);
        for forbidden in [
            "198.51.100.11",
            ":22002",
            "port 2026",
            "2001:0db8",
            "FleetSecretPass#5",
            "LocalPxSecret!9",
        ] {
            assert!(
                !clean.contains(forbidden),
                "sanitize_output_all leaked `{}` in: {}",
                forbidden,
                clean
            );
        }

        // 2. 大载荷（2 MiB 纯净二进制 + 2 MiB UTF-8 文本）在 30 台主机全库脱敏下保持快速无冗余拷贝（修复 [HIGH-01]）
        let started = Instant::now();
        let clean_text = "normal_log_line: status=ok host=127.0.0.1 date=2026-12-16\n".repeat(36_000);
        let out_text = sanitize_output_all(&clean_text, &hosts);
        assert_eq!(out_text.len(), clean_text.len());
        let mut clean_bin = vec![0xFFu8, 0x00, 0xFE, b':'];
        clean_bin.resize(2 * 1024 * 1024, 0x41);
        let out_bin = sanitize_bytes_all(&clean_bin, &hosts);
        assert_eq!(out_bin.len(), clean_bin.len());
        let budget = if cfg!(debug_assertions) {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(3)
        };
        assert!(
            started.elapsed() < budget,
            "2 MiB sanitization across 30 hosts took too long: {:?} (budget {:?})",
            started.elapsed(),
            budget
        );
    }

    #[test]
    fn test_ipv6_suffix_redaction_and_business_output_integrity() {
        // 1. 验证 [HIGH-01]：非规范 IPv6 紧跟句号 `.`、BSD `.port` 或非方括号 `:port` 时不得漏脱敏（文本与二进制双路径）
        let mut v6_a = RelayHost::new_template(0);
        v6_a.codename = "v6-node-a".to_string();
        v6_a.real_host = "2001:db8::1".to_string();
        v6_a.real_port = 2222;
        v6_a.real_user = "root".to_string();
        v6_a.real_auth = RealAuthConfig::Password {
            password: "VaultSecret#99".to_string(),
        };

        let mut v6_b = RelayHost::new_template(1);
        v6_b.codename = "v6-node-b".to_string();
        v6_b.real_host = "2001:db8::".to_string();
        v6_b.real_port = 22;
        v6_b.real_user = "git".to_string();

        let mut v4_host = RelayHost::new_template(2);
        v4_host.codename = "v4-node".to_string();
        v4_host.real_host = "198.51.100.11".to_string();
        v4_host.real_port = 22;
        v4_host.real_user = "root".to_string();

        let mut local_vm = RelayHost::new_template(3);
        local_vm.codename = "local-vm".to_string();
        local_vm.real_host = "127.0.0.1".to_string();
        local_vm.real_port = 2222;
        local_vm.real_user = "vmops".to_string();

        let hosts = [v6_a.clone(), v6_b, v4_host, local_vm];
        let v6_leaks = "err connected to 2001:0db8::0001. bsd=2001:0db8::0001.2222 ss=2001:0db8::0001:2222 net=2001:0db8::. end";
        for clean in [
            sanitize_error_all(v6_leaks, &hosts),
            sanitize_output_all(v6_leaks, &hosts),
        ] {
            for forbidden in ["2001:0db8::0001", "2001:0db8::", ":2222", ".2222"] {
                assert!(
                    !clean.contains(forbidden),
                    "IPv6 suffix variant leaked `{}` in `{}`",
                    forbidden,
                    clean
                );
            }
        }
        let clean_single = sanitize_error("single 2001:0db8::0001. and 2001:0db8::0001:2222", &v6_a);
        assert!(
            !clean_single.contains("2001:0db8::0001") && !clean_single.contains("2222"),
            "single-host sanitize_error leaked IPv6/port: {}",
            clean_single
        );
        let mut v6_bin = vec![0xFFu8, 0xFE, 0x00];
        v6_bin.extend_from_slice(v6_leaks.as_bytes());
        let clean_v6_bin = String::from_utf8_lossy(&sanitize_bytes_all(&v6_bin, &hosts)).into_owned();
        for forbidden in ["2001:0db8::0001", "2001:0db8::", ":2222", ".2222"] {
            assert!(
                !clean_v6_bin.contains(forbidden),
                "binary IPv6 suffix variant leaked `{}` in `{}`",
                forbidden,
                clean_v6_bin
            );
        }

        // 2. 验证 [HIGH-02]：业务输出与文件下载不误伤 `:22` 时间戳/MAC/行号、通用账号 (`root`/`git`) 与常规回环地址，
        //    同时真实端点、端口与密码仍严格脱敏
        let biz = "2026-12-16 14:22:05 INFO src/main.rs:22:5 mac=aa:22:bb:cc:dd:ee\n\
            root /var/www/html; # /root/.bashrc\n\
            :root { --accent: #fff; }\n\
            {\"root\": true, \"tool\": \"git\", \"cmd\": \"git status\"}\n\
            127.0.0.1 localhost\n\
            listen 127.0.0.1:8080\n\
            listen 127.0.0.1:22220\n\
            Port 22\n\
            LEAK_V4=198.51.100.11:22 LEAK_USER=root@198.51.100.11 user=root LEAK_VM=127.0.0.1:2222 Port 2222 VaultSecret#99\n";
        let clean_biz = sanitize_output_all(biz, &hosts);
        for intact in [
            "2026-12-16 14:22:05",
            "src/main.rs:22:5",
            "aa:22:bb:cc:dd:ee",
            "root /var/www/html;",
            "/root/.bashrc",
            ":root { --accent: #fff; }",
            "{\"root\": true, \"tool\": \"git\", \"cmd\": \"git status\"}",
            "127.0.0.1 localhost",
            "listen 127.0.0.1:8080",
            "listen 127.0.0.1:22220",
            "Port 22",
        ] {
            assert!(
                clean_biz.contains(intact),
                "business output over-redacted `{}` in:\n{}",
                intact,
                clean_biz
            );
        }
        for forbidden in [
            "198.51.100.11",
            "root@",
            "user=root",
            "127.0.0.1:2222 ",
            "Port 2222",
            "VaultSecret#99",
        ] {
            assert!(
                !clean_biz.contains(forbidden),
                "business output leaked `{}` in:\n{}",
                forbidden,
                clean_biz
            );
        }

        // 二进制载荷中无脱敏主机前缀的 `:22` / `:2222` 与孤立 `root` 必须原样保留
        let raw_bin = b"\x89PNG\xff\xfe:22\x00:2222\x00root\x00git\x00127.0.0.1:8080".to_vec();
        assert_eq!(
            sanitize_bytes_all(&raw_bin, &hosts),
            raw_bin,
            "benign binary payload must stay byte-for-byte intact"
        );
    }

    #[test]
    fn test_business_output_redacts_short_user_in_id_and_macos_windows_paths() {
        let mut h = RelayHost::new_template(0);
        h.codename = "mac-dev-01".to_string();
        h.real_host = "198.51.100.44".to_string();
        h.real_port = 22;
        h.real_user = "ops".to_string();
        h.real_auth = RealAuthConfig::Password {
            password: "OpsSecret#44".to_string(),
        };
        let hosts = vec![h];

        let output = "uid=1000(ops) gid=1000(ops) groups=1000(ops),27(sudo)\n\
            PWD=/Users/ops/projects/demo\n\
            WIN=C:\\Users\\ops\\Desktop\\deploy.ps1\n\
            LOGNAME=ops\n\
            benign=func(ops) dev_ops /root/.bashrc\n";
        let clean = sanitize_output_all(output, &hosts);

        assert!(
            clean.contains("uid=1000(<redacted-user>) gid=1000(<redacted-user>) groups=1000(<redacted-user>),27(sudo)"),
            "POSIX id output must redact short username: {}",
            clean
        );
        assert!(
            clean.contains("PWD=/Users/<redacted-user>/projects/demo"),
            "macOS /Users path must redact short username: {}",
            clean
        );
        assert!(
            clean.contains("WIN=C:\\Users\\<redacted-user>\\Desktop\\deploy.ps1"),
            "Windows \\Users\\ path must redact short username: {}",
            clean
        );
        assert!(
            clean.contains("LOGNAME=<redacted-user>"),
            "LOGNAME must redact short username: {}",
            clean
        );
        assert!(
            clean.contains("benign=func(ops) dev_ops /root/.bashrc"),
            "benign identifier and call syntax must not be over-redacted: {}",
            clean
        );
    }

    #[tokio::test]
    async fn test_local_relay_preauth_grace_timeout_and_multiplex_reconnect_recovery() {
        // 1. 启动可控上下线的模拟上游 SSH 服务器（固定端口以验证断线后同端口重启自愈）
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = remote_listener.local_addr().unwrap().port();
        let remote_host_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("remote key");
        let remote_cfg = Arc::new(server::Config {
            keys: vec![remote_host_key.clone()],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        struct DisconnectableMockServer {
            inner: MockRemoteSshServer,
            handles: Arc<AsyncMutex<Vec<server::Handle>>>,
        }
        impl server::Handler for DisconnectableMockServer {
            type Error = russh::Error;
            async fn auth_password(
                &mut self,
                user: &str,
                password: &str,
            ) -> Result<Auth, Self::Error> {
                self.inner.auth_password(user, password).await
            }
            async fn auth_succeeded(
                &mut self,
                session: &mut ServerSession,
            ) -> Result<(), Self::Error> {
                self.handles.lock().await.push(session.handle());
                Ok(())
            }
            async fn channel_open_session(
                &mut self,
                channel: Channel<ServerMsg>,
                reply: server::ChannelOpenHandle,
                session: &mut ServerSession,
            ) -> Result<(), Self::Error> {
                self.inner.channel_open_session(channel, reply, session).await
            }
            async fn exec_request(
                &mut self,
                channel: ChannelId,
                data: &[u8],
                session: &mut ServerSession,
            ) -> Result<(), Self::Error> {
                self.inner.exec_request(channel, data, session).await
            }
        }

        let (up_stop_tx, mut up_stop_rx) = watch::channel(false);
        let upstream_handles: Arc<AsyncMutex<Vec<server::Handle>>> =
            Arc::new(AsyncMutex::new(Vec::new()));
        let handles_for_up1 = upstream_handles.clone();
        let cfg1 = remote_cfg.clone();
        let up_task1 = tokio::spawn(async move {
            let mut active_conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = up_stop_rx.changed() => {
                        for h in handles_for_up1.lock().await.drain(..) {
                            let _ = h.disconnect(Disconnect::ByApplication, "upstream down".into(), "en".into()).await;
                        }
                        active_conns.abort_all();
                        while active_conns.join_next().await.is_some() {}
                        break;
                    }
                    accepted = remote_listener.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        let c = cfg1.clone();
                        let hs = handles_for_up1.clone();
                        active_conns.spawn(async move {
                            let _ = server::run_stream(
                                c,
                                sock,
                                DisconnectableMockServer {
                                    inner: MockRemoteSshServer {
                                        expected_user: "real_ops".to_string(),
                                        expected_password: "UpstreamPwd!99".to_string(),
                                    },
                                    handles: hs,
                                },
                            )
                            .await;
                        });
                    }
                }
            }
            drop(remote_listener);
        });

        let mut host = RelayHost::new_template(0);
        host.codename = "grace-mux-01".to_string();
        host.local_bind_host = "127.0.0.1".to_string();
        host.local_port = 0;
        host.agent_password = "LocalPwd!99".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "real_ops".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "UpstreamPwd!99".to_string(),
        };
        host.pinned_host_key_openssh = None;

        let creds = LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some(host.agent_password.clone()),
            dedicated_pubkey: None,
        };
        let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
        // 使用 180ms 认证宽限期验证 64 个空闲半开 TCP 连接被自动驱逐（修复 [HIGH-02]）
        let ctrl = start_host_relay_internal(
            host.clone(),
            creds,
            Uuid::new_v4(),
            None,
            Duration::from_millis(180),
            ev_tx,
        )
        .await
        .expect("start relay with short login grace");
        let local_port = ctrl.local_port;

        // 连续占满全部 64 个并发许可槽位且不发送 SSH 握手
        let mut idle_sockets = Vec::with_capacity(MAX_CONCURRENT_RELAY_SESSIONS);
        for _ in 0..MAX_CONCURRENT_RELAY_SESSIONS {
            let s = tokio::net::TcpStream::connect(("127.0.0.1", local_port))
                .await
                .expect("open idle tcp");
            idle_sockets.push(s);
        }
        // 等待认证前宽限期到期，64 个未认证空闲连接应被服务端主动断开并释放全部槽位
        tokio::time::sleep(Duration::from_millis(320)).await;

        // 此时合法 Agent 应能立即完成认证并执行命令（同时保留 idle_sockets 句柄未主动关闭）
        let client_cfg = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let mut local_session = client::connect(
            client_cfg,
            ("127.0.0.1", local_port),
            UpstreamClientHandler::permissive_for_test(),
        )
        .await
        .expect("legitimate agent must connect after pre-auth grace eviction");
        assert!(
            local_session
                .authenticate_password("grace-mux-01", "LocalPwd!99")
                .await
                .expect("auth")
                .success()
        );
        drop(idle_sockets);

        // 2. 验证 [MED-04]：多路复用长连接（ControlMaster）经历上游中断 + 一次重连失败后仍可自愈
        // 第 1 条通道正常执行
        let mut ch1 = local_session.channel_open_session().await.expect("ch1 open");
        ch1.exec(true, b"step1").await.expect("ch1 exec");
        let mut out1 = Vec::new();
        while let Some(msg) = ch1.wait().await {
            if let ChannelMsg::Data { data } = msg {
                out1.extend_from_slice(&data);
            }
        }
        assert!(String::from_utf8_lossy(&out1).contains("REMOTE_EXEC_OK:step1"));

        // 关闭上游服务器并断开其活跃连接，模拟上游短时宕机
        let _ = up_stop_tx.send(true);
        let _ = up_task1.await;
        tokio::time::sleep(Duration::from_millis(80)).await;

        // 第 2 条通道尝试重连但上游尚未恢复 -> 预期通道打开失败，但绝不能永久锁死 upstream_failed
        let prev_profile = runtime_retry_profile();
        set_runtime_retry_profile(UpstreamRetryProfile::Off);
        let ch2_res = local_session.channel_open_session().await;
        set_runtime_retry_profile(prev_profile);
        assert!(
            ch2_res.is_err(),
            "channel open while upstream is down should fail"
        );

        // 重启同端口上游服务器（使用相同主机公钥通过 TOFU 校验）
        let remote_listener2 = TcpListener::bind(("127.0.0.1", remote_port))
            .await
            .expect("rebind remote port");
        let (up_stop_tx2, mut up_stop_rx2) = watch::channel(false);
        let cfg2 = remote_cfg.clone();
        let up_task2 = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = up_stop_rx2.changed() => break,
                    accepted = remote_listener2.accept() => {
                        let Ok((sock, _)) = accepted else { break };
                        let c = cfg2.clone();
                        tokio::spawn(async move {
                            let _ = server::run_stream(
                                c,
                                sock,
                                MockRemoteSshServer {
                                    expected_user: "real_ops".to_string(),
                                    expected_password: "UpstreamPwd!99".to_string(),
                                },
                            )
                            .await;
                        });
                    }
                }
            }
        });

        // 第 3 条通道在同一条本地多路复用连接上必须成功自动重连上游
        let mut ch3 = local_session
            .channel_open_session()
            .await
            .expect("multiplexed session must recover after transient reconnect failure");
        ch3.exec(true, b"step3_recovered").await.expect("ch3 exec");
        let mut out3 = Vec::new();
        while let Some(msg) = ch3.wait().await {
            if let ChannelMsg::Data { data } = msg {
                out3.extend_from_slice(&data);
            }
        }
        assert!(String::from_utf8_lossy(&out3).contains("REMOTE_EXEC_OK:step3_recovered"));

        let _ = up_stop_tx2.send(true);
        let _ = up_task2.await;
        ctrl.stop();
    }

    #[tokio::test]
    async fn test_local_ssh_exec_redacts_before_truncation_and_kbd_interactive_enforces_quota() {
        use russh::server::Handler;

        // 1. 验证 [HIGH-02]：跨第 100 字符边界的真实密码/真实 IP 必须先脱敏再截断，且控制字符不得注入换行
        let mut host = RelayHost::new_template(0);
        host.codename = "edge-audit-01".to_string();
        host.real_host = "198.51.100.77".to_string();
        host.real_user = "real_ops_admin".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "TopSecretBoundaryPwd#2026!".to_string(),
        };
        let prefix = "a".repeat(88);
        let cmd = format!(
            "{} --pass=TopSecretBoundaryPwd#2026! --host=198.51.100.77\r\n[FAKE] injected",
            prefix
        );
        let preview = format_sanitized_exec_preview(cmd.as_bytes(), &host);
        assert!(preview.chars().count() <= 100);
        assert!(
            !preview.contains("TopSecret")
                && !preview.contains("Boundary")
                && !preview.contains("198.51"),
            "cross-100-char secret fragment must never leak into audit preview: {}",
            preview
        );
        assert!(
            !preview.contains('\n') && !preview.contains('\r'),
            "audit preview must strip control chars: {:?}",
            preview
        );

        // 2. 验证 [LOW-02]：keyboard-interactive 未知用户名同样计入失败配额并记录审计日志，满 5 次强制断开
        let (event_tx, mut event_rx) = mpsc::unbounded_channel();
        let (auth_done_tx, _auth_done_rx) = oneshot::channel();
        let live_creds = Arc::new(RwLock::new(LiveCredentials {
            mode: AgentAuthMode::EphemeralPassword,
            temp_password: Some("LocalPass123!".to_string()),
            dedicated_pubkey: None,
        }));
        let mut handler = LocalSshHandler::new(
            Arc::new(RwLock::new(host)),
            live_creds,
            "127.0.0.1:54321".parse().unwrap(),
            event_tx,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicU64::new(0)),
            auth_done_tx,
        );
        for attempt in 1..MAX_LOCAL_AUTH_ATTEMPTS {
            let res = handler
                .auth_keyboard_interactive(&format!("probe-user-{}", attempt), "", None)
                .await;
            assert!(
                matches!(res, Ok(Auth::Reject { .. })),
                "attempt {} should reject",
                attempt
            );
        }
        let final_res = handler
            .auth_keyboard_interactive("probe-user-final", "", None)
            .await;
        assert!(
            matches!(final_res, Err(russh::Error::Disconnect)),
            "5th unknown keyboard-interactive user must disconnect, got {:?}",
            final_res
        );
        let mut audit_count = 0usize;
        while let Ok(ev) = event_rx.try_recv() {
            if matches!(ev, RelayEvent::AuditLog { is_error: true, .. }) {
                audit_count += 1;
            }
        }
        assert!(
            audit_count >= MAX_LOCAL_AUTH_ATTEMPTS as usize,
            "unknown keyboard-interactive attempts must emit audit logs, got {}",
            audit_count
        );
    }
}
