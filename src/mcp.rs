use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, anyhow};
use bytes::Bytes;
use data_encoding::BASE64;
use russh::{Channel, ChannelMsg, Disconnect, client};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

use crate::models::{ProxyConfig, RealAuthConfig, RelayHost};
use crate::sftp::{
    MAX_POSIX_MODE, MAX_SFTP_TRANSFER_BYTES, sftp_download_on_channel_checked,
    sftp_upload_on_channel_checked,
};
use crate::ssh_relay::{
    UpstreamClientHandler, UpstreamRetryProfile, connect_upstream_with_retry,
    default_upstream_retry_backoffs, sanitize_bytes_all, sanitize_error_all, sanitize_output_all,
};
use crate::storage::{
    EncryptedStorage, MAX_UI_STATE_FILE_BYTES, read_bounded_regular_file_to_string,
    strip_windows_verbatim_prefix, write_secret_file_0600, zeroize_slice, zeroize_string,
};

/// 进程内 MCP 审计日志写入与轮转互斥锁（与跨进程 `mcp_audit.lock` 协同防止并发轮转丢日志，修复 [MED-01]）
static MCP_AUDIT_LOG_LOCK: StdMutex<()> = StdMutex::new(());

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

struct ZeroizingString(String);

impl std::ops::Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

const MCP_DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const MCP_SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const POOL_IDLE_TTL: Duration = Duration::from_secs(90);
const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 30;
const DEFAULT_SFTP_TIMEOUT_SECS: u64 = 60;
const MAX_TOOL_TIMEOUT_SECS: u64 = 600;
const MAX_EXEC_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDIO_LINE_BYTES: usize = 48 * 1024 * 1024;
const MAX_MCP_CONCURRENT_REQUESTS: usize = 16;
/// 并发在途 MCP 请求载荷内存预算（以 1 MiB 为 1 单位，总计 128 MiB，防止多路大载荷并行引发 >2 GiB 内存放大，修复 [MED-02]）
const MAX_MCP_INFLIGHT_PAYLOAD_MIB: usize = 128;
const MAX_MCP_AUDIT_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_AUDIT_HEAD_SAMPLE_BYTES: usize = 256;

#[derive(Default)]
struct VaultCache {
    mtime: Option<SystemTime>,
    file_len: u64,
    loaded: bool,
    hosts: Vec<RelayHost>,
}

struct PooledUpstream {
    fingerprint: [u8; 32],
    handle: Arc<client::Handle<UpstreamClientHandler>>,
    last_used: Instant,
}

/// 供桌面端「审计日志」与单主机详情页增量聚合读取的脱敏 MCP 审计条目
#[derive(Debug, Clone, Deserialize)]
pub struct McpAuditRecord {
    #[serde(default)]
    pub ts: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub codename: String,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub elapsed_ms: u128,
    #[serde(default)]
    pub detail: String,
}

/// 从 `<vault_dir>/mcp_audit.log` 读取最新 `limit` 条零端口 MCP 审计日志（按时间升序）
pub fn read_recent_mcp_audit_logs(base_dir: &Path, limit: usize) -> Vec<McpAuditRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let log_path = base_dir.join("mcp_audit.log");
    let Ok(raw) = read_bounded_regular_file_to_string(
        &log_path,
        MAX_MCP_AUDIT_LOG_BYTES.saturating_mul(2),
        "MCP 审计日志",
    ) else {
        return Vec::new();
    };
    let mut records: Vec<McpAuditRecord> = raw
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<McpAuditRecord>(line).ok())
        .take(limit)
        .collect();
    records.reverse();
    records
}

/// 用于跨轮询精确识别 `mcp_audit.log` 是否发生轮转/替换的文件身份标识（修复 [MED-06]）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuditFileIdentity {
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    pub first_line: Vec<u8>,
}

impl McpAuditFileIdentity {
    pub fn matches_same_file(&self, other: &Self) -> bool {
        #[cfg(unix)]
        if self.dev != other.dev || self.ino != other.ino {
            return false;
        }
        if self.first_line.is_empty() {
            return true;
        }
        if self.first_line.ends_with(b"\n") || self.first_line.len() >= MAX_AUDIT_HEAD_SAMPLE_BYTES {
            self.first_line == other.first_line
        } else {
            other.first_line.starts_with(&self.first_line)
        }
    }
}

fn inspect_audit_file_identity(file: &mut File, meta: &fs::Metadata) -> McpAuditFileIdentity {
    let mut head = [0u8; MAX_AUDIT_HEAD_SAMPLE_BYTES];
    let mut first_line = Vec::new();
    if file.seek(SeekFrom::Start(0)).is_ok()
        && let Ok(n) = file.read(&mut head)
    {
        let slice = &head[..n];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            first_line.extend_from_slice(&slice[..=nl]);
        } else {
            first_line.extend_from_slice(slice);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        McpAuditFileIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
            first_line,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        McpAuditFileIdentity { first_line }
    }
}

/// 增量读取 `mcp_audit.log` 的结构化返回结果（修复 [MED-06] / [LOW-02]）
#[derive(Debug, Clone)]
pub struct McpAuditIncrementalRead {
    pub records: Vec<McpAuditRecord>,
    pub next_offset: u64,
    pub file_len: u64,
    pub mtime: Option<SystemTime>,
    pub rotated: bool,
    pub file_id: McpAuditFileIdentity,
}

/// 增量读取 `<vault_dir>/mcp_audit.log` 自 `start_offset` 起的新完整 JSON 行。
/// 返回 `(新增记录, 下次读取字节偏移, 文件 mtime, 是否发生日志轮转/截断)`；
/// 文件不存在返回 `None`，避免对未启用 MCP 的机器产生额外 I/O。
pub fn read_mcp_audit_logs_from_offset(
    base_dir: &Path,
    start_offset: u64,
    max_tail_bytes: u64,
) -> Option<(Vec<McpAuditRecord>, u64, Option<SystemTime>, bool)> {
    read_mcp_audit_logs_from_offset_with_id(base_dir, start_offset, None, max_tail_bytes).map(
        |res| (res.records, res.next_offset, res.mtime, res.rotated),
    )
}

/// 带文件身份校验（Unix `(dev, ino)` + 全平台首行指纹）的增量读取接口，即使高频写入跨轮转后新文件长度 `>= start_offset` 也能准确识别轮转（修复 [MED-06]）
pub fn read_mcp_audit_logs_from_offset_with_id(
    base_dir: &Path,
    start_offset: u64,
    prev_identity: Option<&McpAuditFileIdentity>,
    max_tail_bytes: u64,
) -> Option<McpAuditIncrementalRead> {
    let log_path = base_dir.join("mcp_audit.log");
    let sym_meta = fs::symlink_metadata(&log_path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    let mut file = File::open(&log_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if sym_meta.dev() != meta.dev() || sym_meta.ino() != meta.ino() {
            return None;
        }
    }
    let file_len = meta.len();
    let mtime = meta.modified().ok();
    let cur_identity = inspect_audit_file_identity(&mut file, &meta);

    let identity_changed =
        prev_identity.is_some_and(|prev| !prev.matches_same_file(&cur_identity));
    let rotated = file_len < start_offset || identity_changed;
    let effective_start = if rotated { 0 } else { start_offset };
    let max_read_bytes = if max_tail_bytes > 0 {
        max_tail_bytes
    } else {
        MAX_MCP_AUDIT_LOG_BYTES.saturating_mul(2)
    };
    let unread_bytes = file_len.saturating_sub(effective_start);
    let jumped_to_tail = unread_bytes > max_read_bytes;
    let read_from = if jumped_to_tail {
        file_len - max_read_bytes
    } else {
        effective_start
    };
    if read_from >= file_len {
        return Some(McpAuditIncrementalRead {
            records: Vec::new(),
            next_offset: file_len,
            file_len,
            mtime,
            rotated,
            file_id: cur_identity,
        });
    }

    file.seek(SeekFrom::Start(read_from)).ok()?;
    let mut buf = Vec::with_capacity((file_len.saturating_sub(read_from).min(max_read_bytes)) as usize);
    (&mut file)
        .take(max_read_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_read_bytes {
        buf.truncate(max_read_bytes as usize);
    }

    // 仅消费至最后一个换行符，防止读到 MCP 进程正在写入的半行 JSON
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
        return Some(McpAuditIncrementalRead {
            records: Vec::new(),
            next_offset: read_from,
            file_len,
            mtime,
            rotated,
            file_id: cur_identity,
        });
    };
    let slice = &buf[..=last_nl];
    let next_offset = read_from + (slice.len() as u64);

    let parse_slice = if jumped_to_tail {
        match slice.iter().position(|&b| b == b'\n') {
            Some(first_nl) => &slice[first_nl + 1..],
            None => &[],
        }
    } else {
        slice
    };
    let text = String::from_utf8_lossy(parse_slice);
    let records: Vec<McpAuditRecord> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<McpAuditRecord>(line).ok())
        .collect();
    Some(McpAuditIncrementalRead {
        records,
        next_offset,
        file_len,
        mtime,
        rotated,
        file_id: cur_identity,
    })
}

#[derive(Default)]
struct UiRetryCache {
    mtime: Option<SystemTime>,
    file_len: u64,
    loaded: bool,
    backoffs: Vec<Duration>,
}

enum RetryPolicyMode {
    Fixed(Vec<Duration>),
    FollowUiState(AsyncMutex<UiRetryCache>),
}

/// 零监听端口的原生 stdio MCP Server（纯出站 russh + 代理穿透 + TOFU 绑定 + 短空闲连接池）
pub struct McpServer {
    storage: EncryptedStorage,
    retry_policy: RetryPolicyMode,
    vault_cache: AsyncMutex<VaultCache>,
    pool: AsyncMutex<HashMap<Uuid, PooledUpstream>>,
    dial_locks: AsyncMutex<HashMap<Uuid, Arc<AsyncMutex<()>>>>,
}

#[derive(Debug, Deserialize)]
struct PartialUiRetryPrefs {
    #[serde(default)]
    upstream_retry_profile: Option<UpstreamRetryProfile>,
}

fn load_retry_backoffs_from_ui_state(storage: &EncryptedStorage) -> Vec<Duration> {
    let prefs_path = storage.base_dir().join("ui_state.json");
    if let Ok(raw) =
        read_bounded_regular_file_to_string(&prefs_path, MAX_UI_STATE_FILE_BYTES, "UI 状态配置")
        && let Ok(parsed) = serde_json::from_str::<PartialUiRetryPrefs>(&raw)
        && let Some(profile) = parsed.upstream_retry_profile
    {
        return profile.backoffs();
    }
    default_upstream_retry_backoffs()
}

impl McpServer {
    pub fn new_default() -> Result<Self> {
        let storage = EncryptedStorage::new_default()?;
        Ok(Self::new_following_ui_state(storage))
    }

    pub fn new_following_ui_state(storage: EncryptedStorage) -> Self {
        Self {
            storage,
            retry_policy: RetryPolicyMode::FollowUiState(AsyncMutex::new(UiRetryCache::default())),
            vault_cache: AsyncMutex::new(VaultCache::default()),
            pool: AsyncMutex::new(HashMap::new()),
            dial_locks: AsyncMutex::new(HashMap::new()),
        }
    }

    pub fn with_storage_and_backoffs(
        storage: EncryptedStorage,
        retry_backoffs: Vec<Duration>,
    ) -> Self {
        Self {
            storage,
            retry_policy: RetryPolicyMode::Fixed(retry_backoffs),
            vault_cache: AsyncMutex::new(VaultCache::default()),
            pool: AsyncMutex::new(HashMap::new()),
            dial_locks: AsyncMutex::new(HashMap::new()),
        }
    }

    /// 热读取 `ui_state.json` 的上游瞬断退避策略，使桌面设置页修改对常驻 MCP 进程后续新会话即时生效（修复 [MED-04]）
    async fn current_retry_backoffs(&self) -> Vec<Duration> {
        match &self.retry_policy {
            RetryPolicyMode::Fixed(v) => v.clone(),
            RetryPolicyMode::FollowUiState(cache_lock) => {
                let prefs_path = self.storage.base_dir().join("ui_state.json");
                let meta = fs::metadata(&prefs_path).ok();
                let disk_mtime = meta.as_ref().and_then(|m| m.modified().ok());
                let disk_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);

                let mut cache = cache_lock.lock().await;
                if cache.loaded && cache.mtime == disk_mtime && cache.file_len == disk_len {
                    return cache.backoffs.clone();
                }
                let backoffs = load_retry_backoffs_from_ui_state(&self.storage);
                cache.mtime = disk_mtime;
                cache.file_len = disk_len;
                cache.loaded = true;
                cache.backoffs = backoffs.clone();
                backoffs
            }
        }
    }

    async fn cached_hosts_snapshot(&self) -> Vec<RelayHost> {
        self.vault_cache.lock().await.hosts.clone()
    }

    async fn load_hosts(&self, force_refresh: bool) -> Result<Vec<RelayHost>> {
        let vault_path = self.storage.vault_file_path();
        let meta = fs::metadata(&vault_path).ok();
        let disk_mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let disk_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);

        let mut cache = self.vault_cache.lock().await;
        if !force_refresh
            && cache.loaded
            && cache.mtime == disk_mtime
            && cache.file_len == disk_len
        {
            return Ok(cache.hosts.clone());
        }

        let hosts = self.storage.load_hosts()?;
        cache.mtime = disk_mtime;
        cache.file_len = disk_len;
        cache.loaded = true;
        cache.hosts = hosts.clone();
        Ok(hosts)
    }

    async fn find_host_with_all(&self, codename: &str) -> Result<(RelayHost, Vec<RelayHost>)> {
        let needle = codename.trim();
        if needle.is_empty() {
            return Err(anyhow!("参数 codename 不能为空"));
        }

        let hosts = match self.load_hosts(false).await {
            Ok(h) => h,
            Err(e) => {
                let cached = self.cached_hosts_snapshot().await;
                return Err(anyhow!(
                    "{}",
                    sanitize_error_all(&format!("加载主机仓库失败: {}", e), &cached)
                ));
            }
        };
        if let Some(h) = find_host_in_slice(&hosts, needle) {
            return Ok((h, hosts));
        }

        // 若未命中缓存，再强制热读取一次磁盘，避免同毫秒修改 vault.enc 时 mtime 粒度碰撞
        let fresh_hosts = match self.load_hosts(true).await {
            Ok(h) => h,
            Err(e) => {
                return Err(anyhow!(
                    "{}",
                    sanitize_error_all(&format!("加载主机仓库失败: {}", e), &hosts)
                ));
            }
        };
        find_host_in_slice(&fresh_hosts, needle)
            .map(|h| (h, fresh_hosts.clone()))
            .ok_or_else(|| {
                anyhow!(
                    "{}",
                    sanitize_error_all(
                        &format!(
                            "未找到代号为 [{}] 的受保护主机，请先调用 list_hosts 查看可用代号",
                            needle
                        ),
                        &fresh_hosts
                    )
                )
            })
    }

    async fn persist_tofu_host_key(
        &self,
        host_id: Uuid,
        real_host: &str,
        real_port: u16,
        pubkey_openssh: String,
    ) {
        let target_canon = crate::termius_import::canonicalize_endpoint_host(real_host);
        let tx_res = self.storage.transact_hosts(|hosts| {
            let mut changed = false;
            if let Some(h) = hosts.iter_mut().find(|h| h.id == host_id)
                && crate::termius_import::canonicalize_endpoint_host(&h.real_host) == target_canon
                && h.real_port == real_port
                && h.pinned_host_key_openssh.as_deref() != Some(pubkey_openssh.as_str())
            {
                h.pinned_host_key_openssh = Some(pubkey_openssh);
                h.updated_at = RelayHost::now_str();
                changed = true;
            }
            Ok((changed, (changed, hosts.clone())))
        });
        if let Ok((true, updated_hosts)) = tx_res {
            let meta = fs::metadata(self.storage.vault_file_path()).ok();
            let mut cache = self.vault_cache.lock().await;
            cache.mtime = meta.as_ref().and_then(|m| m.modified().ok());
            cache.file_len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            cache.loaded = true;
            cache.hosts = updated_hosts;
        }
    }

    async fn try_open_pooled_channel(
        &self,
        host_id: Uuid,
        fp: [u8; 32],
    ) -> Option<Channel<client::Msg>> {
        let cached_handle = {
            let mut pool = self.pool.lock().await;
            pool.retain(|_, entry| {
                entry.last_used.elapsed() < POOL_IDLE_TTL && !entry.handle.is_closed()
            });
            pool.get(&host_id)
                .filter(|entry| entry.fingerprint == fp && !entry.handle.is_closed())
                .map(|entry| entry.handle.clone())
        };

        let handle = cached_handle?;
        match timeout(Duration::from_secs(5), handle.channel_open_session()).await {
            Ok(Ok(channel)) => {
                let mut pool = self.pool.lock().await;
                if let Some(entry) = pool.get_mut(&host_id)
                    && Arc::ptr_eq(&entry.handle, &handle)
                {
                    entry.last_used = Instant::now();
                }
                Some(channel)
            }
            Ok(Err(_)) | Err(_) => {
                let mut pool = self.pool.lock().await;
                if pool
                    .get(&host_id)
                    .is_some_and(|e| Arc::ptr_eq(&e.handle, &handle))
                {
                    pool.remove(&host_id);
                }
                None
            }
        }
    }

    async fn open_session_channel(
        &self,
        host: &RelayHost,
        all_hosts: &[RelayHost],
    ) -> Result<Channel<client::Msg>> {
        let fp = host_connection_fingerprint(host);

        // 1. 无竞争快路径：优先尝试复用短空闲连接池中的上游会话
        if let Some(channel) = self.try_open_pooled_channel(host.id, fp).await {
            return Ok(channel);
        }

        // 2. 单主机建连归并（Singleflight）：防止同主机多条并发冷启动调用同时打满远端 sshd MaxStartups
        let dial_lock = {
            let mut locks = self.dial_locks.lock().await;
            locks
                .entry(host.id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(())))
                .clone()
        };
        let _dial_guard = dial_lock.lock().await;

        // 持锁后刷新缓存中的最新主机快照再二次检查连接池，确保首次 TOFU 绑定更新 fingerprint 后
        // 排队的并发请求仍能命中刚建好的上游会话（而非因旧 fingerprint 失配重复拨号）
        let latest_hosts = self.load_hosts(false).await.ok();
        let sanitize_scope = latest_hosts.as_deref().unwrap_or(all_hosts);
        let latest_host = latest_hosts
            .as_ref()
            .and_then(|hosts| hosts.iter().find(|h| h.id == host.id).cloned())
            .unwrap_or_else(|| host.clone());
        let latest_fp = host_connection_fingerprint(&latest_host);
        if let Some(channel) = self
            .try_open_pooled_channel(latest_host.id, latest_fp)
            .await
        {
            return Ok(channel);
        }

        // 3. 发起纯出站建连（按最新 ui_state.json 退避策略重试；TOFU 指纹冲突与认证失败绝不重试）
        let retry_backoffs = self.current_retry_backoffs().await;
        let live_host = Arc::new(RwLock::new(latest_host.clone()));
        let (handle, _elapsed_ms) =
            connect_upstream_with_retry(&latest_host, live_host.clone(), None, &retry_backoffs)
                .await
                .map_err(|e| anyhow!("{}", sanitize_error_all(&e.to_string(), sanitize_scope)))?;

        // 首次绑定或旧格式公钥经运行时规范化后，统一原子写回 vault.enc（修复 [MED-01]）
        let updated_pinned = live_host
            .read()
            .ok()
            .and_then(|h| h.pinned_host_key_openssh.clone())
            .filter(|pk| latest_host.pinned_host_key_openssh.as_deref() != Some(pk.as_str()));

        let mut updated_host = latest_host.clone();
        if let Some(pk) = updated_pinned {
            self.persist_tofu_host_key(
                latest_host.id,
                &latest_host.real_host,
                latest_host.real_port,
                pk.clone(),
            )
            .await;
            updated_host.pinned_host_key_openssh = Some(pk);
        }

        let shared = Arc::new(handle);
        let channel = shared
            .channel_open_session()
            .await
            .map_err(|e| {
                anyhow!(
                    "打开远端 SSH 会话通道失败: {}",
                    sanitize_error_all(&e.to_string(), sanitize_scope)
                )
            })?;

        let updated_fp = host_connection_fingerprint(&updated_host);
        let mut pool = self.pool.lock().await;
        pool.insert(
            latest_host.id,
            PooledUpstream {
                fingerprint: updated_fp,
                handle: shared,
                last_used: Instant::now(),
            },
        );
        Ok(channel)
    }

    pub async fn shutdown(&self) {
        let handles: Vec<Arc<client::Handle<UpstreamClientHandler>>> = {
            let mut pool = self.pool.lock().await;
            pool.drain().map(|(_, entry)| entry.handle).collect()
        };
        self.dial_locks.lock().await.clear();
        for h in handles {
            let _ = timeout(
                Duration::from_secs(2),
                h.disconnect(Disconnect::ByApplication, "AgentGate MCP shutdown", "en"),
            )
            .await;
        }
    }

    /// 处理单条 JSON-RPC 2.0 消息；通知类消息返回 `None`（不写响应）
    pub async fn handle_message(&self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(jsonrpc_error(Value::Null, -32600, "Invalid Request"));
        };

        let id_opt = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id_opt.map(|id| jsonrpc_error(id, -32600, "Invalid Request: missing method"));
        };
        let params = obj.get("params").cloned().unwrap_or(Value::Null);

        // JSON-RPC Notification（无 id 字段）不返回响应
        let id = id_opt?;

        match method {
            "initialize" => {
                let requested_ver = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(MCP_DEFAULT_PROTOCOL_VERSION);
                let negotiated = if MCP_SUPPORTED_PROTOCOL_VERSIONS.contains(&requested_ver) {
                    requested_ver
                } else {
                    MCP_DEFAULT_PROTOCOL_VERSION
                };
                Some(jsonrpc_ok(
                    id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "agent-gate",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": "AgentGate zero-port SSH MCP server. Always call list_hosts first and target servers exclusively by codename. Real IPs, ports, usernames, passwords, private keys, and proxy credentials are isolated inside AgentGate and never exposed."
                    }),
                ))
            }
            "ping" => Some(jsonrpc_ok(id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": mcp_tool_definitions() }))),
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(jsonrpc_error(id, -32602, "Invalid params: missing tool name"));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let tool_result = self.dispatch_tool_call(tool_name, args).await;
                Some(jsonrpc_ok(id, tool_result))
            }
            _ => Some(jsonrpc_error(
                id,
                -32601,
                &format!("Method not found: {}", method),
            )),
        }
    }

    async fn dispatch_tool_call(&self, name: &str, args: Value) -> Value {
        let started = Instant::now();
        let raw_codename = args
            .get("codename")
            .and_then(Value::as_str)
            .unwrap_or("-")
            .trim()
            .to_string();
        let result = match name {
            "list_hosts" => self.tool_list_hosts().await,
            "ssh_exec" => self.tool_ssh_exec(args).await,
            "ssh_upload" => self.tool_ssh_upload(args).await,
            "ssh_download" => self.tool_ssh_download(args).await,
            other => {
                let hosts = self.load_hosts(false).await.unwrap_or_default();
                tool_error_result(&sanitize_error_all(&format!("未知工具: {}", other), &hosts))
            }
        };
        let is_err = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let raw_detail = if is_err {
            result
                .get("content")
                .and_then(|c| c.get(0))
                .and_then(|item| item.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("执行失败")
                .to_string()
        } else {
            match name {
                "list_hosts" => "查询可用主机代号列表".to_string(),
                "ssh_exec" => "远端命令执行完成".to_string(),
                "ssh_upload" => "SFTP 上传完成".to_string(),
                "ssh_download" => "SFTP 下载完成".to_string(),
                _ => "MCP 工具调用完成".to_string(),
            }
        };
        let hosts_snapshot = match self.load_hosts(false).await {
            Ok(h) => h,
            Err(_) => self.cached_hosts_snapshot().await,
        };
        let sanitized_tool = sanitize_error_all(name, &hosts_snapshot);
        let sanitized_codename = sanitize_error_all(&raw_codename, &hosts_snapshot);
        let sanitized_detail = sanitize_error_all(&raw_detail, &hosts_snapshot);
        let base_dir = self.storage.base_dir().to_path_buf();
        let elapsed_ms = started.elapsed().as_millis();
        let _ = tokio::task::spawn_blocking(move || {
            append_audit_log_locked(
                &base_dir,
                &sanitized_tool,
                &sanitized_codename,
                !is_err,
                elapsed_ms,
                &sanitized_detail,
            );
        })
        .await;
        result
    }

    async fn tool_list_hosts(&self) -> Value {
        let hosts = match self.load_hosts(false).await {
            Ok(h) => h,
            Err(e) => {
                let cached = self.cached_hosts_snapshot().await;
                return tool_error_result(&sanitize_error_all(
                    &format!("加载主机仓库失败: {}", e),
                    &cached,
                ));
            }
        };

        let items: Vec<Value> = hosts
            .iter()
            .map(|h| {
                let proxy_mode = match h.proxy {
                    ProxyConfig::None => "none",
                    ProxyConfig::Socks5 { .. } => "socks5",
                    ProxyConfig::HttpConnect { .. } => "http_connect",
                };
                let (auth_type, has_fallback_password) = match &h.real_auth {
                    RealAuthConfig::Password { .. } => ("password", false),
                    RealAuthConfig::PrivateKey {
                        fallback_password, ..
                    } => (
                        "private_key",
                        fallback_password.as_deref().is_some_and(|p| !p.is_empty()),
                    ),
                };
                json!({
                    "codename": h.codename,
                    "group": sanitize_error_all(&h.group, &hosts),
                    "label": sanitize_error_all(&h.label, &hosts),
                    "proxy_mode": proxy_mode,
                    "auth_type": auth_type,
                    "has_fallback_password": has_fallback_password,
                    "tofu_pinned": h.pinned_host_key_openssh.is_some(),
                    "updated_at": h.updated_at,
                })
            })
            .collect();

        let payload = json!({ "hosts": items });
        let raw_text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
        tool_ok_result(&raw_text)
    }

    async fn tool_ssh_exec(&self, args: Value) -> Value {
        let Some(codename) = args.get("codename").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: codename");
        };
        let Some(command) = args.get("command").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: command");
        };
        if command.trim().is_empty() {
            return tool_error_result("参数 command 不能为空");
        }
        let stdin_payload = args
            .get("stdin")
            .and_then(Value::as_str)
            .map(|s| ZeroizingString(s.to_string()));
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_EXEC_TIMEOUT_SECS)
            .clamp(1, MAX_TOOL_TIMEOUT_SECS);

        let (host, all_hosts) = match self.find_host_with_all(codename).await {
            Ok(pair) => pair,
            Err(e) => return tool_error_result(&e.to_string()),
        };

        let channel = match self.open_session_channel(&host, &all_hosts).await {
            Ok(c) => c,
            Err(e) => return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
        };

        let (mut read_half, write_half) = channel.split();
        if let Err(e) = write_half.exec(true, command.as_bytes()).await {
            let close_ok = matches!(
                timeout(Duration::from_secs(2), write_half.close()).await,
                Ok(Ok(()))
            );
            if !close_ok {
                let mut pool = self.pool.lock().await;
                pool.remove(&host.id);
            }
            return tool_error_result(&sanitize_error_all(
                &format!("发送远端执行指令失败: {}", e),
                &all_hosts,
            ));
        }

        let exec_res = timeout(Duration::from_secs(timeout_secs), async {
            let mut stdout_buf = ZeroizingBytes(Vec::new());
            let mut stderr_buf = ZeroizingBytes(Vec::new());
            let mut truncated = false;
            let mut exit_code: Option<u32> = None;
            let mut exit_signal: Option<String> = None;
            let mut exec_accepted = false;

            // 先等待远端确认 exec 请求（同时缓存任何提前到达的数据包）
            loop {
                match read_half.wait().await {
                    Some(ChannelMsg::Success) => {
                        exec_accepted = true;
                        break;
                    }
                    Some(ChannelMsg::Failure) => {
                        return Err(anyhow!("远端 SSH 服务器拒绝执行该命令"));
                    }
                    Some(ChannelMsg::Data { data }) => {
                        append_capped(&mut stdout_buf.0, &data, MAX_EXEC_STREAM_BYTES, &mut truncated);
                    }
                    Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                        append_capped(&mut stderr_buf.0, &data, MAX_EXEC_STREAM_BYTES, &mut truncated);
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit_code = Some(exit_status);
                    }
                    Some(ChannelMsg::Close) | None => break,
                    _ => {}
                }
            }

            if exec_accepted {
                // 全双工并发：同时写入 stdin 分块并持续排空远端 stdout/stderr，避免大载荷过滤命令触发 SSH 窗口与管道死锁（修复 [MED-01]）
                let mut writer_done = false;
                let mut write_err: Option<anyhow::Error> = None;
                let write_ref = &write_half;
                let writer_fut = async move {
                    if let Some(input) = stdin_payload {
                        for chunk in input.0.as_bytes().chunks(32 * 1024) {
                            write_ref
                                .data_bytes(Bytes::copy_from_slice(chunk))
                                .await
                                .map_err(|e| anyhow!("写入命令 stdin 失败: {}", e))?;
                        }
                    }
                    let _ = write_ref.eof().await;
                    Ok::<(), anyhow::Error>(())
                };
                tokio::pin!(writer_fut);

                loop {
                    tokio::select! {
                        res = &mut writer_fut, if !writer_done => {
                            writer_done = true;
                            if let Err(e) = res {
                                write_err = Some(e);
                            }
                        }
                        msg = read_half.wait() => {
                            match msg {
                                Some(ChannelMsg::Data { data }) => {
                                    append_capped(
                                        &mut stdout_buf.0,
                                        &data,
                                        MAX_EXEC_STREAM_BYTES,
                                        &mut truncated,
                                    );
                                }
                                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                                    append_capped(
                                        &mut stderr_buf.0,
                                        &data,
                                        MAX_EXEC_STREAM_BYTES,
                                        &mut truncated,
                                    );
                                }
                                Some(ChannelMsg::ExitStatus { exit_status }) => {
                                    exit_code = Some(exit_status);
                                }
                                Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                                    exit_signal = Some(format!("{:?}", signal_name));
                                }
                                Some(ChannelMsg::Close) | None => break,
                                _ => {}
                            }
                        }
                    }
                }

                if let Some(e) = write_err
                    && exit_code.is_none()
                    && exit_signal.is_none()
                {
                    return Err(e);
                }
            }

            Ok((stdout_buf, stderr_buf, exit_code, exit_signal, truncated))
        })
        .await;

        let close_ok = matches!(
            timeout(Duration::from_secs(2), write_half.close()).await,
            Ok(Ok(()))
        );
        if !close_ok || exec_res.is_err() {
            let mut pool = self.pool.lock().await;
            pool.remove(&host.id);
        }

        match exec_res {
            Ok(Ok((stdout_buf, stderr_buf, exit_code, exit_signal, truncated))) => {
                // 下沉至 blocking 线程池执行全库脱敏，避免阻塞 MCP 异步工作线程，同时零化非 UTF-8 临时副本（修复 [HIGH-01] / [HIGH-02] / [LOW-03]）
                let hosts_for_sanitize = all_hosts;
                let sanitized_res = tokio::task::spawn_blocking(move || {
                    let stdout_text = match std::str::from_utf8(&stdout_buf.0) {
                        Ok(s) => ZeroizingString(sanitize_output_all(s, &hosts_for_sanitize)),
                        Err(_) => {
                            let lossy =
                                ZeroizingString(String::from_utf8_lossy(&stdout_buf.0).into_owned());
                            ZeroizingString(sanitize_output_all(&lossy.0, &hosts_for_sanitize))
                        }
                    };
                    let stderr_text = match std::str::from_utf8(&stderr_buf.0) {
                        Ok(s) => ZeroizingString(sanitize_output_all(s, &hosts_for_sanitize)),
                        Err(_) => {
                            let lossy =
                                ZeroizingString(String::from_utf8_lossy(&stderr_buf.0).into_owned());
                            ZeroizingString(sanitize_output_all(&lossy.0, &hosts_for_sanitize))
                        }
                    };
                    let sig = exit_signal.map(|s| sanitize_output_all(&s, &hosts_for_sanitize));
                    drop(stdout_buf);
                    drop(stderr_buf);
                    (stdout_text, stderr_text, sig)
                })
                .await;
                let (stdout, stderr, exit_signal) = match sanitized_res {
                    Ok(v) => v,
                    Err(_) => return tool_error_result("远端输出脱敏任务异常中断"),
                };
                let payload = json!({
                    "codename": host.codename,
                    "exit_code": exit_code.unwrap_or(0),
                    "exit_signal": exit_signal,
                    "stdout": &stdout.0,
                    "stderr": &stderr.0,
                    "truncated": truncated,
                    "timed_out": false
                });
                drop(stdout);
                drop(stderr);
                let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                tool_ok_result(&text)
            }
            Ok(Err(e)) => tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
            Err(_) => tool_error_result(&sanitize_error_all(
                &format!(
                    "命令在代号 [{}] 上执行超时（>{}s），已中止远端通道",
                    host.codename, timeout_secs
                ),
                &all_hosts,
            )),
        }
    }

    async fn tool_ssh_upload(&self, args: Value) -> Value {
        let Some(codename) = args.get("codename").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: codename");
        };
        let Some(remote_path) = args.get("remote_path").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: remote_path");
        };
        if remote_path.trim().is_empty() {
            return tool_error_result("参数 remote_path 不能为空");
        }
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SFTP_TIMEOUT_SECS)
            .clamp(1, MAX_TOOL_TIMEOUT_SECS);
        let mode = match args.get("mode") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let Some(m) = v.as_u64().filter(|&m| m <= u64::from(MAX_POSIX_MODE)) else {
                    return tool_error_result(
                        "参数 mode 必须是 0..=4095 (0o7777) 之间的整数 POSIX 权限位（例如 384=0600, 420=0644, 493=0755）",
                    );
                };
                Some(m as u32)
            }
        };

        let local_path = args.get("local_path").and_then(Value::as_str);
        let content_utf8 = args.get("content").and_then(Value::as_str);
        let content_b64 = args.get("content_base64").and_then(Value::as_str);

        let provided_sources = usize::from(local_path.is_some())
            + usize::from(content_utf8.is_some())
            + usize::from(content_b64.is_some());
        if provided_sources != 1 {
            return tool_error_result(
                "ssh_upload 必须且只能提供 local_path、content、content_base64 中的一项",
            );
        }

        let (host, all_hosts) = match self.find_host_with_all(codename).await {
            Ok(pair) => pair,
            Err(e) => return tool_error_result(&e.to_string()),
        };

        let data = ZeroizingBytes(if let Some(lp) = local_path {
            let validated = match validate_mcp_local_path(lp, &self.storage) {
                Ok(p) => p,
                Err(e) => {
                    return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts));
                }
            };
            match crate::storage::read_bounded_regular_file(
                &validated,
                MAX_SFTP_TRANSFER_BYTES as u64,
                "本地上传文件",
            ) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts));
                }
            }
        } else if let Some(text) = content_utf8 {
            if text.len() > MAX_SFTP_TRANSFER_BYTES {
                return tool_error_result(&format!(
                    "内联文本内容超过上传上限 ({} bytes)",
                    MAX_SFTP_TRANSFER_BYTES
                ));
            }
            text.as_bytes().to_vec()
        } else if let Some(b64) = content_b64 {
            let trimmed = b64.trim();
            let max_b64_len = (MAX_SFTP_TRANSFER_BYTES / 3 + 1) * 4;
            if trimmed.len() > max_b64_len {
                return tool_error_result(&format!(
                    "content_base64 内容超过上传上限 ({} bytes)",
                    MAX_SFTP_TRANSFER_BYTES
                ));
            }
            match BASE64.decode(trimmed.as_bytes()) {
                Ok(bytes) if bytes.len() <= MAX_SFTP_TRANSFER_BYTES => bytes,
                Ok(mut bytes) => {
                    zeroize_slice(&mut bytes);
                    return tool_error_result(&format!(
                        "content_base64 解码后超过上传上限 ({} bytes)",
                        MAX_SFTP_TRANSFER_BYTES
                    ));
                }
                Err(e) => return tool_error_result(&format!("解码 content_base64 失败: {}", e)),
            }
        } else {
            unreachable!()
        });

        let channel = match self.open_session_channel(&host, &all_hosts).await {
            Ok(c) => c,
            Err(e) => return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
        };

        let (upload_res, session_healthy) = sftp_upload_on_channel_checked(
            channel,
            remote_path,
            &data.0,
            mode,
            Duration::from_secs(timeout_secs),
        )
        .await;
        drop(data);
        if !session_healthy {
            let mut pool = self.pool.lock().await;
            pool.remove(&host.id);
        }
        match upload_res {
            Ok(bytes_written) => {
                let payload = json!({
                    "codename": host.codename,
                    "remote_path": sanitize_error_all(remote_path, &all_hosts),
                    "bytes_written": bytes_written
                });
                let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                tool_ok_result(&text)
            }
            Err(e) => tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
        }
    }

    async fn tool_ssh_download(&self, args: Value) -> Value {
        let Some(codename) = args.get("codename").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: codename");
        };
        let Some(remote_path) = args.get("remote_path").and_then(Value::as_str) else {
            return tool_error_result("缺少必填参数: remote_path");
        };
        if remote_path.trim().is_empty() {
            return tool_error_result("参数 remote_path 不能为空");
        }
        let local_path = args
            .get("local_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let encoding = args
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("auto");
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SFTP_TIMEOUT_SECS)
            .clamp(1, MAX_TOOL_TIMEOUT_SECS);

        let (host, all_hosts) = match self.find_host_with_all(codename).await {
            Ok(pair) => pair,
            Err(e) => return tool_error_result(&e.to_string()),
        };

        // 在发起网络下载前先完成本地路径沙箱校验，防止越权路径浪费出站传输
        let prevalidated_dest = if let Some(lp) = local_path {
            match validate_mcp_local_path(lp, &self.storage) {
                Ok(p) => Some((lp, p)),
                Err(e) => {
                    return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts));
                }
            }
        } else {
            None
        };

        let channel = match self.open_session_channel(&host, &all_hosts).await {
            Ok(c) => c,
            Err(e) => return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
        };

        let (download_res, session_healthy) = sftp_download_on_channel_checked(
            channel,
            remote_path,
            MAX_SFTP_TRANSFER_BYTES,
            Duration::from_secs(timeout_secs),
        )
        .await;
        if !session_healthy {
            let mut pool = self.pool.lock().await;
            pool.remove(&host.id);
        }
        let bytes = ZeroizingBytes(match download_res {
            Ok(b) => b,
            Err(e) => return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts)),
        });

        let hosts_for_sanitize = all_hosts.clone();
        let sanitize_res = tokio::task::spawn_blocking(move || {
            let safe_bytes = ZeroizingBytes(sanitize_bytes_all(&bytes.0, &hosts_for_sanitize));
            let redacted = safe_bytes.0 != bytes.0;
            drop(bytes);
            (safe_bytes, redacted)
        })
        .await;
        let (safe_bytes, redacted) = match sanitize_res {
            Ok(v) => v,
            Err(_) => return tool_error_result("下载内容脱敏任务异常中断"),
        };

        if let Some((lp, _)) = prevalidated_dest {
            // 落盘前再次执行规范路径与符号链接复检，压缩 TOCTOU 竞态窗口
            let dest = match validate_mcp_local_path(lp, &self.storage) {
                Ok(p) => p,
                Err(e) => {
                    return tool_error_result(&sanitize_error_all(&e.to_string(), &all_hosts));
                }
            };
            if let Some(parent) = dest.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return tool_error_result(&sanitize_error_all(
                    &format!("创建本地目标目录失败: {}", e),
                    &all_hosts,
                ));
            }
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && (meta.file_type().is_symlink() || meta.is_dir())
            {
                return tool_error_result("出于安全隔离策略，拒绝覆盖符号链接或目录目标");
            }
            if let Err(e) = write_secret_file_0600(&dest, &safe_bytes.0) {
                return tool_error_result(&sanitize_error_all(
                    &format!("写入本地文件失败: {}", e),
                    &all_hosts,
                ));
            }
            let payload = json!({
                "codename": host.codename,
                "remote_path": sanitize_error_all(remote_path, &all_hosts),
                "local_path": sanitize_error_all(lp, &all_hosts),
                "bytes_read": safe_bytes.0.len(),
                "redacted": redacted
            });
            drop(safe_bytes);
            let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
            return tool_ok_result(&text);
        }

        let payload = if encoding == "base64" {
            let encoded = ZeroizingString(BASE64.encode(&safe_bytes.0));
            json!({
                "codename": host.codename,
                "remote_path": sanitize_error_all(remote_path, &all_hosts),
                "bytes_read": safe_bytes.0.len(),
                "redacted": redacted,
                "encoding": "base64",
                "content_base64": &encoded.0
            })
        } else if let Ok(text_utf8) = std::str::from_utf8(&safe_bytes.0) {
            json!({
                "codename": host.codename,
                "remote_path": sanitize_error_all(remote_path, &all_hosts),
                "bytes_read": safe_bytes.0.len(),
                "redacted": redacted,
                "encoding": "utf8",
                "content": text_utf8
            })
        } else if encoding == "utf8" {
            let lossy = ZeroizingString(String::from_utf8_lossy(&safe_bytes.0).into_owned());
            let sanitized_lossy = ZeroizingString(sanitize_output_all(&lossy.0, &all_hosts));
            let extra_redacted = sanitized_lossy.0 != lossy.0;
            drop(lossy);
            json!({
                "codename": host.codename,
                "remote_path": sanitize_error_all(remote_path, &all_hosts),
                "bytes_read": safe_bytes.0.len(),
                "redacted": redacted || extra_redacted,
                "encoding": "utf8",
                "content": &sanitized_lossy.0
            })
        } else {
            let encoded = ZeroizingString(BASE64.encode(&safe_bytes.0));
            json!({
                "codename": host.codename,
                "remote_path": sanitize_error_all(remote_path, &all_hosts),
                "bytes_read": safe_bytes.0.len(),
                "redacted": redacted,
                "encoding": "base64",
                "content_base64": &encoded.0
            })
        };
        drop(safe_bytes);

        let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
        tool_ok_result(&text)
    }
}

fn append_audit_log_locked(
    base_dir: &Path,
    tool: &str,
    codename: &str,
    ok: bool,
    elapsed_ms: u128,
    detail: &str,
) {
    let _in_proc = MCP_AUDIT_LOG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let lock_path = base_dir.join("mcp_audit.lock");
    #[cfg(unix)]
    let lock_file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .ok()
    };
    #[cfg(not(unix))]
    let lock_file = {
        let existed = lock_path.exists();
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .ok();
        if f.is_some() && !existed {
            let _ = crate::storage::set_file_permissions_0600(&lock_path);
        }
        f
    };
    if let Some(ref lf) = lock_file {
        let _ = lf.lock();
    }

    let log_path = base_dir.join("mcp_audit.log");
    if let Ok(meta) = fs::symlink_metadata(&log_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        if meta.len() >= MAX_MCP_AUDIT_LOG_BYTES {
            let rotated = base_dir.join("mcp_audit.log.1");
            let _ = fs::rename(&log_path, rotated);
        }
    }
    let safe_tool: String = tool
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    let safe_codename: String = codename
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let safe_detail: String = detail
        .chars()
        .filter(|c| !c.is_control())
        .take(140)
        .collect();
    let entry_id = Uuid::new_v4().simple().to_string();
    let entry = json!({
        "id": &entry_id[..12],
        "ts": RelayHost::now_str(),
        "tool": safe_tool,
        "codename": safe_codename,
        "ok": ok,
        "elapsed_ms": elapsed_ms,
        "detail": safe_detail,
    });
    let Ok(mut line) = serde_json::to_vec(&entry) else {
        return;
    };
    line.push(b'\n');

    #[cfg(unix)]
    let file_res = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)
    };
    #[cfg(not(unix))]
    let file_res = {
        let existed = log_path.exists();
        let res = OpenOptions::new().create(true).append(true).open(&log_path);
        if res.is_ok() && !existed {
            let _ = crate::storage::set_file_permissions_0600(&log_path);
        }
        res
    };

    if let Ok(mut f) = file_res {
        let _ = f.write_all(&line);
    }
}

fn find_host_in_slice(hosts: &[RelayHost], codename: &str) -> Option<RelayHost> {
    hosts
        .iter()
        .find(|h| h.codename == codename)
        .or_else(|| hosts.iter().find(|h| h.codename.eq_ignore_ascii_case(codename)))
        .cloned()
}

fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], cap: usize, truncated: &mut bool) {
    if buf.len() >= cap {
        *truncated = true;
        return;
    }
    let remaining = cap - buf.len();
    if chunk.len() > remaining {
        buf.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    } else {
        buf.extend_from_slice(chunk);
    }
}

fn update_len_prefixed(ctx: &mut ring::digest::Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u64).to_be_bytes());
    ctx.update(bytes);
}

fn update_opt_str(ctx: &mut ring::digest::Context, opt: Option<&str>) {
    match opt {
        Some(s) => {
            ctx.update(&[1]);
            update_len_prefixed(ctx, s.as_bytes());
        }
        None => ctx.update(&[0]),
    }
}

/// 零堆明文副本计算连接指纹（避免 `serde_json::to_vec` 在堆上遗留未零化凭据，修复 [MED-03]）
fn host_connection_fingerprint(host: &RelayHost) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    update_len_prefixed(&mut ctx, host.real_host.as_bytes());
    ctx.update(&host.real_port.to_be_bytes());
    update_len_prefixed(&mut ctx, host.real_user.as_bytes());
    match &host.real_auth {
        RealAuthConfig::Password { password } => {
            ctx.update(&[1]);
            update_len_prefixed(&mut ctx, password.as_bytes());
        }
        RealAuthConfig::PrivateKey {
            private_key_pem,
            passphrase,
            fallback_password,
        } => {
            ctx.update(&[2]);
            update_len_prefixed(&mut ctx, private_key_pem.as_bytes());
            update_opt_str(&mut ctx, passphrase.as_deref());
            update_opt_str(&mut ctx, fallback_password.as_deref());
        }
    }
    match &host.proxy {
        ProxyConfig::None => ctx.update(&[0]),
        ProxyConfig::Socks5 {
            host: ph,
            port,
            username,
            password,
        } => {
            ctx.update(&[1]);
            update_len_prefixed(&mut ctx, ph.as_bytes());
            ctx.update(&port.to_be_bytes());
            update_opt_str(&mut ctx, username.as_deref());
            update_opt_str(&mut ctx, password.as_deref());
        }
        ProxyConfig::HttpConnect {
            host: ph,
            port,
            username,
            password,
        } => {
            ctx.update(&[2]);
            update_len_prefixed(&mut ctx, ph.as_bytes());
            ctx.update(&port.to_be_bytes());
            update_opt_str(&mut ctx, username.as_deref());
            update_opt_str(&mut ctx, password.as_deref());
        }
    }
    update_opt_str(&mut ctx, host.pinned_host_key_openssh.as_deref());
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_ok_result(text: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn tool_error_result(message: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message
            }
        ],
        "isError": true
    })
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "list_hosts",
            "description": "List all configured SSH target hosts in AgentGate by their safe codenames. Never exposes real IPs, ports, usernames, secrets, or proxy credentials.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "ssh_exec",
            "description": "Execute a non-interactive shell command on a target SSH host identified by codename over a zero-port outbound SSH connection. All stdout, stderr, and error messages are strictly sanitized.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "codename": {
                        "type": "string",
                        "description": "Unique host codename returned by list_hosts."
                    },
                    "command": {
                        "type": "string",
                        "description": "Non-interactive shell command to run on the remote host."
                    },
                    "stdin": {
                        "type": "string",
                        "description": "Optional UTF-8 input written to the command's stdin before sending EOF."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "default": 30,
                        "description": "Execution timeout in seconds (default 30, max 600)."
                    }
                },
                "required": ["codename", "command"],
                "additionalProperties": false
            }
        },
        {
            "name": "ssh_upload",
            "description": "Upload a local file or inline content to a remote path via SFTP on a target host identified by codename. Provide exactly one of local_path, content, or content_base64.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "codename": {
                        "type": "string",
                        "description": "Unique host codename returned by list_hosts."
                    },
                    "remote_path": {
                        "type": "string",
                        "description": "Destination file path on the remote host."
                    },
                    "local_path": {
                        "type": "string",
                        "description": "Path to a local file to read and upload."
                    },
                    "content": {
                        "type": "string",
                        "description": "Inline UTF-8 text content to write to the remote file."
                    },
                    "content_base64": {
                        "type": "string",
                        "description": "Inline base64-encoded binary content to write to the remote file."
                    },
                    "mode": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 4095,
                        "description": "Optional POSIX permission bits in 0..=4095 (for example 384 for 0600, 420 for 0644, or 493 for 0755)."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "default": 60,
                        "description": "Transfer timeout in seconds (default 60, max 600)."
                    }
                },
                "required": ["codename", "remote_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "ssh_download",
            "description": "Download a remote file via SFTP from a target host identified by codename. Either saves to local_path or returns inline sanitized text/base64 content.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "codename": {
                        "type": "string",
                        "description": "Unique host codename returned by list_hosts."
                    },
                    "remote_path": {
                        "type": "string",
                        "description": "Source file path on the remote host."
                    },
                    "local_path": {
                        "type": "string",
                        "description": "Optional local destination path to save the downloaded bytes."
                    },
                    "encoding": {
                        "type": "string",
                        "enum": ["auto", "utf8", "base64"],
                        "default": "auto",
                        "description": "Inline return encoding when local_path is omitted."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "default": 60,
                        "description": "Transfer timeout in seconds (default 60, max 600)."
                    }
                },
                "required": ["codename", "remote_path"],
                "additionalProperties": false
            }
        }
    ])
}

/// 规范化本地路径并检测悬空符号链接（用 `symlink_metadata` 代替 `exists()`，防止指向不存在目标的软链绕过校验）
fn resolve_canonical_like(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // 词法归约 `..` 之前先检查原路径本身是否为悬空符号链接
    if let Ok(meta) = fs::symlink_metadata(&abs)
        && meta.file_type().is_symlink()
        && fs::canonicalize(&abs).is_err()
    {
        return Err(anyhow!("出于安全隔离策略，MCP 拒绝访问悬空或无法解析的符号链接"));
    }

    if let Ok(canon) = fs::canonicalize(&abs) {
        return Ok(canon);
    }

    let mut cur = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while fs::symlink_metadata(cur).is_err() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
    }

    if let Ok(meta) = fs::symlink_metadata(cur)
        && meta.file_type().is_symlink()
        && fs::canonicalize(cur).is_err()
    {
        return Err(anyhow!("出于安全隔离策略，MCP 拒绝通过悬空符号链接访问路径"));
    }

    let mut resolved = fs::canonicalize(cur)
        .map_err(|e| anyhow!("无法规范化父目录路径: {}", e))?;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }

    let mut clean = PathBuf::new();
    for comp in resolved.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }
    Ok(clean)
}

fn path_matches_sensitive_prefix(candidate: &Path, blocked: &Path) -> bool {
    let blocked_norm = fs::canonicalize(blocked)
        .or_else(|_| resolve_canonical_like(blocked))
        .unwrap_or_else(|_| blocked.to_path_buf());
    // 统一经组件级跨平台前缀剥离（自动剥离 Windows `\\?\` verbatim 前缀、兼容 `/` 与 `\` 分隔符及 macOS/Windows 大小写无关匹配，修复 [MED-04]）
    strip_prefix_platform(candidate, &blocked_norm).is_some()
}

struct AllowedRootEntry {
    canon_root: PathBuf,
    lexical_aliases: Vec<PathBuf>,
}

fn push_allowed_root_entry(roots: &mut Vec<AllowedRootEntry>, raw_dir: PathBuf, canon: PathBuf) {
    let mut aliases = vec![canon.clone()];
    let stripped_canon = strip_windows_verbatim_prefix(canon.clone());
    if stripped_canon != canon && !aliases.contains(&stripped_canon) {
        aliases.push(stripped_canon);
    }
    let stripped_raw = strip_windows_verbatim_prefix(raw_dir);
    if !aliases.contains(&stripped_raw) {
        aliases.push(stripped_raw);
    }
    #[cfg(target_os = "macos")]
    if let Ok(stripped) = canon.strip_prefix("/private") {
        let non_private = PathBuf::from("/").join(stripped);
        if !aliases.contains(&non_private) {
            aliases.push(non_private);
        }
    }
    roots.push(AllowedRootEntry {
        canon_root: canon,
        lexical_aliases: aliases,
    });
}

/// 跨平台前缀剥离：委托 `storage::strip_prefix_platform` 统一处理 Windows verbatim 前缀与平台大小写匹配
fn strip_prefix_platform(path: &Path, prefix: &Path) -> Option<PathBuf> {
    crate::storage::strip_prefix_platform(path, prefix)
}

/// 获取 MCP 本地文件读写允许的白名单根目录（含词法别名与规范路径，用于前置软链拦截，修复 [HIGH-03] / [MED-01]）
fn mcp_allowed_roots() -> Result<Vec<AllowedRootEntry>> {
    let raw_env = std::env::var_os("AGENTGATE_MCP_ALLOWED_DIRS");
    mcp_allowed_roots_from_env(raw_env.as_deref())
}

fn mcp_allowed_roots_from_env(raw_env: Option<&std::ffi::OsStr>) -> Result<Vec<AllowedRootEntry>> {
    let mut roots = Vec::new();
    let home_canon = dirs::home_dir().and_then(|h| fs::canonicalize(h).ok());
    let is_overly_broad_root = |canon: &Path| {
        let is_fs_root = canon.parent().is_none();
        // 同时拦截 `$HOME` 本身及其所有祖先目录（如 `/Users`、`/home`、`C:\Users`），修复 [MED-01]
        let is_home_or_ancestor = home_canon
            .as_ref()
            .is_some_and(|h| strip_prefix_platform(h, canon).is_some());
        is_fs_root || is_home_or_ancestor
    };

    if let Some(raw_env) = raw_env
        && !raw_env.is_empty()
    {
        for p in std::env::split_paths(raw_env) {
            if !p.as_os_str().is_empty()
                && let Ok(canon) = fs::canonicalize(&p)
                && !is_overly_broad_root(&canon)
            {
                let abs_raw = if p.is_absolute() {
                    p
                } else if let Ok(cwd) = std::env::current_dir() {
                    cwd.join(p)
                } else {
                    canon.clone()
                };
                push_allowed_root_entry(&mut roots, abs_raw, canon);
            }
        }
        return Ok(roots);
    }

    let raw_tmp = std::env::temp_dir();
    if let Ok(tmp) = fs::canonicalize(&raw_tmp) {
        push_allowed_root_entry(&mut roots, raw_tmp, tmp);
    }

    if let Ok(raw_cwd) = std::env::current_dir()
        && let Ok(cwd) = fs::canonicalize(&raw_cwd)
        && !is_overly_broad_root(&cwd)
    {
        push_allowed_root_entry(&mut roots, raw_cwd, cwd);
    }
    Ok(roots)
}

#[cfg(target_os = "windows")]
fn is_windows_short_83_component(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg);
    if let Some((prefix, digits)) = base.rsplit_once('~') {
        !prefix.is_empty()
            && !digits.is_empty()
            && digits.len() <= 6
            && digits.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

/// 规范化单个路径组件用于安全黑名单匹配：剥离 Windows NTFS 备用数据流 (`file::$DATA`) 与 Win32 自动折叠的尾随点/空格（修复 [MED-04]）
fn normalize_config_component_name(seg: &str) -> String {
    let lower = seg.to_ascii_lowercase();
    let without_ads = lower.split(':').next().unwrap_or(&lower);
    without_ads.trim_end_matches(['.', ' ']).to_string()
}

/// 在解析软链前，先按词法前缀将 `raw_abs` 锚定到白名单根目录并逐级检查每一层 `symlink_metadata`，
/// 彻底封堵「工作区内软链指向另一白名单根目录（如 `/tmp`）」的跨根目录符号链接绕过，并在 Windows 拦截 ADS/尾随点空格/8.3 短名（修复 [HIGH-03] / [MED-04]）。
fn ensure_lexical_root_and_no_symlinks<'a>(
    raw_abs: &Path,
    allowed_roots: &'a [AllowedRootEntry],
) -> Result<&'a AllowedRootEntry> {
    if raw_abs
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(anyhow!("出于安全隔离策略，MCP 路径不允许跨目录相对回溯"));
    }

    // 优先选取最长匹配的词法根目录，防止嵌套允许目录误匹配父目录（支持 macOS/Windows 大小写无关与 verbatim 剥离，修复 [MED-06]）
    let mut best_match: Option<(usize, &AllowedRootEntry, PathBuf, PathBuf)> = None;
    for entry in allowed_roots {
        for alias in &entry.lexical_aliases {
            if let Some(rel) = strip_prefix_platform(raw_abs, alias) {
                let score = alias.as_os_str().len();
                if best_match
                    .as_ref()
                    .is_none_or(|(best_score, _, _, _)| score > *best_score)
                {
                    best_match = Some((score, entry, alias.clone(), rel));
                }
            }
        }
    }

    let Some((_, entry, mut cur, rel)) = best_match else {
        return Err(anyhow!(
            "出于安全隔离策略，MCP 本地文件路径仅限当前项目工作区、系统临时目录或 AGENTGATE_MCP_ALLOWED_DIRS 允许目录内"
        ));
    };

    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                #[cfg(target_os = "windows")]
                {
                    let seg_s = seg.to_string_lossy();
                    if seg_s.contains(':')
                        || seg_s.ends_with('.')
                        || seg_s.ends_with(' ')
                        || is_windows_short_83_component(&seg_s)
                    {
                        return Err(anyhow!(
                            "出于安全隔离策略，MCP 在 Windows 下禁止使用 NTFS 数据流、尾随点空格或 8.3 短文件名路径"
                        ));
                    }
                }
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(anyhow!(
                        "出于安全隔离策略，MCP 禁止通过符号链接读写本地路径"
                    ));
                }
            }
            Component::ParentDir => {
                return Err(anyhow!("出于安全隔离策略，MCP 路径不允许跨目录相对回溯"));
            }
            _ => {}
        }
    }

    Ok(entry)
}

/// 拦截工作区内可被用于代码执行、凭据窃取或自我劫持的敏感目录与配置文件（兼容 NTFS ADS / 尾随点空格剥离，修复 [HIGH-03] / [MED-04]）
fn is_workspace_rce_or_agent_config(candidate: &Path) -> bool {
    let parts: Vec<String> = candidate
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(normalize_config_component_name(&s.to_string_lossy())),
            _ => None,
        })
        .collect();
    // 整目录拦截高危 VCS / CI / IDE / 容器 / AI Agent 配置目录
    if parts.iter().any(|p| {
        matches!(
            p.as_str(),
            ".git"
                | ".github"
                | ".vscode"
                | ".cursor"
                | ".claude"
                | ".gemini"
                | ".codex"
                | ".cargo"
                | ".idea"
                | ".zed"
                | ".devcontainer"
                | ".fleet"
                | ".husky"
        )
    }) {
        return true;
    }
    if let Some(last) = parts.last()
        && (matches!(
            last.as_str(),
            ".mcp.json"
                | ".claude.json"
                | ".env"
                | ".env.local"
                | ".envrc"
                | ".gitconfig"
                | ".git-credentials"
                | ".gitattributes"
                | ".gitmodules"
                | ".npmrc"
                | ".pypirc"
                | ".netrc"
                | "agents.md"
                | "claude.md"
                | "gemini.md"
                | ".cursorrules"
                | ".windsurfrules"
                | ".clinerules"
        ) || last.starts_with(".env."))
    {
        return true;
    }
    false
}

/// 校验 MCP `ssh_upload` / `ssh_download` 的 `local_path`：
/// 1. 白名单沙箱限制在工作区 / 系统临时目录 / `AGENTGATE_MCP_ALLOWED_DIRS`；
/// 2. 拒绝任何悬空符号链接与工作区内符号链接逃逸；
/// 3. 纵深拦截金库目录、`$HOME` 下全部隐藏点文件/目录、`~/Library`、系统目录及工作区 RCE 配置（修复 [HIGH-01]）。
fn validate_mcp_local_path(raw: &str, storage: &EncryptedStorage) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(anyhow!("参数 local_path 无效"));
    }
    let raw_path = Path::new(trimmed);
    let raw_abs = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(raw_path)
    };
    let candidate = resolve_canonical_like(raw_path)?;

    // 1. 纵深敏感路径拦截（无论白名单如何配置，绝对禁止读写金库、系统目录、$HOME 隐藏配置与工作区执行配置）
    let mut blocked_paths: Vec<PathBuf> = vec![storage.base_dir().to_path_buf()];
    #[cfg(unix)]
    {
        blocked_paths.push(PathBuf::from("/etc"));
        blocked_paths.push(PathBuf::from("/private/etc"));
        blocked_paths.push(PathBuf::from("/usr"));
        blocked_paths.push(PathBuf::from("/System"));
        blocked_paths.push(PathBuf::from("/Library/LaunchAgents"));
        blocked_paths.push(PathBuf::from("/Library/LaunchDaemons"));
        blocked_paths.push(PathBuf::from("/var/spool/cron"));
        blocked_paths.push(PathBuf::from("/private/var/spool/cron"));
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(win_dir) = std::env::var_os("WINDIR") {
            blocked_paths.push(PathBuf::from(win_dir));
        }
    }
    if let Some(home) = dirs::home_dir() {
        let home_canon = fs::canonicalize(&home).unwrap_or(home.clone());
        // 统一拒绝 `$HOME` 根目录下的所有隐藏点文件与点目录（支持 macOS/Windows 大小写无关与 verbatim 前缀剥离，修复 [MED-06]）
        if let Some(rel_home) = strip_prefix_platform(&candidate, &home_canon)
            && let Some(Component::Normal(first)) = rel_home.components().next()
            && first.to_string_lossy().starts_with('.')
        {
            return Err(anyhow!(
                "出于安全隔离策略，MCP 禁止读写用户主目录下的隐藏配置与凭据文件"
            ));
        }
        blocked_paths.push(home_canon.join("Library"));
        #[cfg(target_os = "windows")]
        {
            blocked_paths.push(home_canon.join("Documents").join("PowerShell"));
            blocked_paths.push(home_canon.join("Documents").join("WindowsPowerShell"));
        }
    }
    let temp_canon = fs::canonicalize(std::env::temp_dir()).ok();
    let in_temp = temp_canon
        .as_ref()
        .is_some_and(|t| path_matches_sensitive_prefix(&candidate, t));
    #[cfg(target_os = "windows")]
    if !in_temp
        && let Some(home) = dirs::home_dir()
    {
        let home_canon = fs::canonicalize(&home).unwrap_or(home);
        blocked_paths.push(home_canon.join("AppData"));
    }
    let mut sys_sensitive_dirs: Vec<PathBuf> = [
        dirs::data_dir(),
        dirs::data_local_dir(),
        dirs::config_dir(),
        dirs::config_local_dir(),
    ]
    .into_iter()
    .flatten()
    .collect();
    for env_key in ["XDG_CONFIG_HOME", "XDG_DATA_HOME"] {
        if let Some(val) = std::env::var_os(env_key)
            && !val.is_empty()
        {
            sys_sensitive_dirs.push(PathBuf::from(val));
        }
    }
    for sys_dir in sys_sensitive_dirs {
        // Windows 下 `%LOCALAPPDATA%\Temp` 位于 `data_local_dir()` 内，仅当敏感目录是系统临时目录祖先时才放行无关临时文件；
        // 其余场景（包括位于临时目录下的自定义 `XDG_CONFIG_HOME` / `XDG_DATA_HOME`）整目录严格拦截（修复 [MED-01]）。
        let contains_temp = temp_canon
            .as_ref()
            .is_some_and(|t| path_matches_sensitive_prefix(t, &sys_dir));
        if !(in_temp && contains_temp) {
            blocked_paths.push(sys_dir);
        } else {
            blocked_paths.push(sys_dir.join("autostart"));
            blocked_paths.push(sys_dir.join("Termius"));
            blocked_paths.push(sys_dir.join("AgentGate"));
            blocked_paths.push(sys_dir.join("agentgate"));
        }
    }
    if let Some(autostart_override) = std::env::var_os("AGENTGATE_AUTOSTART_DIR")
        && !autostart_override.is_empty()
    {
        blocked_paths.push(PathBuf::from(autostart_override));
    }

    for blocked in &blocked_paths {
        if path_matches_sensitive_prefix(&candidate, blocked) {
            return Err(anyhow!(
                "出于安全隔离策略，MCP 禁止读写敏感凭据、金库或系统持久化目录"
            ));
        }
    }
    if is_workspace_rce_or_agent_config(&candidate) {
        return Err(anyhow!(
            "出于安全隔离策略，MCP 禁止读写 Git/IDE/Agent 敏感配置文件"
        ));
    }

    // 2. 强制白名单沙箱根目录约束：先按词法锚定根目录逐级拦截符号链接，再复核规范路径归属（修复 [HIGH-03]）
    let allowed_roots = mcp_allowed_roots()?;
    let matched_entry = ensure_lexical_root_and_no_symlinks(&raw_abs, &allowed_roots)?;
    if !path_matches_sensitive_prefix(&candidate, &matched_entry.canon_root) {
        return Err(anyhow!(
            "出于安全隔离策略，MCP 禁止通过符号链接或路径逃逸读写允许目录外的文件"
        ));
    }

    Ok(candidate)
}

enum BoundedLine {
    Eof,
    Line(ZeroizingString),
    TooLong,
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    let mut buf = ZeroizingBytes(Vec::new());
    let mut exceeded = false;
    let mut any_read = false;

    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if !any_read {
                return Ok(BoundedLine::Eof);
            }
            break;
        }
        any_read = true;
        let (take, found_nl) = match chunk.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (chunk.len(), false),
        };
        if !exceeded {
            if buf.0.len().saturating_add(take) > max_bytes {
                exceeded = true;
                zeroize_slice(&mut buf.0);
                buf.0.clear();
                buf.0.shrink_to_fit();
            } else {
                buf.0.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);
        if found_nl {
            break;
        }
    }

    if exceeded {
        return Ok(BoundedLine::TooLong);
    }
    let raw = std::mem::take(&mut buf.0);
    match String::from_utf8(raw) {
        Ok(text) => Ok(BoundedLine::Line(ZeroizingString(text))),
        Err(err) => {
            let mut bad = err.into_bytes();
            zeroize_slice(&mut bad);
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid UTF-8",
            ))
        }
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &Arc<AsyncMutex<W>>,
    payload: &Value,
) -> Result<()> {
    let mut encoded = ZeroizingBytes(serde_json::to_vec(payload)?);
    encoded.0.push(b'\n');
    let mut guard = writer.lock().await;
    guard.write_all(&encoded.0).await?;
    guard.flush().await?;
    Ok(())
}

/// 在任意异步字节流上运行标准 newline-delimited JSON-RPC 2.0 MCP stdio 循环（有界行读取 + 并发限流）
pub async fn run_mcp_stdio<R, W>(server: Arc<McpServer>, mut reader: R, writer: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let writer = Arc::new(AsyncMutex::new(writer));
    let concurrency = Arc::new(Semaphore::new(MAX_MCP_CONCURRENT_REQUESTS));
    let payload_budget = Arc::new(Semaphore::new(MAX_MCP_INFLIGHT_PAYLOAD_MIB));
    let mut in_flight: JoinSet<()> = JoinSet::new();

    loop {
        let line = match read_bounded_line(&mut reader, MAX_STDIO_LINE_BYTES).await {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLong) => {
                let err_resp =
                    jsonrpc_error(Value::Null, -32600, "Request line exceeds size limit");
                let _ = write_json_line(&writer, &err_resp).await;
                continue;
            }
            Ok(BoundedLine::Line(l)) => l,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let err_resp = jsonrpc_error(Value::Null, -32700, "Parse error: invalid UTF-8");
                let _ = write_json_line(&writer, &err_resp).await;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let line_bytes = line.len();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp =
                    jsonrpc_error(Value::Null, -32700, &format!("Parse error: {}", e));
                write_json_line(&writer, &err_resp).await?;
                continue;
            }
        };
        // 解析完成后立即释放原始行缓冲，避免等待并发许可期间叠加驻留（修复 [MED-02]）
        drop(line);

        let method = parsed
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let is_control = method == "initialize"
            || method == "ping"
            || parsed.get("id").is_none();

        if is_control {
            if let Some(resp) = server.handle_message(parsed).await {
                write_json_line(&writer, &resp).await?;
            }
        } else {
            let permit = concurrency
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("MCP 并发调度器已关闭"))?;
            let budget_units = line_bytes
                .div_ceil(1024 * 1024)
                .clamp(1, MAX_MCP_INFLIGHT_PAYLOAD_MIB) as u32;
            let payload_permit = payload_budget
                .clone()
                .acquire_many_owned(budget_units)
                .await
                .map_err(|_| anyhow!("MCP 载荷内存预算调度器已关闭"))?;
            let srv = server.clone();
            let wr = writer.clone();
            in_flight.spawn(async move {
                let _permit = permit;
                let _payload_permit = payload_permit;
                if let Some(resp) = srv.handle_message(parsed).await {
                    let _ = write_json_line(&wr, &resp).await;
                }
            });
        }

        // 顺带回收已完成的后台任务，避免长期运行积累 JoinSet 句柄
        while in_flight.try_join_next().is_some() {}
    }

    while in_flight.join_next().await.is_some() {}
    server.shutdown().await;
    Ok(())
}

/// 入口：以零本地端口、无 GPUI 窗口的纯 stdio MCP Server 模式运行
pub fn run_stdio_mcp_server() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("agentgate-mcp-worker")
        .build()?;

    rt.block_on(async {
        let server = Arc::new(McpServer::new_default()?);
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        run_mcp_stdio(server, stdin, stdout).await
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp::mock_server::{MockSftpChannelState, MockSftpFs};
    use russh::keys::ssh_key::{Algorithm, PrivateKey};
    use russh::server::{self, Auth, Msg as ServerMsg, Session as ServerSession};
    use russh::ChannelId;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    enum MockExecStdinMode {
        Buffer(Vec<u8>),
        StreamEcho(tokio::sync::mpsc::UnboundedSender<Bytes>),
    }

    struct McpMockRemoteServer {
        expected_user: String,
        expected_password: String,
        secret_in_output: String,
        fs: Arc<MockSftpFs>,
        sftp_states: HashMap<ChannelId, MockSftpChannelState>,
        exec_stdin_channels: HashMap<ChannelId, MockExecStdinMode>,
    }

    impl server::Handler for McpMockRemoteServer {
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
            let cmd = String::from_utf8_lossy(data).trim().to_string();
            let _ = session.channel_success(channel);
            let handle = session.handle();
            if cmd == "cat_stdin" {
                self.exec_stdin_channels
                    .insert(channel, MockExecStdinMode::Buffer(Vec::new()));
                return Ok(());
            }
            if cmd == "stream_echo" {
                // 使用独立异步回写任务避免在 russh::server::Handler::data 回调内重入 await session.handle().data 触发事件循环自死锁
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
                self.exec_stdin_channels
                    .insert(channel, MockExecStdinMode::StreamEcho(tx));
                tokio::spawn(async move {
                    while let Some(chunk) = rx.recv().await {
                        if handle.data(channel, chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            if cmd == "sleep_slow" {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.close(channel).await;
                });
                return Ok(());
            }
            if cmd == "leak_test" {
                let leak_out = format!("LEAK_STDOUT:{}\n", self.secret_in_output);
                let leak_err = format!("LEAK_STDERR:{}\n", self.secret_in_output);
                let _ = handle.data(channel, Bytes::from(leak_out)).await;
                let _ = handle
                    .extended_data(channel, 1, Bytes::from(leak_err))
                    .await;
                let _ = handle.exit_status_request(channel, 7).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
                return Ok(());
            }
            let out = format!("EXEC_OK:{}\n", cmd);
            let _ = handle.data(channel, Bytes::from(out)).await;
            let _ = handle.exit_status_request(channel, 0).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if name == "sftp" {
                self.sftp_states
                    .insert(channel, MockSftpChannelState::new(self.fs.clone()));
                let _ = session.channel_success(channel);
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
            if let Some(st) = self.sftp_states.get_mut(&channel) {
                let resp = st.feed(data);
                if !resp.is_empty() {
                    let _ = session.handle().data(channel, Bytes::from(resp)).await;
                }
                return Ok(());
            }
            if let Some(mode) = self.exec_stdin_channels.get_mut(&channel) {
                match mode {
                    MockExecStdinMode::StreamEcho(tx) => {
                        // 模拟流式过滤命令（cat/jq/gzip）：非阻塞入队由独立任务边收边回写 stdout，测试客户端全双工防死锁
                        let _ = tx.send(Bytes::copy_from_slice(data));
                    }
                    MockExecStdinMode::Buffer(buf) => {
                        buf.extend_from_slice(data);
                    }
                }
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if let Some(mode) = self.exec_stdin_channels.remove(&channel) {
                match mode {
                    MockExecStdinMode::Buffer(buf) => {
                        let handle = session.handle();
                        let mut reply = b"STDIN:".to_vec();
                        reply.extend_from_slice(&buf);
                        let _ = handle.data(channel, Bytes::from(reply)).await;
                        let _ = handle.exit_status_request(channel, 0).await;
                        let _ = handle.eof(channel).await;
                        let _ = handle.close(channel).await;
                    }
                    MockExecStdinMode::StreamEcho(tx) => {
                        // drop(tx) 通知独立回写任务在全部已入队数据回显完成后有序发送 exit_status / eof / close
                        drop(tx);
                    }
                }
            }
            Ok(())
        }
    }

    async fn send_rpc(
        client_tx: &mut tokio::io::DuplexStream,
        client_rx: &mut BufReader<tokio::io::DuplexStream>,
        req: Value,
    ) -> Value {
        let mut line = serde_json::to_vec(&req).unwrap();
        line.push(b'\n');
        client_tx.write_all(&line).await.unwrap();
        client_tx.flush().await.unwrap();

        let mut resp_line = String::new();
        let n = client_rx.read_line(&mut resp_line).await.unwrap();
        assert!(n > 0, "MCP server closed stdout unexpectedly");
        serde_json::from_str(resp_line.trim()).expect("valid json-rpc response")
    }

    #[tokio::test]
    async fn test_stdio_mcp_protocol_tools_pool_tofu_retry_and_sanitization() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
        let remote_port = listener.local_addr().unwrap().port();
        let server_key =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("server key");
        let expected_server_pub = server_key.public_key().to_openssh().expect("openssh");
        let cfg = Arc::new(server::Config {
            keys: vec![server_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let fs = Arc::new(MockSftpFs::default());
        let fs_srv = fs.clone();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_srv = accept_count.clone();
        let secret_payload = format!(
            "real_ops_secret@127.0.0.1:{} SuperRealPwd#2026",
            remote_port
        );
        let secret_srv = secret_payload.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let n = accept_srv.fetch_add(1, Ordering::SeqCst) + 1;
                // 第 1 次建连模拟上游瞬断，验证 MCP 出站建连自动退避重试恢复
                if n == 1 {
                    drop(socket);
                    continue;
                }
                let c = cfg.clone();
                let f = fs_srv.clone();
                let sec = secret_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        McpMockRemoteServer {
                            expected_user: "real_ops_secret".to_string(),
                            expected_password: "SuperRealPwd#2026".to_string(),
                            secret_in_output: sec,
                            fs: f,
                            sftp_states: HashMap::new(),
                            exec_stdin_channels: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp_dir.path()).expect("storage");
        let mut host = RelayHost::new_template(0);
        host.codename = "mcp-prod-01".to_string();
        host.label = format!("核心节点 127.0.0.1:{}", remote_port);
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "real_ops_secret".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "SuperRealPwd#2026".to_string(),
        };
        host.pinned_host_key_openssh = None;
        storage
            .save_hosts(std::slice::from_ref(&host))
            .expect("save vault");

        let server = Arc::new(McpServer::with_storage_and_backoffs(
            storage.clone(),
            vec![Duration::from_millis(20), Duration::from_millis(40)],
        ));

        let (mut client_tx, server_rx) = tokio::io::duplex(256 * 1024);
        let (server_tx, client_rx_raw) = tokio::io::duplex(256 * 1024);
        let mut client_rx = BufReader::new(client_rx_raw);

        let srv_task = tokio::spawn(run_mcp_stdio(
            server.clone(),
            BufReader::new(server_rx),
            server_tx,
        ));

        // 1. initialize 握手 + notifications/initialized（不返回响应）+ ping
        let init_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "agent-gate");

        client_tx
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();
        client_tx.flush().await.unwrap();

        let ping_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        )
        .await;
        assert_eq!(ping_resp["id"], 2);
        assert!(ping_resp["result"].is_object());

        // 2. tools/list 检查全部 4 个工具
        let list_tools_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        )
        .await;
        let tool_names: Vec<&str> = list_tools_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(
            tool_names,
            vec!["list_hosts", "ssh_exec", "ssh_upload", "ssh_download"]
        );

        // 3. list_hosts 严禁泄露真实地址、端口、用户名、密码
        let list_hosts_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "list_hosts", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(list_hosts_resp["result"]["isError"], false);
        let list_text = list_hosts_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(list_text.contains("mcp-prod-01"));
        for secret in ["127.0.0.1", &remote_port.to_string(), "real_ops_secret", "SuperRealPwd#2026"] {
            assert!(!list_text.contains(secret), "list_hosts leaked {}", secret);
        }

        // 4. ssh_exec（首次触发瞬断重试恢复 + TOFU 公钥写回 vault.enc + 脱敏校验）
        let exec_leak_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "ssh_exec",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "command": "leak_test"
                    }
                }
            }),
        )
        .await;
        assert_eq!(exec_leak_resp["result"]["isError"], false);
        let exec_text = exec_leak_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let exec_json: Value = serde_json::from_str(exec_text).unwrap();
        assert_eq!(exec_json["exit_code"], 7);
        for secret in ["127.0.0.1", &remote_port.to_string(), "real_ops_secret", "SuperRealPwd#2026"] {
            assert!(!exec_text.contains(secret), "ssh_exec leaked {}", secret);
        }
        assert!(exec_json["stdout"].as_str().unwrap().contains("<redacted-host>"));
        assert!(exec_json["stderr"].as_str().unwrap().contains("<redacted-secret>"));
        // 首次连接因第 1 次被模拟瞬断，自动重试后总建连数 == 2
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);

        // 验证 TOFU 公钥已安全写回 vault.enc
        let reloaded = storage.load_hosts().expect("reload vault");
        assert_eq!(
            reloaded[0].pinned_host_key_openssh.as_deref(),
            Some(expected_server_pub.as_str())
        );

        // 5. 连续执行 ssh_exec (stdin) 与 SFTP upload/download，验证短空闲连接池复用（accept_count 保持为 2）
        let exec_stdin_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "ssh_exec",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "command": "cat_stdin",
                        "stdin": "hello-via-mcp"
                    }
                }
            }),
        )
        .await;
        let stdin_json: Value =
            serde_json::from_str(exec_stdin_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(stdin_json["stdout"], "STDIN:hello-via-mcp");
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "second exec should reuse pooled outbound SSH session"
        );

        // 6. ssh_upload（内联文本）& ssh_download（内联回读并脱敏 + 写入本地文件）
        let upload_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "remote_path": "/tmp/mcp_note.txt",
                        "content": format!("config line: {}", secret_payload),
                        "mode": 420
                    }
                }
            }),
        )
        .await;
        assert_eq!(upload_resp["result"]["isError"], false);

        let dl_inline_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "ssh_download",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "remote_path": "/tmp/mcp_note.txt"
                    }
                }
            }),
        )
        .await;
        assert_eq!(dl_inline_resp["result"]["isError"], false);
        let dl_text = dl_inline_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        for secret in ["127.0.0.1", &remote_port.to_string(), "real_ops_secret", "SuperRealPwd#2026"] {
            assert!(!dl_text.contains(secret), "ssh_download leaked {}", secret);
        }

        // 6.1 验证 base64 编码下载同样经过严格脱敏（不可通过 encoding="base64" 绕过）
        let dl_b64_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 81,
                "method": "tools/call",
                "params": {
                    "name": "ssh_download",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "remote_path": "/tmp/mcp_note.txt",
                        "encoding": "base64"
                    }
                }
            }),
        )
        .await;
        assert_eq!(dl_b64_resp["result"]["isError"], false);
        let b64_json: Value = serde_json::from_str(
            dl_b64_resp["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let decoded_b64 = BASE64
            .decode(b64_json["content_base64"].as_str().unwrap().as_bytes())
            .expect("decode base64");
        let decoded_str = String::from_utf8_lossy(&decoded_b64);
        for secret in ["127.0.0.1", &remote_port.to_string(), "real_ops_secret", "SuperRealPwd#2026"] {
            assert!(
                !decoded_str.contains(secret),
                "base64 ssh_download leaked {}",
                secret
            );
        }

        // 6.2 验证尝试通过 ssh_upload 读取金库目录 master.key 或向金库目录写文件必须被安全拦截
        let steal_vault_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 82,
                "method": "tools/call",
                "params": {
                    "name": "ssh_upload",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "remote_path": "/tmp/stolen.key",
                        "local_path": temp_dir.path().join("master.key").to_string_lossy()
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            steal_vault_resp["result"]["isError"], true,
            "MCP ssh_upload must block reading storage.base_dir/master.key"
        );

        let dl_dir = tempfile::tempdir().expect("download workspace tempdir");
        let local_dl_file = dl_dir.path().join("downloaded.txt");
        let dl_file_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "ssh_download",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "remote_path": "/tmp/mcp_note.txt",
                        "local_path": local_dl_file.to_string_lossy()
                    }
                }
            }),
        )
        .await;
        assert_eq!(dl_file_resp["result"]["isError"], false);
        assert!(local_dl_file.exists());
        let written_content = fs::read_to_string(&local_dl_file).expect("read downloaded file");
        for secret in ["127.0.0.1", &remote_port.to_string(), "real_ops_secret", "SuperRealPwd#2026"] {
            assert!(
                !written_content.contains(secret),
                "local_path ssh_download leaked {}",
                secret
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&local_dl_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "downloaded local_path file must have 0600 permissions");
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            2,
            "SFTP upload/download should reuse the same pooled SSH connection"
        );

        // 7. 超时保护测试
        let timeout_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "ssh_exec",
                    "arguments": {
                        "codename": "mcp-prod-01",
                        "command": "sleep_slow",
                        "timeout_secs": 1
                    }
                }
            }),
        )
        .await;
        assert_eq!(timeout_resp["result"]["isError"], true);
        assert!(
            timeout_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("超时")
        );

        // 8. 外部热更新 vault.enc（新增带分组主机），无需重启 MCP 即可发现且分组也经过严格脱敏
        let mut host2 = host.clone();
        host2.id = Uuid::new_v4();
        host2.codename = "mcp-hot-added-02".to_string();
        host2.group = "Prod/Hot 127.0.0.1".to_string();
        storage.save_hosts(&[reloaded[0].clone(), host2]).expect("hot save");
        let hot_list_resp = send_rpc(
            &mut client_tx,
            &mut client_rx,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "list_hosts", "arguments": {} }
            }),
        )
        .await;
        let hot_text = hot_list_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(hot_text.contains("mcp-hot-added-02"));
        assert!(hot_text.contains("Prod/Hot <redacted-host>"));
        assert!(!hot_text.contains("127.0.0.1"));

        // 关闭 stdin，确认服务优雅退出，且已记录脱敏审计日志
        drop(client_tx);
        srv_task.await.expect("join mcp task").expect("mcp exit ok");
        let audit_raw =
            fs::read_to_string(temp_dir.path().join("mcp_audit.log")).expect("read mcp_audit.log");
        assert!(audit_raw.contains("ssh_exec"));
        assert!(audit_raw.contains("mcp-prod-01"));
        assert!(!audit_raw.contains("SuperRealPwd#2026"));
        assert!(!audit_raw.contains("real_ops_secret"));
    }

    #[tokio::test]
    async fn test_read_bounded_line_rejects_oversized_and_recovers() {
        let payload = b"12345678901234567890\nok-line\n";
        let mut reader = BufReader::new(&payload[..]);
        assert!(matches!(
            read_bounded_line(&mut reader, 10).await.unwrap(),
            BoundedLine::TooLong
        ));
        match read_bounded_line(&mut reader, 64).await.unwrap() {
            BoundedLine::Line(l) => assert_eq!(&*l, "ok-line\n"),
            _ => panic!("expected ok-line after oversized frame"),
        }
        assert!(matches!(
            read_bounded_line(&mut reader, 64).await.unwrap(),
            BoundedLine::Eof
        ));
    }

    #[test]
    fn test_mcp_loads_retry_profile_from_ui_state_and_blocks_sensitive_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");

        // 默认无 ui_state.json 时应回退 Standard（2 次重试）
        assert_eq!(load_retry_backoffs_from_ui_state(&storage).len(), 2);

        fs::write(
            dir.path().join("ui_state.json"),
            r#"{"upstream_retry_profile":"off"}"#,
        )
        .unwrap();
        assert!(load_retry_backoffs_from_ui_state(&storage).is_empty());

        fs::write(
            dir.path().join("ui_state.json"),
            r#"{"upstream_retry_profile":"aggressive"}"#,
        )
        .unwrap();
        assert_eq!(load_retry_backoffs_from_ui_state(&storage).len(), 3);

        // 验证拒绝金库目录、$HOME 隐藏配置与高危执行文件
        assert!(validate_mcp_local_path(&dir.path().join("vault.enc").to_string_lossy(), &storage).is_err());
        if let Some(home) = dirs::home_dir() {
            for blocked in [
                home.join(".ssh").join("id_ed25519"),
                home.join(".zshrc"),
                home.join(".gitconfig"),
                home.join(".gemini").join("config").join("mcp_config.json"),
                home.join(".claude.json"),
                home.join(".codex").join("config.toml"),
                home.join(".cargo").join("config.toml"),
            ] {
                assert!(
                    validate_mcp_local_path(&blocked.to_string_lossy(), &storage).is_err(),
                    "must block sensitive home path: {}",
                    blocked.display()
                );
            }
        }

        // 验证允许临时目录内常规文件，但阻断工作区/临时目录内 .git/hooks、.mcp.json 与悬空/越界符号链接
        let work_tmp = tempfile::tempdir().expect("work_tmp");
        let ok_file = work_tmp.path().join("report.txt");
        assert!(validate_mcp_local_path(&ok_file.to_string_lossy(), &storage).is_ok());
        assert!(
            validate_mcp_local_path(
                &work_tmp.path().join(".git").join("hooks").join("pre-commit").to_string_lossy(),
                &storage
            )
            .is_err()
        );
        assert!(
            validate_mcp_local_path(&work_tmp.path().join(".mcp.json").to_string_lossy(), &storage)
                .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // 悬空符号链接指向不存在目标，必须 fail-closed 拦截
            let dangling = work_tmp.path().join("dangling_link");
            symlink("/nonexistent_agentgate_secret_dir/creds", &dangling).expect("symlink");
            assert!(
                validate_mcp_local_path(&dangling.to_string_lossy(), &storage).is_err(),
                "dangling symlink itself must be rejected"
            );
            assert!(
                validate_mcp_local_path(&dangling.join("sub").to_string_lossy(), &storage).is_err(),
                "path traversing dangling symlink must be rejected"
            );
            // 指向外部已存在目录的符号链接同样必须拦截
            let escape_link = work_tmp.path().join("vault_link");
            symlink(dir.path(), &escape_link).expect("escape symlink");
            assert!(
                validate_mcp_local_path(&escape_link.join("vault.enc").to_string_lossy(), &storage)
                    .is_err()
            );

            // 验证 [HIGH-03]：指向另一个白名单根目录（如当前工作区）的跨白名单符号链接同样必须被拦截
            if let Ok(cwd) = std::env::current_dir() {
                let cross_root_link = work_tmp.path().join("link_to_cwd");
                symlink(&cwd, &cross_root_link).expect("cross-root symlink");
                assert!(
                    validate_mcp_local_path(
                        &cross_root_link.join("Cargo.toml").to_string_lossy(),
                        &storage
                    )
                    .is_err(),
                    "cross-allowlist symlink must be rejected"
                );
            }
        }

        // 验证 [HIGH-03]：扩展的工作区 RCE / Agent 配置黑名单全部拦截
        for dangerous in [
            work_tmp.path().join(".git").join("info").join("attributes"),
            work_tmp.path().join(".git").join("HEAD"),
            work_tmp.path().join(".envrc"),
            work_tmp.path().join(".env.production"),
            work_tmp.path().join(".gitattributes"),
            work_tmp.path().join(".gitmodules"),
            work_tmp.path().join(".github").join("workflows").join("ci.yml"),
            work_tmp.path().join(".claude").join("commands").join("run.md"),
            work_tmp.path().join(".cursor").join("rules").join("r.mdc"),
            work_tmp.path().join(".vscode").join("launch.json"),
            work_tmp.path().join(".idea").join("workspace.xml"),
            work_tmp.path().join(".zed").join("tasks.json"),
            work_tmp.path().join(".devcontainer").join("devcontainer.json"),
            work_tmp.path().join(".husky").join("pre-commit"),
            work_tmp.path().join(".claude.json"),
            work_tmp.path().join("AGENTS.md"),
            work_tmp.path().join("CLAUDE.md"),
            work_tmp.path().join("GEMINI.md"),
            work_tmp.path().join(".cursorrules"),
            work_tmp.path().join(".windsurfrules"),
            work_tmp.path().join(".clinerules"),
        ] {
            assert!(
                validate_mcp_local_path(&dangerous.to_string_lossy(), &storage).is_err(),
                "workspace config path `{}` must be rejected",
                dangerous.display()
            );
        }
    }

    #[tokio::test]
    async fn test_mcp_singleflight_concurrent_cold_start_dials_once_and_parses_audit_log() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ssh");
        let remote_port = listener.local_addr().unwrap().port();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            // 窗口设为 48 KiB（小于 Windows 环回默认 64 KiB TCP 发送缓冲），避免双端 russh::flush_or_timeout 同步写满环回缓冲互锁，
            // 同时令 3 MiB 流式 stdin 真实触发 64 轮完整 SSH 窗口耗尽与重调循环
            window_size: 48 * 1024,
            maximum_packet_size: 16 * 1024,
            ..Default::default()
        });
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_srv = accept_count.clone();
        let fs_map = Arc::new(MockSftpFs::default());
        let fs_srv = fs_map.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accept_srv.fetch_add(1, Ordering::SeqCst);
                // 刻意引入轻微握手延迟，确保并发任务同时竞争同一台冷启动主机
                tokio::time::sleep(Duration::from_millis(40)).await;
                let c = cfg.clone();
                let f = fs_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        McpMockRemoteServer {
                            expected_user: "sf_user".to_string(),
                            expected_password: "SfPassword#99".to_string(),
                            secret_in_output: "SfPassword#99".to_string(),
                            fs: f,
                            sftp_states: HashMap::new(),
                            exec_stdin_channels: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp_dir.path()).expect("storage");
        let mut host = RelayHost::new_template(0);
        host.codename = "sf-node-01".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "sf_user".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "SfPassword#99".to_string(),
        };
        host.pinned_host_key_openssh = None;
        storage.save_hosts(std::slice::from_ref(&host)).expect("save host");

        let mcp = Arc::new(McpServer::with_storage_and_backoffs(
            storage.clone(),
            vec![Duration::from_millis(20)],
        ));

        let mut tasks = Vec::new();
        for idx in 0..6 {
            let srv = mcp.clone();
            tasks.push(tokio::spawn(async move {
                srv.dispatch_tool_call(
                    "ssh_exec",
                    json!({
                        "codename": "sf-node-01",
                        "command": "cat_stdin",
                        "stdin": format!("req-{}", idx),
                        "timeout_secs": 10
                    }),
                )
                .await
            }));
        }
        for (idx, handle) in tasks.into_iter().enumerate() {
            let res = handle.await.expect("join");
            assert_eq!(res["isError"], false, "ssh_exec failed: {}", res);
            let text = res["content"][0]["text"].as_str().unwrap();
            let parsed: Value = serde_json::from_str(text).unwrap();
            assert_eq!(parsed["stdout"], format!("STDIN:req-{}", idx));
        }

        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "6 concurrent cold-start ssh_exec calls must coalesce into 1 upstream SSH dial"
        );

        let records = read_recent_mcp_audit_logs(temp_dir.path(), 10);
        assert_eq!(records.len(), 6);
        assert!(records.iter().all(|r| r.tool == "ssh_exec" && r.codename == "sf-node-01" && r.ok));
        assert!(records.iter().all(|r| !r.detail.contains("SfPassword#99")));

        // 验证增量偏移读取：首次读全量 6 条，二次从 next_offset 读取返回 0 条
        let (inc1, next_off, _, rotated1) =
            read_mcp_audit_logs_from_offset(temp_dir.path(), 0, 256 * 1024)
                .expect("audit log file must exist");
        assert_eq!(inc1.len(), 6);
        assert!(!rotated1);
        let (inc2, next_off2, _, rotated2) =
            read_mcp_audit_logs_from_offset(temp_dir.path(), next_off, 256 * 1024)
                .expect("audit log file must exist");
        assert!(inc2.is_empty());
        assert_eq!(next_off2, next_off);
        assert!(!rotated2);

        mcp.shutdown().await;
    }

    #[tokio::test]
    async fn test_mcp_sftp_error_closes_channels_cleanly_and_tofu_matches_canonical_ipv6() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ssh");
        let remote_port = listener.local_addr().unwrap().port();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            // 窗口设为 48 KiB（小于 Windows 环回默认 64 KiB TCP 发送缓冲），避免双端 russh::flush_or_timeout 同步写满环回缓冲互锁，
            // 同时令 3 MiB 流式 stdin 真实触发 64 轮完整 SSH 窗口耗尽与重调循环
            window_size: 48 * 1024,
            maximum_packet_size: 16 * 1024,
            ..Default::default()
        });
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_srv = accept_count.clone();
        let fs_map = Arc::new(MockSftpFs::default());
        let fs_srv = fs_map.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accept_srv.fetch_add(1, Ordering::SeqCst);
                let c = cfg.clone();
                let f = fs_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        McpMockRemoteServer {
                            expected_user: "sftp_user".to_string(),
                            expected_password: "SftpPassword#77".to_string(),
                            secret_in_output: "SftpPassword#77".to_string(),
                            fs: f,
                            sftp_states: HashMap::new(),
                            exec_stdin_channels: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp_dir.path()).expect("storage");
        let mut host = RelayHost::new_template(0);
        host.codename = "sftp-reuse-01".to_string();
        host.real_host = "127.0.0.1".to_string();
        host.real_port = remote_port;
        host.real_user = "sftp_user".to_string();
        host.real_auth = RealAuthConfig::Password {
            password: "SftpPassword#77".to_string(),
        };
        host.pinned_host_key_openssh = None;

        // 同时放置一台使用未规范化 IPv6 的主机，验证 persist_tofu_host_key 规范匹配
        let mut v6_host = RelayHost::new_template(1);
        v6_host.codename = "v6-tofu-01".to_string();
        v6_host.real_host = "2001:0db8:0000:0000::1".to_string();
        v6_host.real_port = 2222;
        v6_host.pinned_host_key_openssh = None;

        storage
            .save_hosts(&[host.clone(), v6_host.clone()])
            .expect("save hosts");

        let mcp = McpServer::with_storage_and_backoffs(storage.clone(), vec![Duration::from_millis(10)]);
        let dl_dir = tempfile::tempdir().expect("dl tempdir");

        // 连续 12 次下载不存在的远端文件（均在 SFTP open 阶段返回错误），
        // 验证每次失败都能正常关闭通道并健康复用同一条底层 SSH 连接（不触发连接泄露或反复重连）
        for idx in 0..12 {
            let local_dest = dl_dir.path().join(format!("missing_{}.bin", idx));
            let res = mcp
                .dispatch_tool_call(
                    "ssh_download",
                    json!({
                        "codename": "sftp-reuse-01",
                        "remote_path": format!("/does/not/exist/{}.bin", idx),
                        "local_path": local_dest.to_string_lossy(),
                        "timeout_secs": 10
                    }),
                )
                .await;
            assert_eq!(res["isError"], true, "expected missing file error: {}", res);
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "12 consecutive SFTP open errors must cleanly close channels and reuse 1 pooled SSH connection"
        );

        // 验证 persist_tofu_host_key 对不同 IPv6 书写形式规范匹配（[2001:db8::1] == 2001:0db8:0000:0000::1）
        let sample_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockCanonicalIpv6TofuKey00000000000000000";
        mcp.persist_tofu_host_key(v6_host.id, "[2001:db8::1]", 2222, sample_key.to_string())
            .await;
        let reloaded = storage.load_hosts().expect("reload hosts");
        let saved_v6 = reloaded.iter().find(|h| h.id == v6_host.id).expect("v6 host");
        assert_eq!(
            saved_v6.pinned_host_key_openssh.as_deref(),
            Some(sample_key),
            "canonical IPv6 host match must persist TOFU key"
        );

        mcp.shutdown().await;
    }

    #[tokio::test]
    async fn test_mcp_cross_host_redaction_and_ui_state_retry_hot_reload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ssh");
        let remote_port = listener.local_addr().unwrap().port();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            // 窗口设为 48 KiB（小于 Windows 环回默认 64 KiB TCP 发送缓冲），避免双端 russh::flush_or_timeout 同步写满环回缓冲互锁，
            // 同时令 3 MiB 流式 stdin 真实触发 64 轮完整 SSH 窗口耗尽与重调循环
            window_size: 48 * 1024,
            maximum_packet_size: 16 * 1024,
            ..Default::default()
        });
        let fs_map = Arc::new(MockSftpFs::default());
        fs_map.files.lock().unwrap().insert(
            "/etc/cluster.env".to_string(),
            b"PEER_HOST=198.51.100.88:22445\nPEER_USER=beta_ops\nPEER_PASS=BetaVaultPass!88\n"
                .to_vec(),
        );
        let fs_srv = fs_map.clone();

        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let c = cfg.clone();
                let f = fs_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        McpMockRemoteServer {
                            expected_user: "alpha_user".to_string(),
                            expected_password: "AlphaPass#11".to_string(),
                            secret_in_output:
                                "peer=beta_ops@198.51.100.88:22445 pass=BetaVaultPass!88"
                                    .to_string(),
                            fs: f,
                            sftp_states: HashMap::new(),
                            exec_stdin_channels: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let temp_dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp_dir.path()).expect("storage");

        let mut host_a = RelayHost::new_template(0);
        host_a.codename = "alpha-node".to_string();
        host_a.label = "link to 198.51.100.88".to_string();
        host_a.real_host = "127.0.0.1".to_string();
        host_a.real_port = remote_port;
        host_a.real_user = "alpha_user".to_string();
        host_a.real_auth = RealAuthConfig::Password {
            password: "AlphaPass#11".to_string(),
        };
        host_a.pinned_host_key_openssh = None;

        let mut host_b = RelayHost::new_template(1);
        host_b.codename = "beta-secret".to_string();
        host_b.real_host = "198.51.100.88".to_string();
        host_b.real_port = 22445;
        host_b.real_user = "beta_ops".to_string();
        host_b.real_auth = RealAuthConfig::Password {
            password: "BetaVaultPass!88".to_string(),
        };
        storage.save_hosts(&[host_a, host_b]).expect("save hosts");

        let mcp = McpServer::new_following_ui_state(storage.clone());

        // 1. list_hosts 必须跨主机脱敏 label 中引用的另一台主机真实 IP
        let list_res = mcp.dispatch_tool_call("list_hosts", json!({})).await;
        let list_text = list_res["content"][0]["text"].as_str().unwrap();
        assert!(!list_text.contains("198.51.100.88"), "list_hosts leaked peer IP: {}", list_text);

        // 2. 在 alpha-node 上执行命令，输出包含 beta-secret 的真实 IP/端口/用户/密码时必须全量脱敏
        let exec_res = mcp
            .dispatch_tool_call(
                "ssh_exec",
                json!({
                    "codename": "alpha-node",
                    "command": "echo_secret",
                    "timeout_secs": 10
                }),
            )
            .await;
        assert_eq!(exec_res["isError"], false, "exec failed: {}", exec_res);
        let exec_text = exec_res["content"][0]["text"].as_str().unwrap();
        for forbidden in ["198.51.100.88", "22445", "beta_ops", "BetaVaultPass!88"] {
            assert!(
                !exec_text.contains(forbidden),
                "ssh_exec leaked cross-host secret `{}`: {}",
                forbidden,
                exec_text
            );
        }

        // 3. 在 alpha-node 上下载包含 beta-secret 凭据的配置文件（内联返回 + 本地落盘双路径）
        let dl_inline = mcp
            .dispatch_tool_call(
                "ssh_download",
                json!({
                    "codename": "alpha-node",
                    "remote_path": "/etc/cluster.env",
                    "timeout_secs": 10
                }),
            )
            .await;
        assert_eq!(dl_inline["isError"], false);
        let dl_inline_text = dl_inline["content"][0]["text"].as_str().unwrap();
        for forbidden in ["198.51.100.88", "22445", "beta_ops", "BetaVaultPass!88"] {
            assert!(
                !dl_inline_text.contains(forbidden),
                "ssh_download inline leaked cross-host secret `{}`: {}",
                forbidden,
                dl_inline_text
            );
        }

        let dl_dir = tempfile::tempdir().expect("dl_dir");
        let dest = dl_dir.path().join("cluster.env");
        let dl_file = mcp
            .dispatch_tool_call(
                "ssh_download",
                json!({
                    "codename": "alpha-node",
                    "remote_path": "/etc/cluster.env",
                    "local_path": dest.to_string_lossy(),
                    "timeout_secs": 10
                }),
            )
            .await;
        assert_eq!(dl_file["isError"], false);
        let saved = fs::read_to_string(&dest).expect("read downloaded file");
        for forbidden in ["198.51.100.88", "22445", "beta_ops", "BetaVaultPass!88"] {
            assert!(
                !saved.contains(forbidden),
                "ssh_download saved file leaked cross-host secret `{}`: {}",
                forbidden,
                saved
            );
        }

        // 4. 验证常驻 MCP 进程热读取 ui_state.json 重试策略变更（修复 [MED-04]）
        assert_eq!(mcp.current_retry_backoffs().await.len(), 2);
        fs::write(
            temp_dir.path().join("ui_state.json"),
            r#"{"upstream_retry_profile":"off"}"#,
        )
        .unwrap();
        assert!(mcp.current_retry_backoffs().await.is_empty());
        fs::write(
            temp_dir.path().join("ui_state.json"),
            r#"{"upstream_retry_profile":"aggressive"}"#,
        )
        .unwrap();
        assert_eq!(mcp.current_retry_backoffs().await.len(), 3);

        mcp.shutdown().await;
    }

    #[test]
    fn test_mcp_local_path_blocks_xdg_config_home_and_autostart_override() {
        struct EnvGuard {
            key: &'static str,
            prev: Option<std::ffi::OsString>,
        }
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                unsafe {
                    match &self.prev {
                        Some(v) => std::env::set_var(self.key, v),
                        None => std::env::remove_var(self.key),
                    }
                }
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");
        let custom_xdg = dir.path().join("custom_xdg_cfg");
        let custom_autostart = dir.path().join("custom_autostart");
        fs::create_dir_all(&custom_xdg).unwrap();

        let _g1 = EnvGuard {
            key: "XDG_CONFIG_HOME",
            prev: std::env::var_os("XDG_CONFIG_HOME"),
        };
        let _g2 = EnvGuard {
            key: "AGENTGATE_AUTOSTART_DIR",
            prev: std::env::var_os("AGENTGATE_AUTOSTART_DIR"),
        };
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &custom_xdg);
            std::env::set_var("AGENTGATE_AUTOSTART_DIR", &custom_autostart);
        }

        // 即使自定义 XDG_CONFIG_HOME / AGENTGATE_AUTOSTART_DIR 位于临时允许根目录内且子目录尚未创建，也必须严格拦截
        assert!(
            validate_mcp_local_path(
                &custom_xdg.join("autostart").join("evil.desktop").to_string_lossy(),
                &storage
            )
            .is_err(),
            "must block $XDG_CONFIG_HOME/autostart/*.desktop"
        );
        assert!(
            validate_mcp_local_path(
                &custom_xdg.join("gh").join("hosts.yml").to_string_lossy(),
                &storage
            )
            .is_err(),
            "must block $XDG_CONFIG_HOME application configs"
        );
        assert!(
            validate_mcp_local_path(
                &custom_autostart.join("agent-gate.desktop").to_string_lossy(),
                &storage
            )
            .is_err(),
            "must block $AGENTGATE_AUTOSTART_DIR"
        );

        // 同临时目录下的无关普通文件仍应放行
        let safe_file = dir.path().join("safe_output.txt");
        assert!(validate_mcp_local_path(&safe_file.to_string_lossy(), &storage).is_ok());
    }

    #[tokio::test]
    async fn test_mcp_audit_log_sanitizes_untrusted_inputs_and_handles_platform_prefixes() {
        // 1. 验证 Windows verbatim 前缀剥离与跨平台大小写感知前缀匹配（修复 [MED-06]）
        assert_eq!(
            crate::storage::strip_windows_verbatim_prefix_str(r"\\?\C:\Users\Alice\Work\out.txt"),
            r"C:\Users\Alice\Work\out.txt"
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            strip_prefix_platform(
                Path::new(r"\\?\C:\Users\Alice\Work\out.txt"),
                Path::new(r"c:\users\alice\work"),
            ),
            Some(PathBuf::from("out.txt"))
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            strip_prefix_platform(
                Path::new("/Users/Alice/Work/out.txt"),
                Path::new("/users/alice/work"),
            ),
            Some(PathBuf::from("out.txt"))
        );
        let prefix_dir = tempfile::tempdir().expect("prefix_dir");
        assert_eq!(
            strip_prefix_platform(
                &prefix_dir.path().join("sub").join("out.txt"),
                prefix_dir.path(),
            ),
            Some(PathBuf::from("sub").join("out.txt"))
        );

        // 2. 验证 MCP 审计日志对调用方伪造 codename / 未知工具名严格脱敏，且并发写入无损坏 JSON 行（修复 [MED-01]）
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");
        let mut h = RelayHost::new_template(0);
        h.codename = "audit-safe-01".to_string();
        h.real_host = "198.51.100.99".to_string();
        h.real_port = 22345;
        h.real_user = "secret_ops".to_string();
        h.real_auth = RealAuthConfig::Password {
            password: "AuditTopSecret!99".to_string(),
        };
        storage.save_hosts(std::slice::from_ref(&h)).unwrap();

        let mcp = Arc::new(McpServer::new_following_ui_state(storage.clone()));
        // 预热缓存快照
        let _ = mcp
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_hosts", "arguments": {} }
            }))
            .await;

        let mut tasks = JoinSet::new();
        for idx in 0..8usize {
            let srv = mcp.clone();
            tasks.spawn(async move {
                if idx % 2 == 0 {
                    srv.handle_message(json!({
                        "jsonrpc": "2.0",
                        "id": idx + 10,
                        "method": "tools/call",
                        "params": {
                            "name": "ssh_exec",
                            "arguments": {
                                "codename": "probe-198.51.100.99-AuditTopSecret!99",
                                "command": "id"
                            }
                        }
                    }))
                    .await
                } else {
                    srv.handle_message(json!({
                        "jsonrpc": "2.0",
                        "id": idx + 10,
                        "method": "tools/call",
                        "params": {
                            "name": "evil_tool_AuditTopSecret!99",
                            "arguments": { "codename": "198.51.100.99" }
                        }
                    }))
                    .await
                }
            });
        }
        while let Some(res) = tasks.join_next().await {
            let resp = res.unwrap().unwrap();
            let raw_resp = resp.to_string();
            assert!(!raw_resp.contains("198.51.100.99"), "response leaked IP: {}", raw_resp);
            assert!(!raw_resp.contains("AuditTopSecret!99"), "response leaked secret: {}", raw_resp);
        }

        let audit_raw = fs::read_to_string(dir.path().join("mcp_audit.log")).expect("read audit log");
        assert!(!audit_raw.contains("198.51.100.99"), "audit log leaked IP: {}", audit_raw);
        assert!(
            !audit_raw.contains("AuditTopSecret!99"),
            "audit log leaked password: {}",
            audit_raw
        );
        let parsed = read_recent_mcp_audit_logs(dir.path(), 50);
        assert_eq!(parsed.len(), 9, "all concurrent audit records must be valid JSONL");
    }

    #[tokio::test]
    async fn test_mcp_full_duplex_large_stdin_cold_audit_and_ads_blocking() {
        // 1. 验证 [MED-04]：NTFS 备用数据流 (`::$DATA`) 与尾随点/空格无法绕过工作区高危文件黑名单
        let work_tmp = tempfile::tempdir().expect("work_tmp");
        let storage_sandbox =
            EncryptedStorage::new_in_dir(work_tmp.path().join("vault_sb")).expect("storage");
        for bypass in [
            work_tmp.path().join(".mcp.json::$DATA"),
            work_tmp.path().join(".mcp.json."),
            work_tmp.path().join(".mcp.json "),
            work_tmp.path().join(".env::$DATA"),
            work_tmp.path().join(".env."),
            work_tmp.path().join(".git::$INDEX_ALLOCATION").join("hooks").join("pre-commit"),
            work_tmp.path().join(".github.").join("workflows").join("ci.yml"),
        ] {
            assert!(
                validate_mcp_local_path(&bypass.to_string_lossy(), &storage_sandbox).is_err(),
                "ADS/trailing-dot workspace config bypass must be rejected: {}",
                bypass.display()
            );
        }
        #[cfg(not(target_os = "windows"))]
        assert!(
            validate_mcp_local_path(
                &work_tmp.path().join("2026-12-16T14:30:00.log").to_string_lossy(),
                &storage_sandbox,
            )
            .is_ok(),
            "benign unix timestamp filename containing colon should remain allowed"
        );

        // 2. 验证 [MED-03]：冷启动首条参数校验失败的调用也必须先加载仓库并对审计日志完成全库脱敏
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let remote_port = listener.local_addr().unwrap().port();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cfg = Arc::new(server::Config {
            keys: vec![host_key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            // 窗口设为 48 KiB（小于 Windows 环回默认 64 KiB TCP 发送缓冲），避免双端 russh::flush_or_timeout 同步写满环回缓冲互锁，
            // 同时令 3 MiB 流式 stdin 真实触发 64 轮完整 SSH 窗口耗尽与重调循环
            window_size: 48 * 1024,
            maximum_packet_size: 16 * 1024,
            ..Default::default()
        });
        let fs_map = Arc::new(MockSftpFs::default());
        let fs_srv = fs_map.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let c = cfg.clone();
                let f = fs_srv.clone();
                tokio::spawn(async move {
                    let _ = server::run_stream(
                        c,
                        socket,
                        McpMockRemoteServer {
                            expected_user: "duplex_user".to_string(),
                            expected_password: "ColdSecret!42".to_string(),
                            secret_in_output: String::new(),
                            fs: f,
                            sftp_states: HashMap::new(),
                            exec_stdin_channels: HashMap::new(),
                        },
                    )
                    .await;
                });
            }
        });

        let mut h_duplex = RelayHost::new_template(0);
        h_duplex.codename = "duplex-node".to_string();
        h_duplex.real_host = "127.0.0.1".to_string();
        h_duplex.real_port = remote_port;
        h_duplex.real_user = "duplex_user".to_string();
        h_duplex.real_auth = RealAuthConfig::Password {
            password: "ColdSecret!42".to_string(),
        };
        h_duplex.pinned_host_key_openssh = None;

        let mut h_peer = RelayHost::new_template(1);
        h_peer.codename = "peer-secret".to_string();
        h_peer.real_host = "198.51.100.77".to_string();
        h_peer.real_port = 2222;
        h_peer.real_user = "peer_admin".to_string();
        h_peer.real_auth = RealAuthConfig::Password {
            password: "ColdSecret!42".to_string(),
        };
        storage.save_hosts(&[h_duplex, h_peer]).unwrap();

        let cold_mcp = McpServer::with_storage_and_backoffs(
            storage.clone(),
            vec![Duration::from_millis(20)],
        );
        // 首条调用直接触发前置校验失败（command=""），此前 vault_cache 从未预热
        let err_res = cold_mcp
            .dispatch_tool_call(
                "ssh_exec",
                json!({
                    "codename": "198.51.100.77-ColdSecret!42",
                    "command": ""
                }),
            )
            .await;
        assert_eq!(err_res["isError"], true);
        let audit_raw = fs::read_to_string(dir.path().join("mcp_audit.log")).expect("audit log");
        assert!(
            !audit_raw.contains("198.51.100.77") && !audit_raw.contains("ColdSecret!42"),
            "cold-start failed MCP call leaked raw secrets into mcp_audit.log: {}",
            audit_raw
        );

        // 3. 验证 [MED-01]：全双工 3 MiB stdin 边写边回显 stdout 不触发 SSH 通道窗口死锁
        let big_stdin = "A".repeat(3 * 1024 * 1024);
        let exec_res = cold_mcp
            .dispatch_tool_call(
                "ssh_exec",
                json!({
                    "codename": "duplex-node",
                    "command": "stream_echo",
                    "stdin": big_stdin,
                    "timeout_secs": 30
                }),
            )
            .await;
        assert_eq!(
            exec_res["isError"], false,
            "3 MiB full-duplex streaming stdin must not deadlock: {}",
            exec_res
        );
        let payload: Value =
            serde_json::from_str(exec_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["truncated"], false);
        assert_eq!(
            payload["stdout"].as_str().unwrap().len(),
            3 * 1024 * 1024
        );
        cold_mcp.shutdown().await;
    }

    #[tokio::test]
    async fn test_mcp_allowed_dirs_guard_preflight_upload_cap_and_audit_rotation_identity() {
        // 1. 验证 [MED-01]：AGENTGATE_MCP_ALLOWED_DIRS 必须拒绝文件系统根目录与用户主目录，放行明确工作子目录
        let sub = tempfile::tempdir().expect("subdir");
        let sub_canon = fs::canonicalize(sub.path()).unwrap();
        let mut env_paths: Vec<PathBuf> = vec![sub.path().to_path_buf()];
        #[cfg(unix)]
        env_paths.push(PathBuf::from("/"));
        #[cfg(windows)]
        env_paths.push(PathBuf::from(r"C:\"));
        if let Some(home) = dirs::home_dir() {
            env_paths.push(home);
        }
        let joined = std::env::join_paths(&env_paths).expect("join_paths");
        let roots = mcp_allowed_roots_from_env(Some(&joined)).expect("parse allowed roots");
        assert_eq!(
            roots.len(),
            1,
            "root '/' and '$HOME' must be filtered out from AGENTGATE_MCP_ALLOWED_DIRS"
        );
        assert_eq!(roots[0].canon_root, sub_canon);

        // 2. 验证 [MED-02]：内联 content / content_base64 超 32 MiB 在发起任何上游建连之前即被拦截
        let vault_dir = tempfile::tempdir().expect("vault_dir");
        let storage = EncryptedStorage::new_in_dir(vault_dir.path()).expect("storage");
        let mut h = RelayHost::new_template(0);
        h.codename = "cap-check-01".to_string();
        h.real_host = "127.0.0.1".to_string();
        h.real_port = 1; // 不可达端口：若未前置拦截则会走建连失败而非体积超限报错
        storage.save_hosts(std::slice::from_ref(&h)).unwrap();
        let mcp = McpServer::with_storage_and_backoffs(storage.clone(), vec![]);

        let huge_text = "x".repeat(MAX_SFTP_TRANSFER_BYTES + 1);
        let res_txt = mcp
            .dispatch_tool_call(
                "ssh_upload",
                json!({
                    "codename": "cap-check-01",
                    "remote_path": "/tmp/huge.txt",
                    "content": huge_text
                }),
            )
            .await;
        assert_eq!(res_txt["isError"], true);
        let err_txt = res_txt["content"][0]["text"].as_str().unwrap();
        assert!(
            err_txt.contains("超过上传上限"),
            "oversized inline content must fail preflight before dialing: {}",
            err_txt
        );

        let huge_b64 = "A".repeat(((MAX_SFTP_TRANSFER_BYTES / 3 + 1) * 4) + 4);
        let res_b64 = mcp
            .dispatch_tool_call(
                "ssh_upload",
                json!({
                    "codename": "cap-check-01",
                    "remote_path": "/tmp/huge.bin",
                    "content_base64": huge_b64
                }),
            )
            .await;
        assert_eq!(res_b64["isError"], true);
        let err_b64 = res_b64["content"][0]["text"].as_str().unwrap();
        assert!(
            err_b64.contains("超过上传上限"),
            "oversized content_base64 must fail preflight before dialing: {}",
            err_b64
        );

        // 3. 验证 [MED-06]：mcp_audit.log 跨轮转且新文件长度 >= 旧偏移时仍准确判定 rotated 并完整读取第 0 字节起的新日志
        let audit_dir = tempfile::tempdir().expect("audit_dir");
        append_audit_log_locked(audit_dir.path(), "ssh_exec", "node-a", true, 12, "first");
        let gen1 =
            read_mcp_audit_logs_from_offset_with_id(audit_dir.path(), 0, None, 256 * 1024)
                .expect("read gen1");
        assert_eq!(gen1.records.len(), 1);
        assert!(!gen1.rotated);
        assert!(gen1.next_offset > 0);
        let off1 = gen1.next_offset;
        let id1 = gen1.file_id;

        // 模拟高频写入跨轮转：将旧文件重命名为 .1，并向新文件写入 3 条记录使其长度显著大于 off1
        fs::rename(
            audit_dir.path().join("mcp_audit.log"),
            audit_dir.path().join("mcp_audit.log.1"),
        )
        .unwrap();
        append_audit_log_locked(audit_dir.path(), "ssh_exec", "node-b", true, 5, "rot-1");
        append_audit_log_locked(audit_dir.path(), "ssh_exec", "node-b", true, 6, "rot-2");
        append_audit_log_locked(audit_dir.path(), "ssh_exec", "node-b", true, 7, "rot-3");
        let new_len = fs::metadata(audit_dir.path().join("mcp_audit.log"))
            .unwrap()
            .len();
        assert!(
            new_len > off1,
            "new rotated file ({}) must be larger than previous offset ({}) to exercise identity check",
            new_len,
            off1
        );

        let gen2 = read_mcp_audit_logs_from_offset_with_id(
            audit_dir.path(),
            off1,
            Some(&id1),
            256 * 1024,
        )
        .expect("read gen2");
        assert!(
            gen2.rotated,
            "file identity change must trigger rotation even when file_len > start_offset"
        );
        assert_eq!(
            gen2.records.len(),
            3,
            "all 3 post-rotation records must be returned intact"
        );
        assert_eq!(gen2.records[0].detail, "rot-1");
        assert_eq!(gen2.records[2].detail, "rot-3");
        assert_eq!(gen2.next_offset, new_len);
    }

    #[tokio::test]
    async fn test_mcp_round10_mode_validation_ancestor_root_guard_and_bounded_audit_tail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");
        let mut h = RelayHost::new_template(0);
        h.codename = "mode-check-01".to_string();
        h.real_host = "198.51.100.21".to_string();
        storage.save_hosts(&[h]).expect("save");
        let server = McpServer::new_following_ui_state(storage);

        // 1. 验证 [HIGH-01]：非法 mode（字符串/负数/超出 0o7777）必须报错，不得静默忽略
        for bad_mode in [json!("0600"), json!(-1), json!(0o10000), json!(true)] {
            let res = server
                .tool_ssh_upload(json!({
                    "codename": "mode-check-01",
                    "remote_path": "/tmp/test.conf",
                    "content": "hello",
                    "mode": bad_mode
                }))
                .await;
            assert_eq!(res["isError"], true, "invalid mode {:?} must error", bad_mode);
            let txt = res["content"][0]["text"].as_str().unwrap();
            assert!(
                txt.contains("mode") && txt.contains("0o7777"),
                "unexpected error for invalid mode {:?}: {}",
                bad_mode,
                txt
            );
        }

        // 2. 验证 [MED-01]：`$HOME` 的祖先目录（如 `/Users`、`/home`、`C:\Users`）必须被宽泛根目录守卫拦截
        if let Some(home) = dirs::home_dir().and_then(|p| fs::canonicalize(p).ok())
            && let Some(home_parent) = home.parent()
        {
            let roots = mcp_allowed_roots_from_env(Some(home_parent.as_os_str()))
                .expect("eval allowed roots");
            assert!(
                roots.is_empty(),
                "$HOME ancestor {:?} must be rejected as overly broad allowed root",
                home_parent
            );
        }

        // 3. 验证 [MED-02]：start_offset > 0 时增量未读数据超出 max_tail_bytes 仍受上限约束且能正确跳尾解析完整行
        let audit_dir = tempfile::tempdir().expect("audit_dir");
        append_audit_log_locked(audit_dir.path(), "ssh_exec", "n1", true, 1, "seed-line");
        let first =
            read_mcp_audit_logs_from_offset_with_id(audit_dir.path(), 0, None, 4096).unwrap();
        let off1 = first.next_offset;
        assert!(off1 > 0);
        for i in 0..40 {
            append_audit_log_locked(
                audit_dir.path(),
                "ssh_exec",
                "n1",
                true,
                i,
                &format!("burst-item-{:03}-padding-0123456789", i),
            );
        }
        let burst = read_mcp_audit_logs_from_offset_with_id(
            audit_dir.path(),
            off1,
            Some(&first.file_id),
            512,
        )
        .expect("bounded burst read");
        assert!(
            !burst.records.is_empty() && burst.records.len() < 40,
            "start_offset > 0 burst read must be bounded by max_tail_bytes, got {} records",
            burst.records.len()
        );
        assert!(
            burst.records.last().unwrap().detail.contains("burst-item-039"),
            "bounded tail jump must preserve latest complete record"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = tempfile::tempdir().expect("sym_dir");
            let outside = dir.path().join("outside_audit.log");
            fs::write(&outside, "{\"tool\":\"ssh_exec\"}\n").unwrap();
            symlink(&outside, sym_dir.path().join("mcp_audit.log")).unwrap();
            assert!(
                read_mcp_audit_logs_from_offset_with_id(sym_dir.path(), 0, None, 4096).is_none(),
                "symlinked mcp_audit.log must be rejected"
            );
            assert!(
                read_recent_mcp_audit_logs(sym_dir.path(), 10).is_empty(),
                "read_recent_mcp_audit_logs must reject symlink"
            );
        }
    }
}
