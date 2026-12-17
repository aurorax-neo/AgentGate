use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result, anyhow};
use rand::RngExt;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hmac;
use ring::pbkdf2::{PBKDF2_HMAC_SHA256, derive};
use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::{AgentAuthMode, RelayHost};

const VAULT_MAGIC: &[u8; 8] = b"AGTVLT01";
const MASTER_KEY_SEAL_MAGIC_V1: &[u8; 8] = b"AGTMK01\0";
const MASTER_KEY_SEAL_MAGIC_V2: &[u8; 8] = b"AGTMK02\0";
const KEK_SALT_LEN: usize = 16;
const KEK_ITERATIONS: u32 = 100_000;
const NONCE_LEN: usize = 12;
const MASTER_KEY_LEN: usize = 32;
pub(crate) const MAX_UI_STATE_FILE_BYTES: u64 = 256 * 1024;
const MAX_MASTER_KEY_FILE_BYTES: u64 = 4 * 1024;
const MAX_VAULT_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// 进程内全局仓库写入互斥锁，与操作系统级 `vault.lock` 协同避免同进程多线程及跨进程并发写冲突
static VAULT_SAVE_LOCK: Mutex<()> = Mutex::new(());
/// 进程内主密钥初始化/迁移互斥锁，与独立操作系统级 `master.key.lock` 协同，严格排在 `vault.lock` 之后获取（避免死锁并修复 [MED-04]）
static MASTER_KEY_LOCK: Mutex<()> = Mutex::new(());

/// 构造 Windows 系统目录 (`System32` 或 `SystemRoot`) 下的绝对可执行路径（纯逻辑辅助，便于全平台单测，修复 [HIGH-03]）
#[cfg(any(target_os = "windows", test))]
pub(crate) fn resolve_windows_system_exe_from_root(
    system_root: Option<&str>,
    subdir: Option<&str>,
    exe_name: &str,
) -> PathBuf {
    let base = system_root
        .map(str::trim)
        .filter(|s| {
            let b = s.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
                && !s.contains("..")
        })
        .unwrap_or(r"C:\Windows");
    let mut path = PathBuf::from(base);
    if let Some(sub) = subdir {
        path.push(sub);
    }
    path.push(exe_name);
    path
}

#[cfg(target_os = "windows")]
fn query_windows_kernel_dir(system32: bool) -> Option<PathBuf> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
        fn GetWindowsDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    }
    let mut buf = [0u16; 32768];
    let len = unsafe {
        if system32 {
            GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
        } else {
            GetWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32)
        }
    } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// 返回 `%SystemRoot%\System32\<exe_name>` 绝对路径，避免 Windows 便携版在下载目录等路径触发同名程序劫持（修复 [HIGH-03]）
#[cfg(target_os = "windows")]
pub(crate) fn windows_system32_exe(exe_name: &str) -> PathBuf {
    if let Some(sys32) = query_windows_kernel_dir(true) {
        return sys32.join(exe_name);
    }
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("WINDIR").ok().filter(|v| !v.trim().is_empty()));
    resolve_windows_system_exe_from_root(root.as_deref(), Some("System32"), exe_name)
}

/// 返回 `%SystemRoot%\<exe_name>`（如 `C:\Windows\explorer.exe`）绝对路径（修复 [HIGH-03]）
#[cfg(target_os = "windows")]
pub(crate) fn windows_system_root_exe(exe_name: &str) -> PathBuf {
    if let Some(win_dir) = query_windows_kernel_dir(false) {
        return win_dir.join(exe_name);
    }
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| std::env::var("WINDIR").ok().filter(|v| !v.trim().is_empty()));
    resolve_windows_system_exe_from_root(root.as_deref(), None, exe_name)
}

/// 剥离 Windows `fs::canonicalize` 附加的常规磁盘 `\\?\` verbatim 前缀（保留 `\\?\UNC\` 映射为 `\\`，修复 [MED-06]）
pub(crate) fn strip_windows_verbatim_prefix_str(raw: &str) -> String {
    if let Some(unc_rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        return format!(r"\\{}", unc_rest);
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return rest.to_string();
        }
    }
    raw.to_string()
}

pub(crate) fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(s) = path.to_str() {
            let stripped = strip_windows_verbatim_prefix_str(s);
            if stripped != s {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

/// 跨平台路径前缀剥离：统一剥离 Windows `\\?\` verbatim 前缀，并在大小写不敏感平台（macOS/Windows）执行组件级忽略大小写匹配（修复 [MED-02] / [MED-06]）
pub(crate) fn strip_prefix_platform(path: &Path, prefix: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let p_norm = PathBuf::from(strip_windows_verbatim_prefix_str(&path.to_string_lossy()));
    let pre_norm = PathBuf::from(strip_windows_verbatim_prefix_str(
        &prefix.to_string_lossy(),
    ));
    let p_comps: Vec<Component<'_>> = p_norm
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    let pre_comps: Vec<Component<'_>> = pre_norm
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    if p_comps.len() < pre_comps.len() {
        return None;
    }
    for (pc, bc) in p_comps.iter().zip(pre_comps.iter()) {
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        let eq = pc
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&bc.as_os_str().to_string_lossy());
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let eq = pc == bc;
        if !eq {
            return None;
        }
    }
    let mut rel = PathBuf::new();
    for c in &p_comps[pre_comps.len()..] {
        rel.push(c.as_os_str());
    }
    Some(rel)
}

#[inline]
pub(crate) fn path_starts_with_platform(path: &Path, prefix: &Path) -> bool {
    strip_prefix_platform(path, prefix).is_some()
}

#[inline]
pub(crate) fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline]
pub(crate) fn zeroize_string(s: &mut String) {
    // SAFETY: 仅将底层 UTF-8 字节全部覆写为 0x00（ASCII NUL，本身是合法 UTF-8）并立即 clear()
    unsafe {
        zeroize_slice(s.as_bytes_mut());
    }
    s.clear();
}

#[derive(Debug, Deserialize)]
struct ImportUiPrefsSubset {
    #[serde(default)]
    default_local_bind_host: Option<String>,
    #[serde(default)]
    default_agent_auth_mode: Option<AgentAuthMode>,
}

/// 安全读取常规本地文件：前置 `symlink_metadata` 拒绝符号链接与非常规文件（FIFO/设备节点），
/// 打开后在 Unix 复核 `(dev, ino)` 抑制 TOCTOU 替换，并用 `take(max_bytes + 1)` 严格限制内存上限（修复 [MED-02]）。
pub(crate) fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    kind_label: &str,
) -> Result<Vec<u8>> {
    let display = crate::termius_import::redact_home_prefix(path);
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("读取 {} 元数据失败: {}", kind_label, display))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(anyhow!("拒绝读取符号链接或非常规 {}: {}", kind_label, display));
    }
    if meta.len() > max_bytes {
        return Err(anyhow!(
            "{} 文件体积超出 {} 字节安全上限: {}",
            kind_label,
            max_bytes,
            display
        ));
    }
    let file = File::open(path).with_context(|| format!("打开 {} 失败: {}", kind_label, display))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("读取已打开 {} 元数据失败: {}", kind_label, display))?;
    if !opened_meta.is_file() {
        return Err(anyhow!("拒绝读取非常规 {}: {}", kind_label, display));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(anyhow!(
                "检测到 {} 在打开瞬间发生文件身份替换，已拒绝读取: {}",
                kind_label,
                display
            ));
        }
    }
    let mut buf = Vec::with_capacity((meta.len().min(max_bytes)) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("读取 {} 失败: {}", kind_label, display))?;
    if (buf.len() as u64) > max_bytes {
        zeroize_slice(&mut buf);
        return Err(anyhow!(
            "{} 文件体积超出 {} 字节安全上限: {}",
            kind_label,
            max_bytes,
            display
        ));
    }
    Ok(buf)
}

pub(crate) fn read_bounded_regular_file_to_string(
    path: &Path,
    max_bytes: u64,
    kind_label: &str,
) -> Result<String> {
    let bytes = read_bounded_regular_file(path, max_bytes, kind_label)?;
    match String::from_utf8(bytes) {
        Ok(s) => Ok(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            zeroize_slice(&mut raw);
            Err(anyhow!(
                "{} 包含无效 UTF-8 编码: {}",
                kind_label,
                crate::termius_import::redact_home_prefix(path)
            ))
        }
    }
}

/// 读取 `ui_state.json` 中用户在设置页配置的默认本机监听地址与默认 Agent 认证方式，
/// 使新建主机与 Termius / OpenSSH Config 批量导入严格遵循同一份默认策略（修复 [MED-06]）。
pub(crate) fn load_import_defaults(base_dir: &Path) -> (String, AgentAuthMode) {
    let fallback_bind = RelayHost::default_local_bind_host();
    let fallback_mode = AgentAuthMode::EphemeralPassword;
    let Ok(raw) = read_bounded_regular_file_to_string(
        &base_dir.join("ui_state.json"),
        MAX_UI_STATE_FILE_BYTES,
        "UI 状态配置",
    ) else {
        return (fallback_bind, fallback_mode);
    };
    let Ok(prefs) = serde_json::from_str::<ImportUiPrefsSubset>(&raw) else {
        return (fallback_bind, fallback_mode);
    };
    let bind_host = prefs
        .default_local_bind_host
        .as_deref()
        .and_then(|s| RelayHost::validate_loopback_bind_host(s).ok())
        .unwrap_or(fallback_bind);
    let auth_mode = prefs.default_agent_auth_mode.unwrap_or(fallback_mode);
    (bind_host, auth_mode)
}

#[derive(Debug, Default)]
struct MasterKeyCache(Mutex<Option<[u8; MASTER_KEY_LEN]>>);

impl Drop for MasterKeyCache {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.0.lock()
            && let Some(mut key) = guard.take()
        {
            zeroize_slice(&mut key);
        }
    }
}

struct VaultExclusiveLockGuard {
    _file: File,
    _in_proc: MutexGuard<'static, ()>,
}

struct VaultSharedLockGuard {
    _file: File,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultPayload {
    pub version: u32,
    pub hosts: Vec<RelayHost>,
}

/// 本机 AES-256-GCM 加密配置仓库与专用密钥管理器
#[derive(Debug, Clone)]
pub struct EncryptedStorage {
    base_dir: PathBuf,
    use_os_keychain: bool,
    cached_master_key: Arc<MasterKeyCache>,
}

impl EncryptedStorage {
    pub fn new_default() -> Result<Self> {
        if let Ok(custom_dir) = std::env::var("AGENTGATE_DATA_DIR")
            && !custom_dir.trim().is_empty()
        {
            return Self::new_in_dir(PathBuf::from(custom_dir));
        }
        let base = dirs::data_local_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("AgentGate");
        let mut storage = Self::new_in_dir(base)?;
        storage.use_os_keychain = true;
        Ok(storage)
    }

    pub fn new_in_dir(base_dir: impl Into<PathBuf>) -> Result<Self> {
        let base_dir = base_dir.into();
        fs::create_dir_all(&base_dir)
            .with_context(|| format!("创建应用数据目录失败: {}", base_dir.display()))?;
        let keys_dir = base_dir.join("agent_keys");
        fs::create_dir_all(&keys_dir)
            .with_context(|| format!("创建专用密钥目录失败: {}", keys_dir.display()))?;
        set_dir_permissions_0700(&base_dir)?;
        set_dir_permissions_0700(&keys_dir)?;
        Ok(Self {
            base_dir,
            use_os_keychain: false,
            cached_master_key: Arc::new(MasterKeyCache::default()),
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn vault_file_path(&self) -> PathBuf {
        self.base_dir.join("vault.enc")
    }

    pub fn vault_lock_path(&self) -> PathBuf {
        self.base_dir.join("vault.lock")
    }

    pub fn master_key_lock_path(&self) -> PathBuf {
        self.base_dir.join("master.key.lock")
    }

    fn open_lock_file_at(&self, lock_path: &Path, label: &str) -> Result<File> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(lock_path)
                .with_context(|| format!("打开{}锁文件失败: {}", label, lock_path.display()))?
        };
        #[cfg(not(unix))]
        let file = {
            let existed = lock_path.exists();
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)
                .with_context(|| format!("打开{}锁文件失败: {}", label, lock_path.display()))?;
            if !existed {
                let _ = set_file_permissions_0600(lock_path);
            }
            f
        };
        Ok(file)
    }

    fn acquire_vault_exclusive_lock(&self) -> Result<VaultExclusiveLockGuard> {
        let in_proc = VAULT_SAVE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lock_path = self.vault_lock_path();
        let file = self.open_lock_file_at(&lock_path, "金库")?;
        file.lock()
            .with_context(|| format!("获取金库跨进程排他锁失败: {}", lock_path.display()))?;
        Ok(VaultExclusiveLockGuard {
            _file: file,
            _in_proc: in_proc,
        })
    }

    fn acquire_vault_shared_lock(&self) -> Result<VaultSharedLockGuard> {
        let lock_path = self.vault_lock_path();
        let file = self.open_lock_file_at(&lock_path, "金库")?;
        file.lock_shared()
            .with_context(|| format!("获取金库跨进程共享读锁失败: {}", lock_path.display()))?;
        Ok(VaultSharedLockGuard { _file: file })
    }

    fn acquire_master_key_exclusive_lock(&self) -> Result<VaultExclusiveLockGuard> {
        let in_proc = MASTER_KEY_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lock_path = self.master_key_lock_path();
        let file = self.open_lock_file_at(&lock_path, "主密钥")?;
        file.lock()
            .with_context(|| format!("获取主密钥跨进程排他锁失败: {}", lock_path.display()))?;
        Ok(VaultExclusiveLockGuard {
            _file: file,
            _in_proc: in_proc,
        })
    }

    pub fn master_key_path(&self) -> PathBuf {
        self.base_dir.join("master.key")
    }

    pub fn agent_keys_dir(&self) -> PathBuf {
        self.base_dir.join("agent_keys")
    }

    /// 使用 256-bit 金库主密钥通过 HMAC-SHA256 为指定主机确定性派生本地 SSH 服务端 Ed25519 HostKey 种子（修复 [LOW-02]）
    pub fn derive_local_host_key_seed(&self, host_id: &Uuid) -> Result<[u8; 32]> {
        let mut master = self.load_or_create_master_key()?;
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &master);
        zeroize_slice(&mut master);
        let msg = format!("AgentGate::LocalServerHostKey::v2::{}", host_id);
        let tag = hmac::sign(&signing_key, msg.as_bytes());
        let mut seed = [0u8; 32];
        seed.copy_from_slice(tag.as_ref());
        Ok(seed)
    }

    /// 主动擦除内存缓存的主密钥（用于应用优雅退出路径）
    pub fn clear_cached_master_key(&self) {
        if let Ok(mut guard) = self.cached_master_key.0.lock()
            && let Some(mut key) = guard.take()
        {
            zeroize_slice(&mut key);
        }
    }

    /// 派生与本机系统账户及规范路径绑定的信封 KEK（V2 使用内核 UID / Windows SID，免受 `$USER` 环境变量缺失自锁，修复 [MED-05]）
    fn derive_envelope_kek_for(
        &self,
        domain: &[u8],
        identity: &str,
        salt: &[u8; KEK_SALT_LEN],
    ) -> [u8; MASTER_KEY_LEN] {
        let canonical = self
            .base_dir
            .canonicalize()
            .unwrap_or_else(|_| self.base_dir.clone());
        let mut material = Vec::with_capacity(128);
        material.extend_from_slice(domain);
        material.extend_from_slice(identity.as_bytes());
        material.push(b':');
        material.extend_from_slice(canonical.to_string_lossy().as_bytes());

        let mut kek = [0u8; MASTER_KEY_LEN];
        derive(
            PBKDF2_HMAC_SHA256,
            NonZeroU32::new(KEK_ITERATIONS).expect("non-zero iterations"),
            salt,
            &material,
            &mut kek,
        );
        zeroize_slice(&mut material);
        kek
    }

    /// 使用 PBKDF2-HMAC-SHA256 + AES-256-GCM 封装 32 字节主密钥（`AGTMK02\0` 绑定 OS 原生账户标识，修复 [MED-05]）
    fn seal_master_key_envelope(&self, master_key: &[u8; MASTER_KEY_LEN]) -> Result<Vec<u8>> {
        let mut salt = [0u8; KEK_SALT_LEN];
        rand::rng().fill(&mut salt);
        let native_id = resolve_os_native_user_id();
        let mut kek_bytes = self.derive_envelope_kek_for(
            b"AgentGate::MasterKeyEnvelope::v2::",
            &native_id,
            &salt,
        );
        let unbound_res = UnboundKey::new(&AES_256_GCM, &kek_bytes);
        zeroize_slice(&mut kek_bytes);
        let unbound = unbound_res.map_err(|_| anyhow!("初始化主密钥信封 KEK 失败"))?;
        let kek = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = master_key.to_vec();
        kek.seal_in_place_append_tag(nonce, Aad::from(MASTER_KEY_SEAL_MAGIC_V2), &mut in_out)
            .map_err(|_| anyhow!("封装主密钥信封失败"))?;

        let mut out = Vec::with_capacity(
            MASTER_KEY_SEAL_MAGIC_V2.len() + KEK_SALT_LEN + NONCE_LEN + in_out.len(),
        );
        out.extend_from_slice(MASTER_KEY_SEAL_MAGIC_V2);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        zeroize_slice(&mut in_out);
        Ok(out)
    }

    fn try_open_envelope_with(
        &self,
        magic: &[u8; 8],
        domain: &[u8],
        identity: &str,
        salt: &[u8; KEK_SALT_LEN],
        nonce_bytes: [u8; NONCE_LEN],
        encrypted_body: &[u8],
    ) -> Result<[u8; MASTER_KEY_LEN]> {
        let mut kek_bytes = self.derive_envelope_kek_for(domain, identity, salt);
        let unbound_res = UnboundKey::new(&AES_256_GCM, &kek_bytes);
        zeroize_slice(&mut kek_bytes);
        let unbound = unbound_res.map_err(|_| anyhow!("初始化主密钥解封 KEK 失败"))?;
        let kek = LessSafeKey::new(unbound);

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ciphertext = encrypted_body.to_vec();
        let open_res = kek.open_in_place(nonce, Aad::from(magic), &mut ciphertext);
        let Ok(plain) = open_res else {
            zeroize_slice(&mut ciphertext);
            return Err(anyhow!("解封本机主密钥失败：密钥文件已损坏或不属于当前环境"));
        };
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(&plain[..MASTER_KEY_LEN]);
        zeroize_slice(&mut ciphertext);
        Ok(key)
    }

    /// 解封 `AGTMK02\0`（OS 原生账户绑定）或历史 `AGTMK01\0`（兼容无 `$USER` 精简环境回退）信封格式主密钥
    fn open_master_key_envelope(&self, raw: &[u8]) -> Result<[u8; MASTER_KEY_LEN]> {
        let is_v2 = raw.starts_with(MASTER_KEY_SEAL_MAGIC_V2);
        let is_v1 = raw.starts_with(MASTER_KEY_SEAL_MAGIC_V1);
        if !is_v2 && !is_v1 {
            return Err(anyhow!("加密主密钥信封版本头无效"));
        }
        let magic = if is_v2 {
            MASTER_KEY_SEAL_MAGIC_V2
        } else {
            MASTER_KEY_SEAL_MAGIC_V1
        };
        let header_len = magic.len() + KEK_SALT_LEN + NONCE_LEN;
        if raw.len() != header_len + MASTER_KEY_LEN + AES_256_GCM.tag_len() {
            return Err(anyhow!("加密主密钥信封长度无效"));
        }
        let mut salt = [0u8; KEK_SALT_LEN];
        salt.copy_from_slice(&raw[magic.len()..magic.len() + KEK_SALT_LEN]);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[magic.len() + KEK_SALT_LEN..header_len]);
        let body = &raw[header_len..];

        if is_v2 {
            let native_id = resolve_os_native_user_id();
            return self.try_open_envelope_with(
                MASTER_KEY_SEAL_MAGIC_V2,
                b"AgentGate::MasterKeyEnvelope::v2::",
                &native_id,
                &salt,
                nonce_bytes,
                body,
            );
        }

        // 历史 V1 兼容：依次尝试 USER / USERNAME / 主目录尾名 / 兜底常量，兼容 launchd 或无 USER 的 MCP 宿主环境
        let mut v1_candidates: Vec<String> = Vec::with_capacity(4);
        for env_key in ["USER", "USERNAME"] {
            if let Ok(v) = std::env::var(env_key)
                && !v.is_empty()
                && !v1_candidates.contains(&v)
            {
                v1_candidates.push(v);
            }
        }
        if let Some(home_leaf) = dirs::home_dir()
            .and_then(|h| h.file_name().map(|n| n.to_string_lossy().to_string()))
            .filter(|s| !s.is_empty())
            && !v1_candidates.contains(&home_leaf)
        {
            v1_candidates.push(home_leaf);
        }
        if !v1_candidates.iter().any(|s| s == "agentgate-local-user") {
            v1_candidates.push("agentgate-local-user".to_string());
        }
        for cand in &v1_candidates {
            if let Ok(key) = self.try_open_envelope_with(
                MASTER_KEY_SEAL_MAGIC_V1,
                b"AgentGate::MasterKeyEnvelope::v1::",
                cand,
                &salt,
                nonce_bytes,
                body,
            ) {
                return Ok(key);
            }
        }
        Err(anyhow!("解封本机主密钥失败：密钥文件已损坏或不属于当前环境"))
    }

    /// 加载或初始化 256-bit 本机主密钥：
    /// - 系统凭据库（macOS Keychain / Windows Credential Manager / Linux secret-tool）优先托管；
    /// - 一旦写入并回读验证系统凭据库成功，主动擦除并删除同目录磁盘 `master.key`，避免离线副本绕过钥匙串解密 `vault.enc`（修复 [HIGH-02]）；
    /// - 若 `vault.enc` 已存在但凭据库与 `master.key` 均不可读，严格 fail-closed 报错，绝不重建新密钥覆盖旧仓库。
    fn load_or_create_master_key(&self) -> Result<[u8; MASTER_KEY_LEN]> {
        if let Ok(guard) = self.cached_master_key.0.lock()
            && let Some(cached) = *guard
        {
            return Ok(cached);
        }

        // 冷启动/迁移路径持独立跨进程排他锁 `master.key.lock`，防止多进程持共享读锁并发读取/迁移/擦除 `master.key` 竞态（修复 [MED-04]）
        let _mk_lock = self.acquire_master_key_exclusive_lock()?;
        if let Ok(guard) = self.cached_master_key.0.lock()
            && let Some(cached) = *guard
        {
            return Ok(cached);
        }

        let key_path = self.master_key_path();
        if self.use_os_keychain
            && let Some(kc_key) = try_load_os_keychain_master_key()
        {
            match fs::symlink_metadata(&key_path) {
                Ok(_) => secure_delete_file(&key_path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    let _ = fs::remove_file(&key_path);
                }
            }
            if let Ok(mut guard) = self.cached_master_key.0.lock() {
                *guard = Some(kc_key);
            }
            return Ok(kc_key);
        }

        match fs::symlink_metadata(&key_path) {
            Ok(_) => {
                let mut bytes = read_bounded_regular_file(
                    &key_path,
                    MAX_MASTER_KEY_FILE_BYTES,
                    "本机主密钥",
                )?;
                let is_envelope = bytes.starts_with(MASTER_KEY_SEAL_MAGIC_V2)
                    || bytes.starts_with(MASTER_KEY_SEAL_MAGIC_V1);
                let needs_upgrade_to_v2 = !bytes.starts_with(MASTER_KEY_SEAL_MAGIC_V2);
                let was_legacy_raw = !is_envelope && bytes.len() == MASTER_KEY_LEN;
                let key_res = if is_envelope {
                    self.open_master_key_envelope(&bytes)
                } else if was_legacy_raw {
                    let mut legacy_key = [0u8; MASTER_KEY_LEN];
                    legacy_key.copy_from_slice(&bytes);
                    Ok(legacy_key)
                } else {
                    Err(anyhow!(
                        "主密钥格式或长度异常（实际 {} 字节）",
                        bytes.len()
                    ))
                };
                zeroize_slice(&mut bytes);
                let key = key_res?;
                let stored_in_keychain = self.use_os_keychain
                    && try_store_os_keychain_master_key(&key)
                    && try_load_os_keychain_master_key().as_ref() == Some(&key);
                if stored_in_keychain {
                    secure_delete_file(&key_path);
                } else if needs_upgrade_to_v2
                    && let Ok(sealed) = self.seal_master_key_envelope(&key)
                {
                    let _ = write_secret_file_0600(&key_path, &sealed);
                }
                if let Ok(mut guard) = self.cached_master_key.0.lock() {
                    *guard = Some(key);
                }
                return Ok(key);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "检查本机主密钥文件状态失败，已拒绝重建密钥以防数据丢失: {}",
                        crate::termius_import::redact_home_prefix(&key_path)
                    )
                });
            }
        }

        // 若加密仓库已存在（含常规文件、符号链接或任何非 NotFound 的权限/I/O 异常）却找不到任何主密钥，
        // 必须严格 fail-closed 报错，绝不用吞没异常的 Path::exists() 放行而静默覆盖钥匙串（修复 [HIGH-01]）
        let vault_path = self.vault_file_path();
        match fs::symlink_metadata(&vault_path) {
            Ok(_) => {
                return Err(anyhow!(
                    "检测到已有加密仓库 vault.enc，但无法从系统凭据库或 master.key 读取主密钥，已拒绝重建以防数据丢失"
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "检查加密仓库 vault.enc 状态失败，已拒绝重建主密钥以防数据丢失: {}",
                        crate::termius_import::redact_home_prefix(&vault_path)
                    )
                });
            }
        }

        let mut key = [0u8; MASTER_KEY_LEN];
        rand::rng().fill(&mut key);
        let stored_in_keychain = self.use_os_keychain
            && try_store_os_keychain_master_key(&key)
            && try_load_os_keychain_master_key().as_ref() == Some(&key);
        if !stored_in_keychain {
            let sealed = self.seal_master_key_envelope(&key)?;
            let tmp_path = self
                .base_dir
                .join(format!("master.key.tmp.{}", Uuid::new_v4().simple()));
            write_secret_file_0600(&tmp_path, &sealed)
                .with_context(|| format!("写入本机加密主密钥临时文件失败: {}", tmp_path.display()))?;
            if let Err(err) = fs::rename(&tmp_path, &key_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err)
                    .with_context(|| format!("原子写入本机加密主密钥失败: {}", key_path.display()));
            }
        }
        if let Ok(mut guard) = self.cached_master_key.0.lock() {
            *guard = Some(key);
        }
        Ok(key)
    }

    /// 跨进程原子“读-改-写”事务：持排他文件锁读取最新 `vault.enc`，执行变更并在 `changed == true` 时原子写回
    pub fn transact_hosts<F, R>(&self, mutate: F) -> Result<R>
    where
        F: FnOnce(&mut Vec<RelayHost>) -> Result<(bool, R)>,
    {
        let _lock = self.acquire_vault_exclusive_lock()?;
        let mut hosts = self.load_hosts_unlocked()?;
        let (changed, result) = mutate(&mut hosts)?;
        if changed {
            self.save_hosts_locked(&hosts)?;
        }
        Ok(result)
    }

    /// 使用 AES-256-GCM 加密保存全部主机配置到 vault.enc（带进程内及跨进程文件排他锁与原子替换）
    pub fn save_hosts(&self, hosts: &[RelayHost]) -> Result<()> {
        let _lock = self.acquire_vault_exclusive_lock()?;
        self.save_hosts_locked(hosts)
    }

    fn save_hosts_locked(&self, hosts: &[RelayHost]) -> Result<()> {
        let mut key_bytes = self.load_or_create_master_key()?;
        let unbound_res = UnboundKey::new(&AES_256_GCM, &key_bytes);
        zeroize_slice(&mut key_bytes);
        let unbound_key = unbound_res.map_err(|_| anyhow!("初始化 AES-256-GCM 密钥失败"))?;
        let key = LessSafeKey::new(unbound_key);

        let payload = VaultPayload {
            version: 1,
            hosts: hosts.to_vec(),
        };
        let mut in_out =
            serde_json::to_vec(&payload).context("序列化主机配置失败")?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill(&mut nonce_bytes);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let seal_res = key.seal_in_place_append_tag(nonce, Aad::from(VAULT_MAGIC), &mut in_out);
        if seal_res.is_err() {
            zeroize_slice(&mut in_out);
            return Err(anyhow!("AES-256-GCM 加密失败"));
        }

        let mut file_bytes = Vec::with_capacity(VAULT_MAGIC.len() + NONCE_LEN + in_out.len());
        file_bytes.extend_from_slice(VAULT_MAGIC);
        file_bytes.extend_from_slice(&nonce_bytes);
        file_bytes.extend_from_slice(&in_out);
        zeroize_slice(&mut in_out);

        let tmp_path = self
            .base_dir
            .join(format!("vault.enc.tmp.{}", Uuid::new_v4().simple()));
        write_secret_file_0600(&tmp_path, &file_bytes)
            .with_context(|| format!("写入加密临时文件失败: {}", tmp_path.display()))?;
        if let Err(err) = fs::rename(&tmp_path, self.vault_file_path()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).context("替换加密配置文件失败");
        }
        Ok(())
    }

    /// 从 vault.enc 解密并加载主机配置（持跨进程共享读锁）
    pub fn load_hosts(&self) -> Result<Vec<RelayHost>> {
        let _lock = self.acquire_vault_shared_lock()?;
        self.load_hosts_unlocked()
    }

    fn load_hosts_unlocked(&self) -> Result<Vec<RelayHost>> {
        let vault_path = self.vault_file_path();
        match fs::symlink_metadata(&vault_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "读取加密配置文件元数据失败: {}",
                        crate::termius_import::redact_home_prefix(&vault_path)
                    )
                });
            }
            Ok(_) => {}
        }

        let raw = read_bounded_regular_file(&vault_path, MAX_VAULT_FILE_BYTES, "加密配置文件")?;
        let header_len = VAULT_MAGIC.len() + NONCE_LEN;
        if raw.len() <= header_len + AES_256_GCM.tag_len() {
            return Err(anyhow!("加密仓库文件已损坏或长度不足"));
        }
        if &raw[..VAULT_MAGIC.len()] != VAULT_MAGIC {
            return Err(anyhow!("加密仓库文件头标识不匹配"));
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&raw[VAULT_MAGIC.len()..header_len]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut key_bytes = self.load_or_create_master_key()?;
        let unbound_res = UnboundKey::new(&AES_256_GCM, &key_bytes);
        zeroize_slice(&mut key_bytes);
        let unbound_key = unbound_res.map_err(|_| anyhow!("初始化 AES-256-GCM 密钥失败"))?;
        let key = LessSafeKey::new(unbound_key);

        let mut ciphertext = raw[header_len..].to_vec();
        let plaintext = key
            .open_in_place(nonce, Aad::from(VAULT_MAGIC), &mut ciphertext)
            .map_err(|_| anyhow!("解密 vault.enc 失败：密文已被篡改或主密钥不匹配"))?;

        let parse_res: Result<VaultPayload> =
            serde_json::from_slice(plaintext).context("反序列化加密仓库内容失败");
        zeroize_slice(&mut ciphertext);
        let payload = parse_res?;
        Ok(payload.hosts)
    }

    /// 仅在内存中为指定代号生成或校验本机专用 Ed25519 密钥对（不触碰磁盘），
    /// 供事务提交前准备使用；落盘必须延后至 `vault.enc` 事务提交成功后调用 `sync_dedicated_key_file`（修复 [MED-04]）
    pub fn prepare_dedicated_agent_key_in_memory(
        &self,
        host: &mut RelayHost,
        force_rotate: bool,
    ) -> Result<(PathBuf, String)> {
        let need_generate = force_rotate || host.dedicated_key_openssh_pem.is_none();
        let private_key = if need_generate {
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .context("生成 Ed25519 专用密钥失败")?;
            let pem = key
                .to_openssh(LineEnding::LF)
                .context("导出 OpenSSH 私钥格式失败")?
                .to_string();
            if let Some(old_pem) = host.dedicated_key_openssh_pem.as_mut() {
                zeroize_string(old_pem);
            }
            host.dedicated_key_openssh_pem = Some(pem);
            key
        } else {
            let pem = host.dedicated_key_openssh_pem.as_deref().unwrap_or_default();
            PrivateKey::from_openssh(pem).or_else(|_| {
                let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                    .context("重新生成 Ed25519 专用密钥失败")?;
                let new_pem = key
                    .to_openssh(LineEnding::LF)
                    .context("导出 OpenSSH 私钥格式失败")?
                    .to_string();
                if let Some(old_pem) = host.dedicated_key_openssh_pem.as_mut() {
                    zeroize_string(old_pem);
                }
                host.dedicated_key_openssh_pem = Some(new_pem);
                Ok::<PrivateKey, anyhow::Error>(key)
            })?
        };

        let key_path = self.dedicated_key_path_for(&host.id, &host.codename);
        let pubkey_openssh = private_key
            .public_key()
            .to_openssh()
            .context("导出专用公钥失败")?;
        Ok((key_path, pubkey_openssh))
    }

    /// 将已提交至 `vault.enc` 的主机专用密钥同步写入 `agent_keys/`（若磁盘内容已完全一致且为常规文件则跳过无效重写，修复 [MED-04]）
    pub fn sync_dedicated_key_file(&self, host: &RelayHost) -> Result<PathBuf> {
        let key_path = self.dedicated_key_path_for(&host.id, &host.codename);
        if let Some(pem) = &host.dedicated_key_openssh_pem {
            let already_synced =
                read_bounded_regular_file(&key_path, 16 * 1024, "专用密钥文件")
                    .ok()
                    .is_some_and(|mut existing| {
                        let same = existing.as_slice() == pem.as_bytes();
                        zeroize_slice(&mut existing);
                        same
                    });
            if !already_synced {
                write_secret_file_0600(&key_path, pem.as_bytes())
                    .with_context(|| format!("写入本地专用密钥文件失败: {}", key_path.display()))?;
            }
        }
        Ok(key_path)
    }

    /// 为指定代号确保生成或同步本机专用 Ed25519 密钥对，并落盘 0600 私钥文件供 Agent 使用
    pub fn ensure_dedicated_agent_key(
        &self,
        host: &mut RelayHost,
        force_rotate: bool,
    ) -> Result<(PathBuf, String)> {
        let (key_path, pubkey_openssh) =
            self.prepare_dedicated_agent_key_in_memory(host, force_rotate)?;
        self.sync_dedicated_key_file(host)?;
        Ok((key_path, pubkey_openssh))
    }

    /// 生成带 `host_id` 短标识的专用密钥路径，防止大小写不敏感文件系统上 `node-A` 与 `node-a` 互相覆盖或误删（修复 [MED-03]）
    pub fn dedicated_key_path_for(&self, host_id: &Uuid, codename: &str) -> PathBuf {
        let safe_name: String = codename
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let id_simple = host_id.simple().to_string();
        let short_id = &id_simple[..8];
        self.agent_keys_dir()
            .join(format!("{}_{}_id_ed25519", safe_name, short_id))
    }

    pub fn remove_dedicated_key_file(&self, host_id: &Uuid, codename: &str) {
        let path = self.dedicated_key_path_for(host_id, codename);
        if path.exists() {
            secure_delete_file(&path);
        }
    }
}

/// 原子创建并写入 `0600` 权限敏感文件，杜绝先以默认 umask 落盘再 chmod 的权限时间窗
pub(crate) fn write_secret_file_0600(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".tmp.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("secret"),
        Uuid::new_v4().simple()
    ));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("创建 0600 临时敏感文件失败: {}", tmp_path.display()))?
    };

    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("创建临时敏感文件失败: {}", tmp_path.display()))?;

    if let Err(err) = file.write_all(content).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("写入临时敏感文件失败: {}", tmp_path.display()));
    }
    drop(file);
    if let Err(err) = set_file_permissions_0600(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("替换敏感文件失败: {}", path.display()));
    }
    Ok(())
}

/// 获取操作系统原生不可伪造的用户账户标识（Unix 取内核 `geteuid`，Windows 取进程 Token SID，修复 [MED-05]）
fn resolve_os_native_user_id() -> String {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        format!("uid:{}", unsafe { geteuid() })
    }
    #[cfg(target_os = "windows")]
    {
        resolve_windows_current_user_sid().unwrap_or_else(|| {
            std::env::var("USERNAME").unwrap_or_else(|_| "agentgate-local-user".to_string())
        })
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "agentgate-local-user".to_string())
    }
}

#[cfg(target_os = "macos")]
fn try_load_os_keychain_master_key() -> Option<[u8; MASTER_KEY_LEN]> {
    let mut output = std::process::Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-s",
            "io.agentgate.desktop.vault",
            "-a",
            "master-key-v1",
            "-w",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        zeroize_slice(&mut output.stdout);
        return None;
    }
    let mut encoded = String::from_utf8_lossy(&output.stdout).trim().to_string();
    zeroize_slice(&mut output.stdout);
    let decoded_res = data_encoding::BASE64.decode(encoded.as_bytes());
    zeroize_string(&mut encoded);
    let mut decoded = decoded_res.ok()?;
    if decoded.len() != MASTER_KEY_LEN {
        zeroize_slice(&mut decoded);
        return None;
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&decoded);
    zeroize_slice(&mut decoded);
    Some(key)
}

#[cfg(target_os = "macos")]
fn try_store_os_keychain_master_key(key: &[u8; MASTER_KEY_LEN]) -> bool {
    use std::process::{Command, Stdio};

    // 使用 `security -i` 通过 stdin 交互管道写入，杜绝将主密钥暴露在进程 argv 命令行参数中
    let mut encoded = data_encoding::BASE64.encode(key);
    let mut cmd_line = format!(
        "add-generic-password -U -s io.agentgate.desktop.vault -a master-key-v1 -w {}\n",
        encoded
    );
    zeroize_string(&mut encoded);

    let spawn_res = Command::new("/usr/bin/security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawn_res else {
        zeroize_string(&mut cmd_line);
        return false;
    };

    let write_ok = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cmd_line.as_bytes()).is_ok() && stdin.flush().is_ok()
    } else {
        false
    };
    zeroize_string(&mut cmd_line);

    if !write_ok {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

#[cfg(target_os = "windows")]
fn try_load_os_keychain_master_key() -> Option<[u8; MASTER_KEY_LEN]> {
    use windows::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };
    use windows::core::PCWSTR;

    let target: Vec<u16> = "io.agentgate.desktop.vault/master-key-v1\0"
        .encode_utf16()
        .collect();
    let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe {
        if CredReadW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, Some(0), &mut pcred).is_err()
            || pcred.is_null()
        {
            return None;
        }
        let cred = &*pcred;
        let mut blob = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
                .to_vec()
        };
        CredFree(pcred as *const _);

        let decoded_res = if blob.len() == MASTER_KEY_LEN {
            Ok(blob.clone())
        } else {
            let mut trimmed = String::from_utf8_lossy(&blob).trim().to_string();
            let res = data_encoding::BASE64.decode(trimmed.as_bytes()).map_err(|_| ());
            zeroize_string(&mut trimmed);
            res
        };
        zeroize_slice(&mut blob);
        let mut decoded = decoded_res.ok()?;
        if decoded.len() != MASTER_KEY_LEN {
            zeroize_slice(&mut decoded);
            return None;
        }
        let mut key = [0u8; MASTER_KEY_LEN];
        key.copy_from_slice(&decoded);
        zeroize_slice(&mut decoded);
        Some(key)
    }
}

#[cfg(target_os = "windows")]
fn try_store_os_keychain_master_key(key: &[u8; MASTER_KEY_LEN]) -> bool {
    use windows::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredWriteW,
    };
    use windows::core::PWSTR;

    let mut target: Vec<u16> = "io.agentgate.desktop.vault/master-key-v1\0"
        .encode_utf16()
        .collect();
    let mut user: Vec<u16> = "master-key-v1\0".encode_utf16().collect();
    let mut encoded = data_encoding::BASE64.encode(key).into_bytes();
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target.as_mut_ptr()),
        CredentialBlobSize: encoded.len() as u32,
        CredentialBlob: encoded.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: PWSTR(user.as_mut_ptr()),
        ..Default::default()
    };
    let ok = unsafe { CredWriteW(&cred, 0).is_ok() };
    zeroize_slice(&mut encoded);
    ok
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn try_load_os_keychain_master_key() -> Option<[u8; MASTER_KEY_LEN]> {
    let mut output = std::process::Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            "io.agentgate.desktop.vault",
            "account",
            "master-key-v1",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        zeroize_slice(&mut output.stdout);
        return None;
    }
    let mut encoded = String::from_utf8_lossy(&output.stdout).trim().to_string();
    zeroize_slice(&mut output.stdout);
    let decoded_res = data_encoding::BASE64.decode(encoded.as_bytes());
    zeroize_string(&mut encoded);
    let mut decoded = decoded_res.ok()?;
    if decoded.len() != MASTER_KEY_LEN {
        zeroize_slice(&mut decoded);
        return None;
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&decoded);
    zeroize_slice(&mut decoded);
    Some(key)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn try_store_os_keychain_master_key(key: &[u8; MASTER_KEY_LEN]) -> bool {
    use std::process::{Command, Stdio};

    let mut encoded = data_encoding::BASE64.encode(key);
    let spawn_res = Command::new("secret-tool")
        .args([
            "store",
            "--label=AgentGate Vault Master Key",
            "service",
            "io.agentgate.desktop.vault",
            "account",
            "master-key-v1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = spawn_res else {
        zeroize_string(&mut encoded);
        return false;
    };
    let write_ok = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(encoded.as_bytes()).is_ok() && stdin.flush().is_ok()
    } else {
        false
    };
    zeroize_string(&mut encoded);
    if !write_ok {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    child.wait().is_ok_and(|s| s.success())
}

/// 尽力覆写清零并删除磁盘敏感文件（用于主密钥迁移至系统钥匙串后清理冗余磁盘信封）
fn secure_delete_file(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.is_file()
        && !meta.file_type().is_symlink()
    {
        let total_len = meta.len().min(1024 * 1024) as usize;
        if total_len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = [0u8; 4096];
            let mut remaining = total_len;
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                if f.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk;
            }
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

#[cfg(unix)]
pub(crate) fn set_file_permissions_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o600);
    fs::set_permissions(path, perms)
        .with_context(|| format!("设置文件 0600 权限失败: {}", path.display()))
}

#[cfg(windows)]
fn resolve_windows_current_user_sid() -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::sync::OnceLock;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    static CACHED_SID: OnceLock<Option<String>> = OnceLock::new();
    CACHED_SID
        .get_or_init(|| {
            // 强制使用 System32 绝对路径调用 whoami.exe 并进程内缓存当前进程令牌 SID（修复 [HIGH-03]）
            let out = std::process::Command::new(windows_system32_exe("whoami.exe"))
                .args(["/user", "/fo", "csv", "/nh"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text.lines().find(|l| !l.trim().is_empty())?;
            let raw_sid = line.rsplit(',').next()?.trim().trim_matches('"').trim();
            if raw_sid.starts_with("S-1-")
                && raw_sid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
            {
                Some(format!("*{}", raw_sid))
            } else {
                None
            }
        })
        .clone()
}

#[cfg(not(unix))]
pub(crate) fn set_file_permissions_0600(_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let Some(principal) = resolve_windows_current_user_sid() else {
            log::warn!(
                "未能解析当前 Windows 用户 SID，为防标准用户自锁已跳过 icacls /inheritance:r ({})",
                _path.display()
            );
            return Ok(());
        };
        let grant_arg = format!("{}:(F)", principal);
        match std::process::Command::new(windows_system32_exe("icacls.exe"))
            .arg(_path)
            .args(["/inheritance:r", "/grant:r", &grant_arg])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if !out.status.success() => {
                log::warn!(
                    "Windows icacls 设置文件 ACL 权限返回非零状态 ({}): {}",
                    out.status,
                    _path.display()
                );
            }
            Err(e) => {
                log::warn!("调用 Windows icacls 设置文件权限失败 ({}): {}", _path.display(), e);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(0o700);
    fs::set_permissions(path, perms)
        .with_context(|| format!("设置目录 0700 权限失败: {}", path.display()))
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let Some(principal) = resolve_windows_current_user_sid() else {
            log::warn!(
                "未能解析当前 Windows 用户 SID，为防标准用户自锁已跳过目录 icacls /inheritance:r ({})",
                _path.display()
            );
            return Ok(());
        };
        let grant_arg = format!("{}:(OI)(CI)(F)", principal);
        match std::process::Command::new(windows_system32_exe("icacls.exe"))
            .arg(_path)
            .args(["/inheritance:r", "/grant:r", &grant_arg])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if !out.status.success() => {
                log::warn!(
                    "Windows icacls 设置目录 ACL 权限返回非零状态 ({}): {}",
                    out.status,
                    _path.display()
                );
            }
            Err(e) => {
                log::warn!("调用 Windows icacls 设置目录权限失败 ({}): {}", _path.display(), e);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AgentAuthMode, ProxyConfig, RealAuthConfig};
    use uuid::Uuid;

    #[test]
    fn test_aes256_gcm_vault_roundtrip_and_tamper_detection() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");

        let mut host = RelayHost {
            id: Uuid::new_v4(),
            codename: "prod-alpha-01".to_string(),
            label: "核心生产库".to_string(),
            group: "Prod/DB".to_string(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 52001,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: "10.96.1.104".to_string(),
            real_port: 2222,
            real_user: "root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "SuperSecretRealPassword!2026".to_string(),
            },
            proxy: ProxyConfig::Socks5 {
                host: "127.0.0.1".to_string(),
                port: 7890,
                username: None,
                password: None,
            },
            agent_auth_mode: AgentAuthMode::DedicatedKey,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: None,
            created_at: "2026-11-10 10:00:00".to_string(),
            updated_at: "2026-11-10 10:00:00".to_string(),
        };

        let (key_path, pubkey) = storage
            .ensure_dedicated_agent_key(&mut host, false)
            .expect("generate dedicated key");
        assert!(key_path.exists());
        assert!(pubkey.starts_with("ssh-ed25519 "));

        storage
            .save_hosts(std::slice::from_ref(&host))
            .expect("save encrypted vault");

        // 确保密文文件中不包含明文真实 IP 和真实密码
        let raw_cipher = fs::read(storage.vault_file_path()).expect("read raw vault");
        let raw_lossy = String::from_utf8_lossy(&raw_cipher);
        assert!(!raw_lossy.contains("10.96.1.104"));
        assert!(!raw_lossy.contains("SuperSecretRealPassword!2026"));

        let loaded = storage.load_hosts().expect("load encrypted vault");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0], host);

        // 篡改密文最后 1 个字节，必须触发认证标签校验失败
        let mut tampered = raw_cipher;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        fs::write(storage.vault_file_path(), tampered).expect("write tampered vault");
        assert!(storage.load_hosts().is_err());
    }

    #[test]
    fn test_dedicated_ed25519_key_generation_rotation_and_cleanup() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");

        let mut host = RelayHost::new_template(0);
        host.codename = "onyx-bastion-09".to_string();

        let (path1, pub1) = storage
            .ensure_dedicated_agent_key(&mut host, false)
            .expect("initial keygen");
        assert!(path1.exists());
        assert!(pub1.starts_with("ssh-ed25519 "));

        // 非强制轮换时应保持同一公钥
        let (path2, pub2) = storage
            .ensure_dedicated_agent_key(&mut host, false)
            .expect("reuse key");
        assert_eq!(path1, path2);
        assert_eq!(pub1, pub2);

        // 强制轮换时必须生成全新 Ed25519 密钥对并覆盖磁盘文件
        let (_, pub3) = storage
            .ensure_dedicated_agent_key(&mut host, true)
            .expect("rotate key");
        assert_ne!(pub1, pub3);

        // 删除主机时同步清理专用密钥文件
        storage.remove_dedicated_key_file(&host.id, &host.codename);
        assert!(!path1.exists());
    }

    #[test]
    fn test_master_key_envelope_encryption_and_legacy_migration() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");

        let host = RelayHost::new_template(0);
        storage
            .save_hosts(std::slice::from_ref(&host))
            .expect("save hosts");

        // 验证落盘的 master.key 采用 AGTMK02\0 信封加密而非裸 32 字节
        let mk_bytes = fs::read(storage.master_key_path()).expect("read master.key");
        assert!(mk_bytes.starts_with(MASTER_KEY_SEAL_MAGIC_V2));
        assert_ne!(mk_bytes.len(), MASTER_KEY_LEN);

        // 模拟旧版 32 字节裸 master.key 升级迁移
        let dir2 = tempfile::tempdir().expect("create tempdir 2");
        let legacy_raw_key = [0x42u8; MASTER_KEY_LEN];
        fs::write(dir2.path().join("master.key"), legacy_raw_key).expect("write legacy key");
        let storage2 = EncryptedStorage::new_in_dir(dir2.path()).expect("init storage2");
        storage2
            .save_hosts(std::slice::from_ref(&host))
            .expect("save with migrated key");
        let upgraded_bytes = fs::read(storage2.master_key_path()).expect("read upgraded key");
        assert!(
            upgraded_bytes.starts_with(MASTER_KEY_SEAL_MAGIC_V2),
            "legacy raw 32-byte master.key should be automatically upgraded to V2 sealed envelope"
        );
        let loaded = storage2.load_hosts().expect("load after migration");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, host.id);
    }

    #[test]
    fn test_concurrent_save_hosts_and_case_collision_key_isolation() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");

        // 1. 验证大小写仅存差异的两个代号拥有独立密钥路径，互不覆盖或误删
        let mut host_upper = RelayHost::new_template(0);
        host_upper.codename = "Node-Collision".to_string();
        let mut host_lower = RelayHost::new_template(1);
        host_lower.codename = "node-collision".to_string();

        let (path_upper, pub_upper) = storage
            .ensure_dedicated_agent_key(&mut host_upper, false)
            .expect("key upper");
        let (path_lower, pub_lower) = storage
            .ensure_dedicated_agent_key(&mut host_lower, false)
            .expect("key lower");
        assert_ne!(path_upper, path_lower);
        assert_ne!(pub_upper, pub_lower);
        storage.remove_dedicated_key_file(&host_upper.id, &host_upper.codename);
        assert!(!path_upper.exists());
        assert!(
            path_lower.exists(),
            "removing upper-case host key must not delete lower-case host key on case-insensitive FS"
        );

        // 2. 验证多线程并发调用 save_hosts 时不会发生临时文件冲突或损坏仓库
        let mut handles = Vec::new();
        for i in 0..8 {
            let st = storage.clone();
            handles.push(std::thread::spawn(move || {
                let mut h = RelayHost::new_template(i);
                h.codename = format!("concurrent-node-{:02}", i);
                st.save_hosts(&[h]).expect("concurrent save_hosts");
            }));
        }
        for h in handles {
            h.join().expect("join thread");
        }
        let final_hosts = storage.load_hosts().expect("load after concurrent writes");
        assert_eq!(final_hosts.len(), 1);
    }

    #[test]
    fn test_transact_hosts_prevents_lost_updates_under_concurrency() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");

        let mut handles = Vec::new();
        for i in 0..8 {
            let st = storage.clone();
            handles.push(std::thread::spawn(move || {
                st.transact_hosts(|hosts| {
                    let mut h = RelayHost::new_template(i);
                    h.codename = format!("tx-node-{:02}", i);
                    hosts.push(h);
                    Ok((true, ()))
                })
                .expect("atomic transact_hosts");
            }));
        }
        for h in handles {
            h.join().expect("join thread");
        }

        let final_hosts = storage.load_hosts().expect("load after concurrent transactions");
        assert_eq!(
            final_hosts.len(),
            8,
            "transact_hosts must serialize read-modify-write without lost updates"
        );
    }

    #[test]
    fn test_missing_master_key_with_existing_vault_fails_closed() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("init storage");
        let host = RelayHost::new_template(0);
        storage
            .save_hosts(std::slice::from_ref(&host))
            .expect("seed vault.enc");
        assert!(storage.vault_file_path().exists());
        assert!(storage.master_key_path().exists());

        // 模拟主密钥丢失且内存中未缓存：新实例加载必须 fail-closed 报错且绝不静默重建新 master.key
        fs::remove_file(storage.master_key_path()).expect("remove master.key");
        let fresh = EncryptedStorage::new_in_dir(dir.path()).expect("reopen storage");
        let err = fresh
            .load_hosts()
            .expect_err("existing vault without master key must fail closed");
        assert!(err.to_string().contains("拒绝重建"));
        assert!(
            !fresh.master_key_path().exists(),
            "must not recreate a replacement master.key when vault.enc already exists"
        );
    }

    #[test]
    fn test_load_import_defaults_reads_and_validates_ui_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        // 无 ui_state.json 时返回默认 127.0.0.1 + EphemeralPassword
        assert_eq!(
            load_import_defaults(dir.path()),
            ("127.0.0.1".to_string(), AgentAuthMode::EphemeralPassword)
        );

        // 合法回环地址 ::1 + DedicatedKey 生效
        fs::write(
            dir.path().join("ui_state.json"),
            r#"{"default_local_bind_host":"::1","default_agent_auth_mode":"dedicated_key"}"#,
        )
        .unwrap();
        assert_eq!(
            load_import_defaults(dir.path()),
            ("::1".to_string(), AgentAuthMode::DedicatedKey)
        );

        // 非回环地址 0.0.0.0 自动安全回退为 127.0.0.1，但合法认证模式保留
        fs::write(
            dir.path().join("ui_state.json"),
            r#"{"default_local_bind_host":"0.0.0.0","default_agent_auth_mode":"dedicated_key"}"#,
        )
        .unwrap();
        assert_eq!(
            load_import_defaults(dir.path()),
            ("127.0.0.1".to_string(), AgentAuthMode::DedicatedKey)
        );
    }

    #[test]
    fn test_secure_delete_file_overwrites_multi_chunk_file_and_ignores_symlink_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let large_secret = dir.path().join("secret_16k.bin");
        fs::write(&large_secret, vec![0xA5u8; 16 * 1024]).unwrap();
        assert!(large_secret.exists());
        secure_delete_file(&large_secret);
        assert!(!large_secret.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let target = dir.path().join("target_keep.txt");
            fs::write(&target, b"keep-me-intact").unwrap();
            let link = dir.path().join("secret_link");
            symlink(&target, &link).unwrap();
            secure_delete_file(&link);
            assert!(!link.exists());
            assert_eq!(fs::read(&target).unwrap(), b"keep-me-intact");
        }
    }

    #[test]
    fn test_concurrent_cold_load_legacy_master_key_upgrade_is_race_free() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let legacy_key = [0x5Au8; MASTER_KEY_LEN];
        write_secret_file_0600(&dir.path().join("master.key"), &legacy_key)
            .expect("seed legacy raw master.key");

        // 使用 legacy 裸密钥先写入一条加密 vault.enc（模拟旧版仓库首次升级）
        let seeder = EncryptedStorage::new_in_dir(dir.path()).expect("seeder");
        let mut h = RelayHost::new_template(0);
        h.codename = "legacy-upgrade-node".to_string();
        seeder.save_hosts(std::slice::from_ref(&h)).expect("save with legacy key");
        // 重新覆盖回 legacy 32 字节裸密钥，模拟冷启动并发迁移窗口
        write_secret_file_0600(&dir.path().join("master.key"), &legacy_key)
            .expect("restore raw master.key");

        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = dir.path().to_path_buf();
            handles.push(std::thread::spawn(move || {
                let fresh = EncryptedStorage::new_in_dir(&p).expect("fresh storage");
                let hosts = fresh.load_hosts().expect("concurrent cold load must succeed");
                assert_eq!(hosts.len(), 1);
                assert_eq!(hosts[0].codename, "legacy-upgrade-node");
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }

        let upgraded = fs::read(dir.path().join("master.key")).expect("read upgraded master.key");
        assert!(
            upgraded.starts_with(MASTER_KEY_SEAL_MAGIC_V2),
            "legacy raw master.key must be atomically upgraded to V2 sealed envelope"
        );
    }

    #[test]
    fn test_v2_envelope_v1_compat_verbatim_strip_and_hmac_host_key_seed() {
        // 1. 验证 Windows `\\?\` verbatim 前缀剥离逻辑（修复 [MED-06]）
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\C:\Program Files\AgentGate\AgentGate.exe"),
            r"C:\Program Files\AgentGate\AgentGate.exe"
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str(r"\\?\UNC\filesrv\share\agent-gate.exe"),
            r"\\filesrv\share\agent-gate.exe"
        );
        assert_eq!(
            strip_windows_verbatim_prefix_str("/Applications/AgentGate.app/Contents/MacOS/agent-gate"),
            "/Applications/AgentGate.app/Contents/MacOS/agent-gate"
        );

        // 2. 验证历史 V1 (`AGTMK01\0`) 信封可无损解封并自动升级为 OS 原生账户绑定的 V2 (`AGTMK02\0`)（修复 [MED-05]）
        let dir_v1 = tempfile::tempdir().expect("tempdir v1");
        let st_v1 = EncryptedStorage::new_in_dir(dir_v1.path()).expect("st_v1");
        let raw_mk = [0x7Bu8; MASTER_KEY_LEN];
        let salt = [0x11u8; KEK_SALT_LEN];
        let nonce_bytes = [0x22u8; NONCE_LEN];
        let kek_bytes = st_v1.derive_envelope_kek_for(
            b"AgentGate::MasterKeyEnvelope::v1::",
            "agentgate-local-user",
            &salt,
        );
        let kek = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &kek_bytes).unwrap());
        let mut ct = raw_mk.to_vec();
        kek.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(MASTER_KEY_SEAL_MAGIC_V1),
            &mut ct,
        )
        .unwrap();
        let mut v1_blob = Vec::new();
        v1_blob.extend_from_slice(MASTER_KEY_SEAL_MAGIC_V1);
        v1_blob.extend_from_slice(&salt);
        v1_blob.extend_from_slice(&nonce_bytes);
        v1_blob.extend_from_slice(&ct);
        write_secret_file_0600(&st_v1.master_key_path(), &v1_blob).unwrap();

        let opened = st_v1.load_or_create_master_key().expect("open legacy v1 envelope");
        assert_eq!(opened, raw_mk);
        let upgraded = fs::read(st_v1.master_key_path()).unwrap();
        assert!(
            upgraded.starts_with(MASTER_KEY_SEAL_MAGIC_V2),
            "V1 envelope should seamlessly upgrade to V2 on disk"
        );

        // 3. 验证本地中转 HostKey 种子基于 256-bit 主密钥 HMAC 派生：同库稳定，跨库不同（修复 [LOW-02]）
        let dir_b = tempfile::tempdir().expect("tempdir b");
        let st_b = EncryptedStorage::new_in_dir(dir_b.path()).expect("st_b");
        let shared_host_id = Uuid::new_v4();
        let seed_a1 = st_v1.derive_local_host_key_seed(&shared_host_id).unwrap();
        let seed_a2 = st_v1.derive_local_host_key_seed(&shared_host_id).unwrap();
        let seed_b = st_b.derive_local_host_key_seed(&shared_host_id).unwrap();
        assert_eq!(seed_a1, seed_a2, "same vault must derive deterministic local host key");
        assert_ne!(seed_a1, seed_b, "different vaults must never derive same host key from host.id alone");
    }

    #[test]
    fn test_resolve_windows_system_exe_from_root_hardening() {
        // 合法盘符根目录应正确拼接绝对路径（修复 [HIGH-03]）
        assert_eq!(
            resolve_windows_system_exe_from_root(Some(r"C:\Windows"), Some("System32"), "icacls.exe"),
            PathBuf::from(r"C:\Windows").join("System32").join("icacls.exe")
        );
        assert_eq!(
            resolve_windows_system_exe_from_root(Some(r"D:\WINNT"), None, "explorer.exe"),
            PathBuf::from(r"D:\WINNT").join("explorer.exe")
        );
        // 恶意相对路径、UNC 路径、路径穿越或空值必须回退至默认 `C:\Windows\System32`
        for poisoned in [
            None,
            Some(""),
            Some("."),
            Some(r"\\evil-host\share"),
            Some(r"C:\Windows\..\Temp"),
        ] {
            assert_eq!(
                resolve_windows_system_exe_from_root(poisoned, Some("System32"), "whoami.exe"),
                PathBuf::from(r"C:\Windows").join("System32").join("whoami.exe"),
                "poisoned SystemRoot {:?} must fall back to C:\\Windows",
                poisoned
            );
        }
    }

    #[test]
    fn test_bounded_regular_file_and_deferred_dedicated_key_sync() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");

        // 1. 验证 [MED-02]：超限文件与符号链接均被 read_bounded_regular_file 拒绝
        let big = dir.path().join("big.dat");
        fs::write(&big, vec![b'x'; 2048]).unwrap();
        assert!(read_bounded_regular_file(&big, 1024, "测试文件").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.path().join("real.txt");
            fs::write(&real, b"hello").unwrap();
            let link = dir.path().join("link.txt");
            symlink(&real, &link).unwrap();
            assert!(read_bounded_regular_file(&link, 1024, "测试文件").is_err());
        }

        // 2. 验证 [MED-04]：事务提交前调用 prepare_dedicated_agent_key_in_memory 绝不提前覆写磁盘 .key 文件
        let mut host = RelayHost::new_template(0);
        host.codename = "tx-key-node".to_string();
        let (key_path, old_pub) = storage.ensure_dedicated_agent_key(&mut host, false).unwrap();
        let old_disk_pem = fs::read_to_string(&key_path).unwrap();

        let mut rotated = host.clone();
        let (_, new_pub) = storage
            .prepare_dedicated_agent_key_in_memory(&mut rotated, true)
            .unwrap();
        assert_ne!(old_pub, new_pub);
        // 模拟事务提交失败未落盘：磁盘旧私钥必须毫发无损
        assert_eq!(
            fs::read_to_string(&key_path).unwrap(),
            old_disk_pem,
            "in-memory key preparation must never overwrite disk .key before vault commit"
        );

        // 模拟事务提交成功后调用 sync_dedicated_key_file：磁盘才更新为新私钥
        storage.sync_dedicated_key_file(&rotated).unwrap();
        assert_eq!(
            fs::read_to_string(&key_path).unwrap(),
            rotated.dedicated_key_openssh_pem.as_deref().unwrap()
        );
    }

    #[test]
    fn test_master_key_fail_closed_on_dangling_symlink_vault_and_platform_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("vault-failclosed");
        fs::create_dir_all(&base).unwrap();

        // 验证跨平台前缀匹配辅助函数
        assert!(path_starts_with_platform(
            Path::new("/tmp/AgentGate/vault/sub"),
            Path::new("/tmp/AgentGate/vault")
        ));
        assert!(!path_starts_with_platform(
            Path::new("/tmp/AgentGate/vault2"),
            Path::new("/tmp/AgentGate/vault")
        ));
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        assert!(path_starts_with_platform(
            Path::new("/tmp/AGENTGATE/Vault/key"),
            Path::new("/tmp/agentgate/vault")
        ));

        // 验证 [HIGH-01]：当 vault.enc 为悬空符号链接（Path::exists() 返回 false）且无 master.key 时，
        // 必须严格 fail-closed 报错，绝不静默生成新 master.key
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let vault_link = base.join("vault.enc");
            symlink(base.join("nonexistent-target.enc"), &vault_link).unwrap();
            assert!(
                !vault_link.exists(),
                "precondition: Path::exists() returns false on dangling symlink"
            );

            let mut storage = EncryptedStorage::new_in_dir(&base).unwrap();
            storage.use_os_keychain = false;
            let host = RelayHost::new_template(0);
            let err = storage
                .save_hosts(&[host])
                .expect_err("dangling vault.enc must fail closed without creating master.key");
            assert!(
                err.to_string().contains("vault.enc"),
                "unexpected error: {}",
                err
            );
            assert!(
                fs::symlink_metadata(base.join("master.key")).is_err(),
                "must never create new master.key when vault.enc metadata exists"
            );
        }
    }
}
