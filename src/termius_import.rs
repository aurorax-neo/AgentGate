//! 原生 Rust Termius 本地离线导入引擎（参考 `y01and3/termius-export` 实现）
//!
//! 无需运行 Termius，不依赖 Python / Node / 调试端口，以严格只读方式完成：
//! 1. 自动定位各平台 Termius 数据目录（含 macOS DMG / App Store 容器、Linux Snap / 标准路径、Windows `%APPDATA%\Termius`）；
//! 2. 原生只读解析 Chromium IndexedDB (LevelDB `.ldb`/`.sst`/`.log` + Snappy + Blink 包装/外部 Blob + V8 Structured Clone)；
//! 3. 从系统凭据库（macOS Keychain / Linux `secret-tool` / Windows `CredReadW`）或本地密钥文件读取 32 字节 `localKey`，并用 Poly1305 实测验证；
//! 4. 原生 XSalsa20-Poly1305 (`NaCl SecretBox`) 解密 `0x04 0x01` 信封字段（严格识别版本头，空明文视为合法结果）；
//! 5. 解析 Termius 实体引用与嵌套分组继承（`host -> group -> parent_group`、`ssh_config`、`ssh_config_identities`、`ssh_identities`、`keys`、`proxies`、`known_hosts`），原子加密写入 AgentGate `vault.enc`。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use data_encoding::BASE64;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::models::{ProxyConfig, RealAuthConfig, RelayHost};
use crate::ssh_config::{
    ImportedHostSummary, normalize_and_dedup_codename, sanitize_import_alias_seed_with_context,
    sanitize_import_display_name, sanitize_import_display_name_with_context,
};
use crate::ssh_relay::{decode_upstream_private_key, normalize_private_key_pem};
use crate::storage::EncryptedStorage;

/// Termius 字段级加密信封固定版本头：`base64(0x04 0x01 | nonce[24] | XSalsa20-Poly1305(mac[16] || ct))`
pub const TERMIUS_ENVELOPE_HEADER: [u8; 2] = [0x04, 0x01];
const NONCE_SIZE: usize = 24;
const MAC_SIZE: usize = 16;
const MIN_CIPHERTEXT_LEN: usize = TERMIUS_ENVELOPE_HEADER.len() + NONCE_SIZE + MAC_SIZE;
const MAX_PLAUSIBLE_ENVELOPE_LEN: usize = MIN_CIPHERTEXT_LEN + 8192;
const LOCAL_KEY_BYTES: usize = 32;
const MAX_SNAPPY_UNCOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_LEVELDB_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_LOCAL_KEY_FILE_BYTES: u64 = 4096;
const MAX_LEVELDB_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_LEVELDB_TOTAL_RECORDS: usize = 200_000;
const MAX_LEVELDB_TOTAL_RECORD_BYTES: usize = 512 * 1024 * 1024;
const MAX_IDB_KEY_DEPTH: usize = 16;
const MAX_IDB_ARRAY_KEY_ITEMS: usize = 4096;
const MAX_V8_DEPTH: usize = 64;

/// 依次尝试的系统凭据库服务名（与 `y01and3/termius-export` 保持一致）
pub const CANDIDATE_KEYRING_SERVICES: &[&str] = &[
    "termius-app",
    "Termius",
    "Termius (MAS)",
    "termius",
    "com.termius-dmg.mac",
];

const KEYRING_ACCOUNT: &str = "localKey";

/// 与迁移相关的 Termius IndexedDB 数据库表
const WANTED_DATABASES: &[&str] = &[
    "hosts",
    "keys",
    "ssh_identities",
    "ssh_configs",
    "proxies",
    "groups",
    "tags",
    "tag_hosts",
    "pf_rules",
    "known_hosts",
    "ssh_config_identities",
    "ssh_config_identities_shared",
];

/// Termius 导入报告（全量去重、以 Termius 为准同步）
#[derive(Debug, Clone, Default)]
pub struct TermiusImportReport {
    pub leveldb_path: PathBuf,
    pub key_source: String,
    pub raw_host_rows: usize,
    pub deduped_hosts: usize,
    pub decrypted_fields: usize,
    pub decode_errors: usize,
    pub imported: Vec<ImportedHostSummary>,
    pub updated: Vec<ImportedHostSummary>,
    pub deduped_removed: usize,
    pub pruned_removed: usize,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
    pub dry_run: bool,
}

/// 格式化导入报告（绝不包含任何真实远端地址、密码、私钥或 `localKey`）
pub fn format_termius_import_report(report: &TermiusImportReport) -> String {
    let mut lines = Vec::new();
    let mode = if report.dry_run { "预演 (dry-run)" } else { "已以 Termius 为准同步" };
    lines.push(format!(
        "Termius 本地离线同步完成 [{}]：新增 {} 台，覆盖更新 {} 台，去重合并 {} 台，清理已删 {} 台，跳过 {} 项，提示 {} 条（原始记录 {} -> 去重 {} 台，解密 {} 字段）",
        mode,
        report.imported.len(),
        report.updated.len(),
        report.deduped_removed,
        report.pruned_removed,
        report.skipped.len(),
        report.warnings.len(),
        report.raw_host_rows,
        report.deduped_hosts,
        report.decrypted_fields
    ));
    lines.push(format!("  来源目录: {}", redact_home_prefix(&report.leveldb_path)));
    lines.push(format!("  密钥来源: {}", report.key_source));
    for item in &report.imported {
        lines.push(format!(
            "  + 新增 [{}] (原名: {}) | 上游认证: {} | 代理: {}",
            item.codename, item.original_alias, item.auth_label, item.proxy_badge
        ));
    }
    for item in &report.updated {
        lines.push(format!(
            "  ~ 更新 [{}] (原名: {}) | 上游认证: {} | 代理: {}",
            item.codename, item.original_alias, item.auth_label, item.proxy_badge
        ));
    }
    for skip in &report.skipped {
        lines.push(format!("  - 跳过: {}", skip));
    }
    for warn in &report.warnings {
        lines.push(format!("  ! 提示: {}", warn));
    }
    lines.join("\n")
}

// ============================================================================
// 1. 平台数据目录定位（参考 termius-export/datadir.py + source.py）
// ============================================================================

/// 折叠用户主目录前缀为 `~`，避免 CLI 报告暴露本机系统用户名（修复 [MED-02]）
pub(crate) fn redact_home_prefix(path: &Path) -> String {
    if let Some(home) = dirs::home_dir() {
        if let Ok(rel) = path.strip_prefix(&home) {
            return if rel.as_os_str().is_empty() {
                "~".to_string()
            } else {
                format!("~{}{}", std::path::MAIN_SEPARATOR, rel.display())
            };
        }
        if let Ok(home_canon) = fs::canonicalize(&home)
            && let Ok(path_canon) = fs::canonicalize(path)
            && let Ok(rel) = path_canon.strip_prefix(&home_canon)
        {
            return if rel.as_os_str().is_empty() {
                "~".to_string()
            } else {
                format!("~{}{}", std::path::MAIN_SEPARATOR, rel.display())
            };
        }
    }
    path.display().to_string()
}

fn expand_tilde(path: &str) -> Option<PathBuf> {
    if let Some(rest) = path.strip_prefix("~/") {
        let home = dirs::home_dir()?;
        return Some(home.join(rest));
    }
    Some(PathBuf::from(path))
}

/// 自动探测本机 Termius 数据目录（按 Linux Snap -> Linux 标准 -> macOS DMG -> Windows -> macOS App Store 顺序）
pub fn default_termius_data_dir() -> Option<PathBuf> {
    let mut literal_candidates: Vec<PathBuf> = Vec::new();
    for raw in [
        "~/snap/termius-app/current/.config/Termius",
        "~/.config/Termius",
        "~/Library/Application Support/Termius",
        "~/AppData/Roaming/Termius",
    ] {
        if let Some(p) = expand_tilde(raw) {
            literal_candidates.push(p);
        }
    }
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        literal_candidates.push(PathBuf::from(appdata).join("Termius"));
    }

    for candidate in literal_candidates {
        if candidate.is_dir() && locate_termius_leveldb(&candidate).is_ok() {
            return Some(candidate);
        }
    }

    // macOS App Store 沙盒容器兜底（匹配 ~/Library/Containers/*ermius*/Data/Library/Application Support/Termius）
    if let Some(home) = dirs::home_dir() {
        let containers = home.join("Library").join("Containers");
        if let Ok(entries) = fs::read_dir(&containers) {
            let mut matched: Vec<PathBuf> = entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.to_ascii_lowercase().contains("ermius") {
                        let p = entry
                            .path()
                            .join("Data")
                            .join("Library")
                            .join("Application Support")
                            .join("Termius");
                        if p.is_dir() && locate_termius_leveldb(&p).is_ok() {
                            return Some(p);
                        }
                    }
                    None
                })
                .collect();
            matched.sort();
            if let Some(first) = matched.into_iter().next() {
                return Some(first);
            }
        }
    }

    None
}

/// 从用户给定的 Termius 数据目录、IndexedDB 目录或直接的 LevelDB 目录定位 `file__0.indexeddb.leveldb`
pub fn locate_termius_leveldb(path: &Path) -> Result<PathBuf> {
    let expanded = if let Some(s) = path.to_str() {
        expand_tilde(s).unwrap_or_else(|| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let candidates = [
        expanded.clone(),
        expanded.join("file__0.indexeddb.leveldb"),
        expanded.join("IndexedDB").join("file__0.indexeddb.leveldb"),
        expanded
            .join(".config")
            .join("Termius")
            .join("IndexedDB")
            .join("file__0.indexeddb.leveldb"),
    ];
    for c in &candidates {
        if c.join("CURRENT").is_file() {
            return Ok(c.clone());
        }
    }
    Err(anyhow!(
        "在 {} 下未找到 Termius IndexedDB (file__0.indexeddb.leveldb/CURRENT)。\n\
         请确认本机已安装并登录过 Termius，或手动指定备份目录：\n\
         - macOS (DMG): ~/Library/Application Support/Termius\n\
         - macOS (MAS): ~/Library/Containers/com.termius.mac/Data/Library/Application Support/Termius\n\
         - Linux (Snap): ~/snap/termius-app/current/.config/Termius\n\
         - Windows: %APPDATA%\\Termius",
        redact_home_prefix(&expanded)
    ))
}

fn sibling_blob_dir(leveldb_dir: &Path) -> Option<PathBuf> {
    let name = leveldb_dir.file_name()?.to_str()?;
    let stem = name.strip_suffix(".leveldb")?;
    let blob_dir = leveldb_dir.parent()?.join(format!("{}.blob", stem));
    blob_dir.is_dir().then_some(blob_dir)
}

// ============================================================================
// 2. 纯 Rust NaCl SecretBox (XSalsa20-Poly1305) & Termius 0x0401 信封解密
// ============================================================================

const SALSA20_SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline]
fn quarter_round(a: &mut u32, b: &mut u32, c: &mut u32, d: &mut u32) {
    *b ^= a.wrapping_add(*d).rotate_left(7);
    *c ^= b.wrapping_add(*a).rotate_left(9);
    *d ^= c.wrapping_add(*b).rotate_left(13);
    *a ^= d.wrapping_add(*c).rotate_left(18);
}

fn salsa20_rounds(x: &mut [u32; 16]) {
    for _ in 0..10 {
        // 列轮
        let (mut x0, mut x4, mut x8, mut x12) = (x[0], x[4], x[8], x[12]);
        quarter_round(&mut x0, &mut x4, &mut x8, &mut x12);
        (x[0], x[4], x[8], x[12]) = (x0, x4, x8, x12);

        let (mut x5, mut x9, mut x13, mut x1) = (x[5], x[9], x[13], x[1]);
        quarter_round(&mut x5, &mut x9, &mut x13, &mut x1);
        (x[5], x[9], x[13], x[1]) = (x5, x9, x13, x1);

        let (mut x10, mut x14, mut x2, mut x6) = (x[10], x[14], x[2], x[6]);
        quarter_round(&mut x10, &mut x14, &mut x2, &mut x6);
        (x[10], x[14], x[2], x[6]) = (x10, x14, x2, x6);

        let (mut x15, mut x3, mut x7, mut x11) = (x[15], x[3], x[7], x[11]);
        quarter_round(&mut x15, &mut x3, &mut x7, &mut x11);
        (x[15], x[3], x[7], x[11]) = (x15, x3, x7, x11);

        // 行轮
        let (mut y0, mut y1, mut y2, mut y3) = (x[0], x[1], x[2], x[3]);
        quarter_round(&mut y0, &mut y1, &mut y2, &mut y3);
        (x[0], x[1], x[2], x[3]) = (y0, y1, y2, y3);

        let (mut y5, mut y6, mut y7, mut y4) = (x[5], x[6], x[7], x[4]);
        quarter_round(&mut y5, &mut y6, &mut y7, &mut y4);
        (x[5], x[6], x[7], x[4]) = (y5, y6, y7, y4);

        let (mut y10, mut y11, mut y8, mut y9) = (x[10], x[11], x[8], x[9]);
        quarter_round(&mut y10, &mut y11, &mut y8, &mut y9);
        (x[10], x[11], x[8], x[9]) = (y10, y11, y8, y9);

        let (mut y15, mut y12, mut y13, mut y14) = (x[15], x[12], x[13], x[14]);
        quarter_round(&mut y15, &mut y12, &mut y13, &mut y14);
        (x[15], x[12], x[13], x[14]) = (y15, y12, y13, y14);
    }
}

#[inline]
fn le_u32(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

fn hsalsa20(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    let mut s = [
        SALSA20_SIGMA[0],
        le_u32(&key[0..4]),
        le_u32(&key[4..8]),
        le_u32(&key[8..12]),
        le_u32(&key[12..16]),
        SALSA20_SIGMA[1],
        le_u32(&nonce16[0..4]),
        le_u32(&nonce16[4..8]),
        le_u32(&nonce16[8..12]),
        le_u32(&nonce16[12..16]),
        SALSA20_SIGMA[2],
        le_u32(&key[16..20]),
        le_u32(&key[20..24]),
        le_u32(&key[24..28]),
        le_u32(&key[28..32]),
        SALSA20_SIGMA[3],
    ];
    salsa20_rounds(&mut s);
    let words = [s[0], s[5], s[10], s[15], s[6], s[7], s[8], s[9]];
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn salsa20_block(subkey: &[u8; 32], nonce8: &[u8; 8], counter: u64) -> [u8; 64] {
    let init = [
        SALSA20_SIGMA[0],
        le_u32(&subkey[0..4]),
        le_u32(&subkey[4..8]),
        le_u32(&subkey[8..12]),
        le_u32(&subkey[12..16]),
        SALSA20_SIGMA[1],
        le_u32(&nonce8[0..4]),
        le_u32(&nonce8[4..8]),
        counter as u32,
        (counter >> 32) as u32,
        SALSA20_SIGMA[2],
        le_u32(&subkey[16..20]),
        le_u32(&subkey[20..24]),
        le_u32(&subkey[24..28]),
        le_u32(&subkey[28..32]),
        SALSA20_SIGMA[3],
    ];
    let mut x = init;
    salsa20_rounds(&mut x);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let t0 = le_u32(&key[0..4]);
    let t1 = le_u32(&key[4..8]);
    let t2 = le_u32(&key[8..12]);
    let t3 = le_u32(&key[12..16]);

    let r0 = (t0 & 0x03ff_ffff) as u64;
    let r1 = (((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03) as u64;
    let r2 = (((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff) as u64;
    let r3 = (((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff) as u64;
    let r4 = ((t3 >> 8) & 0x000f_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let (mut h0, mut h1, mut h2, mut h3, mut h4) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for chunk in msg.chunks(16) {
        let (block, hibit) = if chunk.len() == 16 {
            let mut b = [0u8; 16];
            b.copy_from_slice(chunk);
            (b, 1u64 << 24)
        } else {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            b[chunk.len()] = 1;
            (b, 0u64)
        };

        let b0 = le_u32(&block[0..4]) as u64;
        let b1 = le_u32(&block[4..8]) as u64;
        let b2 = le_u32(&block[8..12]) as u64;
        let b3 = le_u32(&block[12..16]) as u64;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | hibit;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // 最终进位归约到 [0, 2^130 - 5)
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    // 恒定时间计算 h - (2^130 - 5)
    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    // 若 g4 的符号位为 0（未借位），选择 g；否则保留 h
    let mask = (g4 >> 63).wrapping_sub(1);
    let inv_mask = !mask;
    h0 = (h0 & inv_mask) | (g0 & mask);
    h1 = (h1 & inv_mask) | (g1 & mask);
    h2 = (h2 & inv_mask) | (g2 & mask);
    h3 = (h3 & inv_mask) | (g3 & mask);
    h4 = (h4 & inv_mask) | (g4 & mask);

    let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
    let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
    let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
    let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

    let mut acc = f0 + (le_u32(&key[16..20]) as u64);
    let w0 = acc as u32;
    acc = f1 + (le_u32(&key[20..24]) as u64) + (acc >> 32);
    let w1 = acc as u32;
    acc = f2 + (le_u32(&key[24..28]) as u64) + (acc >> 32);
    let w2 = acc as u32;
    acc = f3 + (le_u32(&key[28..32]) as u64) + (acc >> 32);
    let w3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&w0.to_le_bytes());
    tag[4..8].copy_from_slice(&w1.to_le_bytes());
    tag[8..12].copy_from_slice(&w2.to_le_bytes());
    tag[12..16].copy_from_slice(&w3.to_le_bytes());
    tag
}

/// NaCl `crypto_secretbox_xsalsa20poly1305` 解密（输入 `box_bytes = mac[16] || ciphertext`）
pub(crate) fn secretbox_open(key: &[u8; 32], nonce: &[u8; 24], box_bytes: &[u8]) -> Result<Vec<u8>> {
    if box_bytes.len() < MAC_SIZE {
        return Err(anyhow!("密文长度不足 16 字节 MAC"));
    }
    let mac = &box_bytes[..MAC_SIZE];
    let ciphertext = &box_bytes[MAC_SIZE..];

    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut n8 = [0u8; 8];
    n8.copy_from_slice(&nonce[16..24]);

    let mut subkey = hsalsa20(key, &n16);
    let mut block0 = salsa20_block(&subkey, &n8, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let expected_mac = poly1305_mac(&poly_key, ciphertext);
    crate::storage::zeroize_slice(&mut poly_key);
    if expected_mac.ct_eq(mac).unwrap_u8() != 1 {
        crate::storage::zeroize_slice(&mut subkey);
        crate::storage::zeroize_slice(&mut block0);
        crate::storage::zeroize_slice(&mut n16);
        crate::storage::zeroize_slice(&mut n8);
        return Err(anyhow!("Poly1305 MAC 校验失败，localKey 可能与当前 Termius 数据目录不匹配"));
    }

    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let first_len = ciphertext.len().min(32);
    for i in 0..first_len {
        plaintext.push(ciphertext[i] ^ block0[32 + i]);
    }
    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < ciphertext.len() {
        let mut block = salsa20_block(&subkey, &n8, counter);
        let take = (ciphertext.len() - offset).min(64);
        for i in 0..take {
            plaintext.push(ciphertext[offset + i] ^ block[i]);
        }
        crate::storage::zeroize_slice(&mut block);
        offset += take;
        counter += 1;
    }
    crate::storage::zeroize_slice(&mut subkey);
    crate::storage::zeroize_slice(&mut block0);
    crate::storage::zeroize_slice(&mut n16);
    crate::storage::zeroize_slice(&mut n8);
    Ok(plaintext)
}

#[cfg(test)]
fn secretbox_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let mut n8 = [0u8; 8];
    n8.copy_from_slice(&nonce[16..24]);

    let subkey = hsalsa20(key, &n16);
    let block0 = salsa20_block(&subkey, &n8, 0);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let first_len = plaintext.len().min(32);
    for i in 0..first_len {
        ciphertext.push(plaintext[i] ^ block0[32 + i]);
    }
    let mut offset = first_len;
    let mut counter = 1u64;
    while offset < plaintext.len() {
        let block = salsa20_block(&subkey, &n8, counter);
        let take = (plaintext.len() - offset).min(64);
        for i in 0..take {
            ciphertext.push(plaintext[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }
    let mac = poly1305_mac(&poly_key, &ciphertext);
    let mut out = Vec::with_capacity(MAC_SIZE + ciphertext.len());
    out.extend_from_slice(&mac);
    out.extend_from_slice(&ciphertext);
    out
}

#[cfg(test)]
fn seal_termius_field(key: &[u8; 32], nonce: &[u8; 24], plaintext: &str) -> String {
    let sealed = secretbox_seal(key, nonce, plaintext.as_bytes());
    let mut raw = Vec::with_capacity(TERMIUS_ENVELOPE_HEADER.len() + NONCE_SIZE + sealed.len());
    raw.extend_from_slice(&TERMIUS_ENVELOPE_HEADER);
    raw.extend_from_slice(nonce);
    raw.extend_from_slice(&sealed);
    BASE64.encode(&raw)
}

/// 判断字符串长度与 Base64 编码是否具备信封形态（与 `termius-export/envelope.py::decode_candidate` 保持一致）
fn decode_envelope_candidate(value: &str) -> Option<Vec<u8>> {
    if value.len() < 24 || !value.len().is_multiple_of(4) {
        return None;
    }
    let raw = BASE64.decode(value.as_bytes()).ok()?;
    if raw.len() >= MIN_CIPHERTEXT_LEN {
        Some(raw)
    } else {
        None
    }
}

pub(crate) fn is_termius_envelope(value: &str) -> bool {
    decode_envelope_candidate(value)
        .is_some_and(|raw| raw.starts_with(&TERMIUS_ENVELOPE_HEADER))
}

fn parse_local_key_b64(value: &str) -> Result<[u8; 32]> {
    let mut raw = BASE64
        .decode(value.trim().as_bytes())
        .map_err(|_| anyhow!("localKey 不是有效的 Base64 编码"))?;
    if raw.len() != LOCAL_KEY_BYTES {
        let len = raw.len();
        crate::storage::zeroize_slice(&mut raw);
        return Err(anyhow!(
            "localKey 解码后必须为 {} 字节，实际为 {} 字节",
            LOCAL_KEY_BYTES,
            len
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    crate::storage::zeroize_slice(&mut raw);
    Ok(out)
}

#[derive(Debug, Default)]
struct TermiusDecryptor {
    key: [u8; 32],
    strict: bool,
    decrypted_count: usize,
    plain_count: usize,
}

impl Drop for TermiusDecryptor {
    fn drop(&mut self) {
        crate::storage::zeroize_slice(&mut self.key);
    }
}

impl TermiusDecryptor {
    fn from_base64(value: &str, strict: bool) -> Result<Self> {
        Ok(Self {
            key: parse_local_key_b64(value)?,
            strict,
            decrypted_count: 0,
            plain_count: 0,
        })
    }

    fn decrypt_str(&mut self, value: &str) -> Result<String> {
        let Some(raw) = decode_envelope_candidate(value) else {
            self.plain_count += 1;
            return Ok(value.to_string());
        };
        if !raw.starts_with(&TERMIUS_ENVELOPE_HEADER) {
            if self.strict && (MIN_CIPHERTEXT_LEN..=MAX_PLAUSIBLE_ENVELOPE_LEN).contains(&raw.len())
            {
                return Err(anyhow!(
                    "检测到未知 Termius 密文版本头 0x{:02x}{:02x}（仅支持 0x0401），已中止以防错误导入",
                    raw[0],
                    raw[1]
                ));
            }
            self.plain_count += 1;
            return Ok(value.to_string());
        }

        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(&raw[TERMIUS_ENVELOPE_HEADER.len()..TERMIUS_ENVELOPE_HEADER.len() + NONCE_SIZE]);
        let body = &raw[TERMIUS_ENVELOPE_HEADER.len() + NONCE_SIZE..];
        let mut pt = secretbox_open(&self.key, &nonce, body)?;
        self.decrypted_count += 1;
        // 空字符串也是合法解密结果（例如未命名主机的 label），绝不能当作失败
        let out = String::from_utf8_lossy(&pt).into_owned();
        crate::storage::zeroize_slice(&mut pt);
        Ok(out)
    }

    fn walk_val(&mut self, val: V8Val) -> Result<V8Val> {
        match val {
            V8Val::String(s) => Ok(V8Val::String(self.decrypt_str(&s)?)),
            V8Val::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(self.walk_val(item)?);
                }
                Ok(V8Val::Array(out))
            }
            V8Val::Object(map) => {
                let mut out = HashMap::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k, self.walk_val(v)?);
                }
                Ok(V8Val::Object(out))
            }
            other => Ok(other),
        }
    }
}

fn first_ciphertext_in_val(val: &V8Val) -> Option<String> {
    match val {
        V8Val::String(s) => is_termius_envelope(s).then(|| s.clone()),
        V8Val::Array(arr) => arr.iter().find_map(first_ciphertext_in_val),
        V8Val::Object(map) => map.values().find_map(first_ciphertext_in_val),
        _ => None,
    }
}

fn first_ciphertext_in_tables(tables: &HashMap<String, Vec<HashMap<String, V8Val>>>) -> Option<String> {
    for rows in tables.values() {
        for row in rows {
            for v in row.values() {
                if let Some(ct) = first_ciphertext_in_val(v) {
                    return Some(ct);
                }
            }
        }
    }
    None
}

// ============================================================================
// 3. 纯 Rust Snappy 解压器（用于 LevelDB 块与 Blink 0xFF 0x11 0x02 压缩值）
// ============================================================================

fn read_varint_u64(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    for shift in (0..64).step_by(7) {
        if *pos >= data.len() {
            return Err(anyhow!("varint 意外截断"));
        }
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
    }
    Err(anyhow!("varint 超过 64 位上限"))
}

pub(crate) fn snappy_decompress(input: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let uncompressed_len = read_varint_u64(input, &mut pos)? as usize;
    if uncompressed_len > MAX_SNAPPY_UNCOMPRESSED {
        return Err(anyhow!(
            "Snappy 解压长度异常 ({} bytes)，拒绝分配",
            uncompressed_len
        ));
    }
    let mut out = Vec::with_capacity(uncompressed_len.min(1024 * 1024));

    while pos < input.len() {
        let tag = input[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal
                let len_code = (tag >> 2) as usize;
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra_bytes = len_code - 59;
                    if pos + extra_bytes > input.len() {
                        return Err(anyhow!("Snappy literal 长度字段越界"));
                    }
                    let mut n = 0usize;
                    for i in 0..extra_bytes {
                        n |= (input[pos + i] as usize) << (i * 8);
                    }
                    pos += extra_bytes;
                    n + 1
                };
                if pos + lit_len > input.len() {
                    return Err(anyhow!("Snappy literal 数据越界"));
                }
                if out.len() + lit_len > uncompressed_len {
                    return Err(anyhow!("Snappy literal 超出声明解压长度"));
                }
                out.extend_from_slice(&input[pos..pos + lit_len]);
                pos += lit_len;
            }
            1 => {
                // Copy with 1-byte offset
                if pos >= input.len() {
                    return Err(anyhow!("Snappy copy-1 越界"));
                }
                let len = (((tag >> 2) & 0x07) as usize) + 4;
                let offset = (((tag >> 5) as usize) << 8) | (input[pos] as usize);
                pos += 1;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
            2 => {
                // Copy with 2-byte LE offset
                if pos + 2 > input.len() {
                    return Err(anyhow!("Snappy copy-2 越界"));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([input[pos], input[pos + 1]]) as usize;
                pos += 2;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
            3 => {
                // Copy with 4-byte LE offset
                if pos + 4 > input.len() {
                    return Err(anyhow!("Snappy copy-4 越界"));
                }
                let len = ((tag >> 2) as usize) + 1;
                let offset =
                    u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                        as usize;
                pos += 4;
                snappy_copy(&mut out, offset, len, uncompressed_len)?;
            }
            _ => unreachable!(),
        }
    }

    if out.len() != uncompressed_len {
        return Err(anyhow!(
            "Snappy 解压长度不匹配（预期 {}, 实际 {}）",
            uncompressed_len,
            out.len()
        ));
    }
    Ok(out)
}

#[inline]
fn snappy_copy(out: &mut Vec<u8>, offset: usize, len: usize, max_len: usize) -> Result<()> {
    if offset == 0 || offset > out.len() {
        return Err(anyhow!("Snappy copy 偏移非法 (offset={}, out={})", offset, out.len()));
    }
    if out.len().checked_add(len).is_none_or(|end| end > max_len) {
        return Err(anyhow!("Snappy copy 超出声明解压长度"));
    }
    if offset >= len {
        let start = out.len() - offset;
        out.extend_from_within(start..start + len);
    } else {
        for _ in 0..len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(())
}

// ============================================================================
// 4. 纯 Rust 只读 LevelDB 读取器（`.ldb`/`.sst`/`.log`，不获取 LOCK 文件）
// ============================================================================

const LDB_FOOTER_SIZE: usize = 48;
const LDB_TRAILER_SIZE: usize = 5;
const LDB_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const LOG_BLOCK_SIZE: usize = 32768;
const LOG_HEADER_SIZE: usize = 7;

#[derive(Debug, Clone)]
struct LdbRecord {
    user_key: Vec<u8>,
    value: Vec<u8>,
    seq: u64,
    is_live: bool,
}

fn parse_ldb_block(raw: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    if raw.len() < 4 {
        return Err(anyhow!("LevelDB block 长度不足"));
    }
    let restart_count = u32::from_le_bytes([
        raw[raw.len() - 4],
        raw[raw.len() - 3],
        raw[raw.len() - 2],
        raw[raw.len() - 1],
    ]) as usize;
    let footer_bytes = restart_count
        .checked_add(1)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| anyhow!("LevelDB block restart 计数溢出"))?;
    if footer_bytes > raw.len() {
        return Err(anyhow!("LevelDB block restart 数组越界"));
    }
    let limit = raw.len() - footer_bytes;
    let mut pos = 0usize;
    let mut key = Vec::<u8>::new();
    let mut out = Vec::new();

    while pos < limit {
        let shared = usize::try_from(read_varint_u64(raw, &mut pos)?)
            .map_err(|_| anyhow!("LevelDB block shared 长度溢出"))?;
        let non_shared = usize::try_from(read_varint_u64(raw, &mut pos)?)
            .map_err(|_| anyhow!("LevelDB block non_shared 长度溢出"))?;
        let val_len = usize::try_from(read_varint_u64(raw, &mut pos)?)
            .map_err(|_| anyhow!("LevelDB block val_len 长度溢出"))?;
        let key_end = pos
            .checked_add(non_shared)
            .ok_or_else(|| anyhow!("LevelDB block 条目越界"))?;
        let val_end = key_end
            .checked_add(val_len)
            .ok_or_else(|| anyhow!("LevelDB block 条目越界"))?;
        if shared > key.len() || val_end > limit {
            return Err(anyhow!("LevelDB block 条目越界"));
        }
        key.truncate(shared);
        key.extend_from_slice(&raw[pos..key_end]);
        pos = key_end;
        let val = raw[pos..val_end].to_vec();
        pos = val_end;
        out.push((key.clone(), val));
    }
    Ok(out)
}

fn read_ldb_block_at(file_bytes: &[u8], offset: u64, length: u64) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let off = usize::try_from(offset).map_err(|_| anyhow!("block 偏移溢出"))?;
    let len = usize::try_from(length).map_err(|_| anyhow!("block 长度溢出"))?;
    let end = off
        .checked_add(len)
        .and_then(|x| x.checked_add(LDB_TRAILER_SIZE))
        .ok_or_else(|| anyhow!("block 范围溢出"))?;
    if end > file_bytes.len() {
        return Err(anyhow!("block 超出 .ldb 文件长度"));
    }
    let block_data = &file_bytes[off..off + len];
    let comp_type = file_bytes[off + len];
    match comp_type {
        0 => parse_ldb_block(block_data),
        1 => {
            let decompressed = snappy_decompress(block_data)?;
            parse_ldb_block(&decompressed)
        }
        other => Err(anyhow!("不支持的 LevelDB 块压缩类型: {}", other)),
    }
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64, kind_label: &str) -> Result<Vec<u8>> {
    crate::storage::read_bounded_regular_file(path, max_bytes, kind_label)
}

fn read_bounded_leveldb_file(path: &Path, kind_label: &str) -> Result<Vec<u8>> {
    read_bounded_regular_file(path, MAX_LEVELDB_FILE_BYTES, kind_label)
}

fn read_ldb_file(path: &Path) -> Result<Vec<LdbRecord>> {
    let bytes = read_bounded_leveldb_file(path, "LevelDB 表文件")?;
    if bytes.len() < LDB_FOOTER_SIZE {
        return Ok(Vec::new());
    }
    let footer = &bytes[bytes.len() - LDB_FOOTER_SIZE..];
    let magic = u64::from_le_bytes([
        footer[40], footer[41], footer[42], footer[43], footer[44], footer[45], footer[46],
        footer[47],
    ]);
    if magic != LDB_MAGIC {
        return Err(anyhow!("LevelDB 表文件魔数不匹配: {}", path.display()));
    }
    let mut fpos = 0usize;
    let _meta_off = read_varint_u64(footer, &mut fpos)?;
    let _meta_len = read_varint_u64(footer, &mut fpos)?;
    let index_off = read_varint_u64(footer, &mut fpos)?;
    let index_len = read_varint_u64(footer, &mut fpos)?;

    let index_entries = read_ldb_block_at(&bytes, index_off, index_len)?;
    let mut records = Vec::new();
    for (_key, handle_bytes) in index_entries {
        let mut hpos = 0usize;
        let Ok(block_off) = read_varint_u64(&handle_bytes, &mut hpos) else {
            continue;
        };
        let Ok(block_len) = read_varint_u64(&handle_bytes, &mut hpos) else {
            continue;
        };
        let Ok(entries) = read_ldb_block_at(&bytes, block_off, block_len) else {
            continue;
        };
        for (raw_key, value) in entries {
            if raw_key.len() < 8 {
                continue;
            }
            let trailer = &raw_key[raw_key.len() - 8..];
            let tag = u64::from_le_bytes([
                trailer[0], trailer[1], trailer[2], trailer[3], trailer[4], trailer[5], trailer[6],
                trailer[7],
            ]);
            let value_type = (tag & 0xff) as u8;
            let seq = tag >> 8;
            let user_key = raw_key[..raw_key.len() - 8].to_vec();
            records.push(LdbRecord {
                user_key,
                value,
                seq,
                is_live: value_type != 0,
            });
        }
    }
    Ok(records)
}

fn read_log_batches(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut batches = Vec::new();
    let mut in_record = false;
    let mut fragments = Vec::<u8>::new();

    for block in bytes.chunks(LOG_BLOCK_SIZE) {
        let mut pos = 0usize;
        while block.len().saturating_sub(pos) >= LOG_HEADER_SIZE {
            let len = u16::from_le_bytes([block[pos + 4], block[pos + 5]]) as usize;
            let rec_type = block[pos + 6];
            let data_start = pos + LOG_HEADER_SIZE;
            if data_start + len > block.len() {
                in_record = false;
                fragments.clear();
                break;
            }
            if rec_type == 0 && len == 0 {
                in_record = false;
                fragments.clear();
                break;
            }
            let payload = &block[data_start..data_start + len];
            pos = data_start + len;
            match rec_type {
                1 => {
                    // Full
                    in_record = false;
                    fragments.clear();
                    batches.push(payload.to_vec());
                }
                2 => {
                    // First
                    in_record = true;
                    fragments.clear();
                    fragments.extend_from_slice(payload);
                }
                3 => {
                    // Middle
                    if in_record {
                        fragments.extend_from_slice(payload);
                    }
                }
                4 => {
                    // Last
                    if in_record {
                        fragments.extend_from_slice(payload);
                        batches.push(std::mem::take(&mut fragments));
                        in_record = false;
                    }
                }
                _ => {
                    in_record = false;
                    fragments.clear();
                }
            }
        }
    }
    batches
}

fn read_log_file(path: &Path) -> Result<Vec<LdbRecord>> {
    let bytes = read_bounded_leveldb_file(path, "LevelDB 日志文件")?;
    let mut records = Vec::new();
    for batch in read_log_batches(&bytes) {
        if batch.len() < 12 {
            continue;
        }
        let seq = u64::from_le_bytes([
            batch[0], batch[1], batch[2], batch[3], batch[4], batch[5], batch[6], batch[7],
        ]);
        let count = u32::from_le_bytes([batch[8], batch[9], batch[10], batch[11]]) as u64;
        let mut pos = 12usize;
        for i in 0..count {
            if pos >= batch.len() {
                break;
            }
            let vtype = batch[pos];
            pos += 1;
            if vtype != 0 && vtype != 1 {
                break;
            }
            let Ok(klen_u64) = read_varint_u64(&batch, &mut pos) else {
                break;
            };
            let Ok(klen) = usize::try_from(klen_u64) else {
                break;
            };
            let Some(key_end) = pos.checked_add(klen) else {
                break;
            };
            if key_end > batch.len() {
                break;
            }
            let user_key = batch[pos..key_end].to_vec();
            pos = key_end;
            let value = if vtype == 1 {
                let Ok(vlen_u64) = read_varint_u64(&batch, &mut pos) else {
                    break;
                };
                let Ok(vlen) = usize::try_from(vlen_u64) else {
                    break;
                };
                let Some(val_end) = pos.checked_add(vlen) else {
                    break;
                };
                if val_end > batch.len() {
                    break;
                }
                let v = batch[pos..val_end].to_vec();
                pos = val_end;
                v
            } else {
                Vec::new()
            };
            records.push(LdbRecord {
                user_key,
                value,
                seq: seq.saturating_add(i),
                is_live: vtype == 1,
            });
        }
    }
    Ok(records)
}

struct LevelDbScanResult {
    records: Vec<LdbRecord>,
    read_errors: Vec<String>,
}

struct ManifestLiveFiles {
    live_tables: HashSet<u64>,
    log_number: u64,
    prev_log_number: u64,
}

fn read_len_prefixed_slice<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint_u64(data, pos).ok()? as usize;
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let out = &data[*pos..end];
    *pos = end;
    Some(out)
}

/// 解析 LevelDB `CURRENT` 指向的 `MANIFEST-*`，仅返回当前活跃 SSTable 集合与有效 WAL 编号阈值，
/// 避免误读已 Compaction 淘汰但尚未 unlink 的旧 `.ldb` 文件导致已删主机复活。
fn read_manifest_live_files(leveldb_dir: &Path) -> Option<ManifestLiveFiles> {
    let current_bytes =
        read_bounded_regular_file(&leveldb_dir.join("CURRENT"), 4096, "LevelDB CURRENT 文件")
            .ok()?;
    let current_raw = String::from_utf8(current_bytes).ok()?;
    let manifest_name = current_raw.trim();
    if !manifest_name.starts_with("MANIFEST-")
        || manifest_name.contains('/')
        || manifest_name.contains('\\')
        || manifest_name.contains("..")
    {
        return None;
    }
    let manifest_path = leveldb_dir.join(manifest_name);
    let bytes = read_bounded_leveldb_file(&manifest_path, "LevelDB MANIFEST 文件").ok()?;
    let batches = read_log_batches(&bytes);
    if batches.is_empty() {
        return None;
    }

    let mut live_by_level: HashSet<(u64, u64)> = HashSet::new();
    let mut log_number = 0u64;
    let mut prev_log_number = 0u64;

    for batch in batches {
        let mut pos = 0usize;
        while pos < batch.len() {
            let tag = read_varint_u64(&batch, &mut pos).ok()?;
            match tag {
                // kComparator
                1 => {
                    read_len_prefixed_slice(&batch, &mut pos)?;
                }
                // kLogNumber
                2 => {
                    log_number = read_varint_u64(&batch, &mut pos).ok()?;
                }
                // kNextFileNumber
                3 => {
                    let _ = read_varint_u64(&batch, &mut pos).ok()?;
                }
                // kLastSequence
                4 => {
                    let _ = read_varint_u64(&batch, &mut pos).ok()?;
                }
                // kCompactPointer
                5 => {
                    let _ = read_varint_u64(&batch, &mut pos).ok()?;
                    read_len_prefixed_slice(&batch, &mut pos)?;
                }
                // kDeletedFile
                6 => {
                    let level = read_varint_u64(&batch, &mut pos).ok()?;
                    let file_no = read_varint_u64(&batch, &mut pos).ok()?;
                    live_by_level.remove(&(level, file_no));
                }
                // kNewFile
                7 => {
                    let level = read_varint_u64(&batch, &mut pos).ok()?;
                    let file_no = read_varint_u64(&batch, &mut pos).ok()?;
                    let _file_size = read_varint_u64(&batch, &mut pos).ok()?;
                    read_len_prefixed_slice(&batch, &mut pos)?;
                    read_len_prefixed_slice(&batch, &mut pos)?;
                    live_by_level.insert((level, file_no));
                }
                // kPrevLogNumber
                9 => {
                    prev_log_number = read_varint_u64(&batch, &mut pos).ok()?;
                }
                // 遇到未知 VersionEdit tag 时安全回退全量扫描，防止漏读
                _ => return None,
            }
        }
    }

    let live_tables: HashSet<u64> = live_by_level.into_iter().map(|(_, fno)| fno).collect();
    if live_tables.is_empty() && log_number == 0 {
        return None;
    }
    Some(ManifestLiveFiles {
        live_tables,
        log_number,
        prev_log_number,
    })
}

fn scan_leveldb_once(leveldb_dir: &Path) -> Result<(LevelDbScanResult, bool)> {
    let manifest_live = read_manifest_live_files(leveldb_dir);
    let mut files: Vec<(u64, bool, PathBuf, u64)> = Vec::new();
    let mut seen_table_nos: HashSet<u64> = HashSet::new();
    let mut total_file_bytes = 0u64;
    for entry in fs::read_dir(leveldb_dir)
        .with_context(|| format!("读取 LevelDB 目录失败: {}", leveldb_dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            let is_sensitive_ldb_entry = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("log")
                        || ext.eq_ignore_ascii_case("ldb")
                        || ext.eq_ignore_ascii_case("sst")
                })
                || path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == "CURRENT" || n.starts_with("MANIFEST-"));
            if is_sensitive_ldb_entry {
                return Err(anyhow!(
                    "检测到非法符号链接文件，已中止 Termius LevelDB 扫描: {}",
                    redact_home_prefix(&path)
                ));
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let is_log = if ext.eq_ignore_ascii_case("log") {
            true
        } else if ext.eq_ignore_ascii_case("ldb") || ext.eq_ignore_ascii_case("sst") {
            false
        } else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        // LevelDB 文件序号为十进制（如 002228.log / 002230.ldb）
        let Ok(file_no) = stem.parse::<u64>() else {
            continue;
        };
        if let Some(ref mf) = manifest_live {
            if is_log {
                let keep_log = file_no >= mf.log_number
                    || (mf.prev_log_number > 0 && file_no == mf.prev_log_number);
                if !keep_log {
                    continue;
                }
            } else {
                if !mf.live_tables.contains(&file_no) {
                    continue;
                }
                seen_table_nos.insert(file_no);
            }
        }
        let file_len = meta.len();
        total_file_bytes = total_file_bytes.saturating_add(file_len);
        if total_file_bytes > MAX_LEVELDB_TOTAL_BYTES {
            return Err(anyhow!(
                "Termius LevelDB 目录总体积超过 {} MiB 安全上限，已中止解析",
                MAX_LEVELDB_TOTAL_BYTES / (1024 * 1024)
            ));
        }
        files.push((file_no, is_log, path, file_len));
    }
    files.sort_by_key(|(no, is_log, _, _)| (*no, *is_log));

    let mut all = Vec::new();
    let mut read_errors = Vec::new();
    let mut saw_not_found = manifest_live
        .as_ref()
        .is_some_and(|mf| mf.live_tables.iter().any(|fno| !seen_table_nos.contains(fno)));
    let mut total_record_bytes = 0usize;

    for (_no, is_log, path, _) in files {
        let res = if is_log {
            read_log_file(&path)
        } else {
            read_ldb_file(&path)
        };
        match res {
            Ok(recs) => {
                if all.len().saturating_add(recs.len()) > MAX_LEVELDB_TOTAL_RECORDS {
                    return Err(anyhow!(
                        "Termius LevelDB 累计记录条数超过 {} 条安全上限，已中止解析",
                        MAX_LEVELDB_TOTAL_RECORDS
                    ));
                }
                for r in &recs {
                    total_record_bytes = total_record_bytes
                        .saturating_add(r.user_key.len())
                        .saturating_add(r.value.len());
                }
                if total_record_bytes > MAX_LEVELDB_TOTAL_RECORD_BYTES {
                    return Err(anyhow!(
                        "Termius LevelDB 解压后总数据体积超过 {} MiB 安全上限，已中止解析",
                        MAX_LEVELDB_TOTAL_RECORD_BYTES / (1024 * 1024)
                    ));
                }
                all.extend(recs);
            }
            Err(err) => {
                if err
                    .chain()
                    .any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                    })
                {
                    saw_not_found = true;
                }
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("unknown");
                read_errors.push(format!("{}: {}", fname, err));
            }
        }
    }
    Ok((
        LevelDbScanResult {
            records: all,
            read_errors,
        },
        saw_not_found,
    ))
}

fn read_leveldb_all_records(leveldb_dir: &Path) -> Result<LevelDbScanResult> {
    let (scan, saw_not_found) = scan_leveldb_once(leveldb_dir)?;
    // 若扫描期间 Termius 正在后台做 LevelDB Compaction 导致某文件瞬时重命名（NotFound），自动重试一次快照
    if saw_not_found {
        let (retry_scan, _) = scan_leveldb_once(leveldb_dir)?;
        return Ok(retry_scan);
    }
    Ok(scan)
}

// ============================================================================
// 5. Chromium IndexedDB + Blink + V8 Structured Clone 反序列化器
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum V8Val {
    Undefined,
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Bytes(Vec<u8>),
    Array(Vec<V8Val>),
    Object(HashMap<String, V8Val>),
}

#[derive(Debug, Clone)]
enum IdbKeyVal {
    Null,
    String(String),
    Number(f64),
    Other,
}

fn decode_utf16_be(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_truncated_int(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(anyhow!("无效的截断整数长度: {}", bytes.len()));
    }
    let mut out = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        out |= (b as u64) << (i * 8);
    }
    Ok(out)
}

fn make_idb_prefix(db_id: u64, store_id: u64, index_id: u64, extra: &[u8]) -> Vec<u8> {
    fn byte_len(v: u64) -> usize {
        if v == 0 {
            1
        } else {
            ((64 - v.leading_zeros()) as usize).div_ceil(8)
        }
    }
    let db_len = byte_len(db_id);
    let st_len = byte_len(store_id);
    let idx_len = byte_len(index_id);
    let header = (((db_len - 1) as u8) << 5) | (((st_len - 1) as u8) << 2) | ((idx_len - 1) as u8);
    let mut out = Vec::with_capacity(1 + db_len + st_len + idx_len + extra.len());
    out.push(header);
    for i in 0..db_len {
        out.push(((db_id >> (i * 8)) & 0xff) as u8);
    }
    for i in 0..st_len {
        out.push(((store_id >> (i * 8)) & 0xff) as u8);
    }
    for i in 0..idx_len {
        out.push(((index_id >> (i * 8)) & 0xff) as u8);
    }
    out.extend_from_slice(extra);
    out
}

fn decode_idb_key(buf: &[u8]) -> Result<(IdbKeyVal, usize)> {
    decode_idb_key_depth(buf, 0)
}

fn decode_idb_key_depth(buf: &[u8], depth: usize) -> Result<(IdbKeyVal, usize)> {
    if depth > MAX_IDB_KEY_DEPTH {
        return Err(anyhow!("IndexedDB 数组键嵌套深度超过上限"));
    }
    if buf.is_empty() {
        return Err(anyhow!("空 IndexedDB 键"));
    }
    let ktype = buf[0];
    let mut pos = 1usize;
    match ktype {
        0 => Ok((IdbKeyVal::Null, 1)),
        1 => {
            let char_len = usize::try_from(read_varint_u64(buf, &mut pos)?)
                .map_err(|_| anyhow!("IdbKey 字符串长度溢出"))?;
            let byte_len = char_len
                .checked_mul(2)
                .ok_or_else(|| anyhow!("IdbKey 字符串长度溢出"))?;
            let end = pos
                .checked_add(byte_len)
                .ok_or_else(|| anyhow!("IdbKey 字符串越界"))?;
            if end > buf.len() {
                return Err(anyhow!("IdbKey 字符串越界"));
            }
            let s = decode_utf16_be(&buf[pos..end]);
            Ok((IdbKeyVal::String(s), end))
        }
        2 | 3 => {
            if pos + 8 > buf.len() {
                return Err(anyhow!("IdbKey 数值越界"));
            }
            let v = f64::from_le_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            Ok((
                if ktype == 3 {
                    IdbKeyVal::Number(v)
                } else {
                    IdbKeyVal::Other
                },
                pos + 8,
            ))
        }
        4 => {
            let count = read_varint_u64(buf, &mut pos)? as usize;
            if count > MAX_IDB_ARRAY_KEY_ITEMS {
                return Err(anyhow!("IdbKey 数组键元素数超过上限: {}", count));
            }
            for _ in 0..count {
                let (_, consumed) = decode_idb_key_depth(&buf[pos..], depth + 1)?;
                pos += consumed;
            }
            Ok((IdbKeyVal::Other, pos))
        }
        5 => Ok((IdbKeyVal::Other, 1)),
        6 => {
            let bin_len = usize::try_from(read_varint_u64(buf, &mut pos)?)
                .map_err(|_| anyhow!("IdbKey Binary 长度溢出"))?;
            let end = pos
                .checked_add(bin_len)
                .ok_or_else(|| anyhow!("IdbKey Binary 越界"))?;
            if end > buf.len() {
                return Err(anyhow!("IdbKey Binary 越界"));
            }
            Ok((IdbKeyVal::Other, end))
        }
        other => Err(anyhow!("未知 IndexedDB 键类型: {}", other)),
    }
}

struct V8Deserializer<'a> {
    data: &'a [u8],
    pos: usize,
    version: u64,
    objects: Vec<V8Val>,
    depth: usize,
}

impl<'a> V8Deserializer<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let mut d = Self {
            data,
            pos: 0,
            version: 0,
            objects: Vec::new(),
            depth: 0,
        };
        let tag = d.read_tag()?;
        if tag != 0xff {
            return Err(anyhow!("V8 序列化流缺少 0xFF 版本头 (实际: 0x{:02x})", tag));
        }
        d.version = d.read_varint()?;
        Ok(d)
    }

    fn read_byte(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(anyhow!("V8 流意外结束于偏移 {}", self.pos));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.pos.checked_add(len).is_none_or(|e| e > self.data.len()) {
            return Err(anyhow!("V8 流读取 {} 字节越界", len));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn read_varint(&mut self) -> Result<u64> {
        read_varint_u64(self.data, &mut self.pos)
    }

    fn read_zigzag_i32(&mut self) -> Result<i64> {
        let u = self.read_varint()?;
        let signed = ((u >> 1) as i64) ^ -((u & 1) as i64);
        Ok(signed)
    }

    fn read_f64(&mut self) -> Result<f64> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_tag(&mut self) -> Result<u8> {
        loop {
            let b = self.read_byte()?;
            if b == 0x00 {
                continue;
            }
            if b == b'?' {
                // kVerifyObjectCount
                let _ = self.read_varint()?;
                continue;
            }
            return Ok(b);
        }
    }

    fn peek_tag(&mut self) -> Option<u8> {
        let saved = self.pos;
        let res = self.read_tag().ok();
        self.pos = saved;
        res
    }

    fn read_utf8_string(&mut self) -> Result<String> {
        const MAX_V8_STRING_BYTES: usize = 16 * 1024 * 1024;
        let len = self.read_varint()? as usize;
        if len > MAX_V8_STRING_BYTES {
            return Err(anyhow!("V8 UTF-8 字符串长度越界: {}", len));
        }
        let b = self.read_bytes(len)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }

    fn read_one_byte_string(&mut self) -> Result<String> {
        const MAX_V8_STRING_BYTES: usize = 16 * 1024 * 1024;
        let len = self.read_varint()? as usize;
        if len > MAX_V8_STRING_BYTES {
            return Err(anyhow!("V8 OneByte 字符串长度越界: {}", len));
        }
        let b = self.read_bytes(len)?;
        // Latin-1: 每个字节映射到 U+0000..=U+00FF
        Ok(b.iter().map(|&c| c as char).collect())
    }

    fn read_two_byte_string(&mut self) -> Result<String> {
        const MAX_V8_STRING_BYTES: usize = 16 * 1024 * 1024;
        let byte_len = self.read_varint()? as usize;
        if byte_len > MAX_V8_STRING_BYTES {
            return Err(anyhow!("V8 TwoByte 字符串长度越界: {}", byte_len));
        }
        let b = self.read_bytes(byte_len)?;
        Ok(decode_utf16_le(b))
    }

    fn read_string_value(&mut self) -> Result<String> {
        if self.version < 12 {
            return self.read_utf8_string();
        }
        match self.read_object()? {
            V8Val::String(s) => Ok(s),
            other => Err(anyhow!("预期 V8 字符串，实际获得 {:?}", other)),
        }
    }

    fn read_bigint(&mut self) -> Result<i64> {
        let bitfield = self.read_varint()?;
        let is_neg = (bitfield & 1) != 0;
        let byte_len = usize::try_from(bitfield >> 1).ok();
        // 兼容不同 V8 版本（>=15 用 byte_length = bitfield >> 1，旧版按 64-bit word 计数），全程防整数加法/乘法溢出（修复 [HIGH-03]）
        let raw = if let Some(blen) = byte_len
            && self.pos.checked_add(blen).is_some_and(|e| e <= self.data.len())
        {
            self.read_bytes(blen)?
        } else {
            let words = usize::try_from(bitfield >> 4)
                .map_err(|_| anyhow!("V8 BigInt 长度溢出"))?;
            let word_bytes = words
                .checked_mul(8)
                .ok_or_else(|| anyhow!("V8 BigInt 字节数溢出"))?;
            self.read_bytes(word_bytes)?
        };
        let mut acc = 0i128;
        for (i, &b) in raw.iter().take(15).enumerate() {
            acc |= (b as i128) << (i * 8);
        }
        if is_neg {
            acc = -acc;
        }
        Ok(acc.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
    }

    fn read_host_object(&mut self) -> Result<V8Val> {
        let tag = self.read_byte()?;
        match tag {
            b'i' | b'e' => {
                // kBlobIndexTag / kFileIndexTag
                let _idx = self.read_varint()?;
                Ok(V8Val::Null)
            }
            b'L' => {
                // kFileListIndexTag
                const MAX_V8_FILE_LIST_LEN: usize = 100_000;
                let count = self.read_varint()? as usize;
                if count > MAX_V8_FILE_LIST_LEN {
                    return Err(anyhow!("Blink FileList 长度超过上限: {}", count));
                }
                for _ in 0..count {
                    let _ = self.read_varint()?;
                }
                Ok(V8Val::Null)
            }
            b'n' | b'N' => {
                // kNativeFileSystemFileHandleTag / DirectoryHandleTag
                let _name = self.read_utf8_string()?;
                let _idx = self.read_varint()?;
                Ok(V8Val::Null)
            }
            b'b' => {
                // kBlobTag: uuid, type, size
                let _uuid = self.read_utf8_string()?;
                let _mime = self.read_utf8_string()?;
                let _size = self.read_varint()?;
                Ok(V8Val::Null)
            }
            _ => Err(anyhow!("不支持的 Blink HostObject 标签: 0x{:02x}", tag)),
        }
    }

    fn read_object(&mut self) -> Result<V8Val> {
        self.depth += 1;
        if self.depth > MAX_V8_DEPTH {
            return Err(anyhow!("V8 对象嵌套深度超过上限"));
        }
        let val = self.read_object_inner()?;
        // 检查紧随 ArrayBuffer 或其引用之后的 ArrayBufferView ('V')
        let out = if self.peek_tag() == Some(b'V') {
            let _ = self.read_tag()?;
            let _subtag = self.read_varint()?;
            let byte_offset = usize::try_from(self.read_varint()?)
                .map_err(|_| anyhow!("V8 ArrayBufferView 偏移溢出"))?;
            let byte_length = usize::try_from(self.read_varint()?)
                .map_err(|_| anyhow!("V8 ArrayBufferView 长度溢出"))?;
            if self.version >= 14 {
                let _flags = self.read_varint()?;
            }
            let view_val = match val {
                V8Val::Bytes(raw)
                    if byte_offset
                        .checked_add(byte_length)
                        .is_some_and(|end| end <= raw.len()) =>
                {
                    V8Val::Bytes(raw[byte_offset..byte_offset + byte_length].to_vec())
                }
                other => other,
            };
            self.objects.push(view_val.clone());
            view_val
        } else {
            val
        };
        self.depth -= 1;
        Ok(out)
    }

    fn read_object_inner(&mut self) -> Result<V8Val> {
        let tag = self.read_tag()?;
        match tag {
            b'_' | b'-' => Ok(V8Val::Undefined),
            b'0' => Ok(V8Val::Null),
            b'T' => Ok(V8Val::Bool(true)),
            b'F' => Ok(V8Val::Bool(false)),
            b'I' => Ok(V8Val::Int(self.read_zigzag_i32()?)),
            b'U' => Ok(V8Val::Int(self.read_varint()? as i64)),
            b'N' => Ok(V8Val::Float(self.read_f64()?)),
            b'Z' => Ok(V8Val::Int(self.read_bigint()?)),
            b'S' => Ok(V8Val::String(self.read_utf8_string()?)),
            b'"' => Ok(V8Val::String(self.read_one_byte_string()?)),
            b'c' => Ok(V8Val::String(self.read_two_byte_string()?)),
            b'y' => {
                let v = V8Val::Bool(true);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'x' => {
                let v = V8Val::Bool(false);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'n' => {
                let v = V8Val::Float(self.read_f64()?);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'z' => {
                let v = V8Val::Int(self.read_bigint()?);
                self.objects.push(v.clone());
                Ok(v)
            }
            b's' => {
                let v = V8Val::String(self.read_string_value()?);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'D' => {
                // JS Date (epoch millis)
                let ms = self.read_f64()?;
                let v = V8Val::Float(ms);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'R' => {
                let pattern = self.read_string_value()?;
                let _flags = self.read_varint()?;
                let v = V8Val::String(pattern);
                self.objects.push(v.clone());
                Ok(v)
            }
            b'^' => {
                let ref_id = self.read_varint()? as usize;
                Ok(self
                    .objects
                    .get(ref_id)
                    .cloned()
                    .unwrap_or(V8Val::Undefined))
            }
            b'o' => {
                const MAX_V8_COLLECTION_LEN: usize = 100_000;
                let obj_id = self.objects.len();
                self.objects.push(V8Val::Undefined);
                let mut map = HashMap::new();
                let mut prop_seen = 0usize;
                while self.peek_tag() != Some(b'{') {
                    prop_seen += 1;
                    if prop_seen > MAX_V8_COLLECTION_LEN {
                        return Err(anyhow!("V8 Object 属性数超过上限"));
                    }
                    let k = self.read_object()?;
                    let v = self.read_object()?;
                    if let Some(ks) = v8_key_to_string(&k) {
                        map.insert(ks, v);
                    }
                }
                let _end = self.read_tag()?;
                let _prop_count = self.read_varint()?;
                let res = V8Val::Object(map);
                self.objects[obj_id] = res.clone();
                Ok(res)
            }
            b'A' => {
                const MAX_V8_COLLECTION_LEN: usize = 100_000;
                let len = self.read_varint()? as usize;
                if len > MAX_V8_COLLECTION_LEN {
                    return Err(anyhow!("V8 稠密数组元素数超过上限: {}", len));
                }
                let obj_id = self.objects.len();
                self.objects.push(V8Val::Undefined);
                let mut arr = Vec::with_capacity(len.min(4096));
                for _ in 0..len {
                    arr.push(self.read_object()?);
                }
                let mut extra_count = 0usize;
                while self.peek_tag() != Some(b'$') {
                    extra_count += 1;
                    if extra_count > MAX_V8_COLLECTION_LEN {
                        return Err(anyhow!("V8 稠密数组扩展属性数超过上限"));
                    }
                    let k = self.read_object()?;
                    let v = self.read_object()?;
                    if let Some(idx) = v8_val_as_usize(&k)
                        && idx < arr.len()
                    {
                        arr[idx] = v;
                    }
                }
                let _end = self.read_tag()?;
                let _extra_props = self.read_varint()?;
                let _declared_len = self.read_varint()?;
                let res = V8Val::Array(arr);
                self.objects[obj_id] = res.clone();
                Ok(res)
            }
            b'a' => {
                const MAX_V8_COLLECTION_LEN: usize = 100_000;
                let len = self.read_varint()? as usize;
                let obj_id = self.objects.len();
                self.objects.push(V8Val::Undefined);
                let mut items: Vec<(usize, V8Val)> = Vec::new();
                while self.peek_tag() != Some(b'@') {
                    if items.len() >= MAX_V8_COLLECTION_LEN {
                        return Err(anyhow!("V8 稀疏数组元素数超过上限"));
                    }
                    let k = self.read_object()?;
                    let v = self.read_object()?;
                    if let Some(idx) = v8_val_as_usize(&k) {
                        items.push((idx, v));
                    }
                }
                let _end = self.read_tag()?;
                let _num_props = self.read_varint()?;
                let _declared_len = self.read_varint()?;
                let cap = len.min(4096);
                let mut arr = vec![V8Val::Undefined; cap];
                for (idx, v) in items {
                    if idx < arr.len() {
                        arr[idx] = v;
                    }
                }
                let res = V8Val::Array(arr);
                self.objects[obj_id] = res.clone();
                Ok(res)
            }
            b';' => {
                const MAX_V8_COLLECTION_LEN: usize = 100_000;
                let obj_id = self.objects.len();
                self.objects.push(V8Val::Undefined);
                let mut map = HashMap::new();
                while self.peek_tag() != Some(b':') {
                    if map.len() >= MAX_V8_COLLECTION_LEN {
                        return Err(anyhow!("V8 Map 条目数超过上限"));
                    }
                    let k = self.read_object()?;
                    let v = self.read_object()?;
                    if let Some(ks) = v8_key_to_string(&k) {
                        map.insert(ks, v);
                    }
                }
                let _end = self.read_tag()?;
                let _len = self.read_varint()?;
                let res = V8Val::Object(map);
                self.objects[obj_id] = res.clone();
                Ok(res)
            }
            b'\'' => {
                const MAX_V8_COLLECTION_LEN: usize = 100_000;
                let obj_id = self.objects.len();
                self.objects.push(V8Val::Undefined);
                let mut arr = Vec::new();
                while self.peek_tag() != Some(b',') {
                    if arr.len() >= MAX_V8_COLLECTION_LEN {
                        return Err(anyhow!("V8 Set 元素数超过上限"));
                    }
                    arr.push(self.read_object()?);
                }
                let _end = self.read_tag()?;
                let _len = self.read_varint()?;
                let res = V8Val::Array(arr);
                self.objects[obj_id] = res.clone();
                Ok(res)
            }
            b'B' => {
                const MAX_V8_BYTES: usize = 16 * 1024 * 1024;
                let byte_len = self.read_varint()? as usize;
                if byte_len > MAX_V8_BYTES {
                    return Err(anyhow!("V8 ArrayBuffer 长度越界: {}", byte_len));
                }
                let raw = self.read_bytes(byte_len)?.to_vec();
                let res = V8Val::Bytes(raw);
                self.objects.push(res.clone());
                Ok(res)
            }
            b'\\' => {
                let res = self.read_host_object()?;
                self.objects.push(res.clone());
                Ok(res)
            }
            b'p' => {
                let _shared_id = self.read_varint()?;
                Ok(V8Val::Null)
            }
            other => Err(anyhow!("未知 V8 序列化标签: 0x{:02x}", other)),
        }
    }
}

fn v8_key_to_string(v: &V8Val) -> Option<String> {
    match v {
        V8Val::String(s) => Some(s.clone()),
        V8Val::Int(i) => Some(i.to_string()),
        V8Val::Float(f) if f.is_finite() => {
            if f.fract() == 0.0 {
                Some((*f as i64).to_string())
            } else {
                Some(f.to_string())
            }
        }
        _ => None,
    }
}

fn v8_val_as_usize(v: &V8Val) -> Option<usize> {
    match v {
        V8Val::Int(i) if *i >= 0 => usize::try_from(*i).ok(),
        V8Val::Float(f) if f.is_finite() && *f >= 0.0 && f.fract() == 0.0 => Some(*f as usize),
        V8Val::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn parse_external_blob_number(
    records: &[LdbRecord],
    db_id: u64,
    store_id: u64,
    raw_idb_key: &[u8],
    target_index: u64,
) -> Option<u64> {
    let prefix = make_idb_prefix(db_id, store_id, 3, &[]);
    let mut full_key = Vec::with_capacity(prefix.len() + raw_idb_key.len());
    full_key.extend_from_slice(&prefix);
    full_key.extend_from_slice(raw_idb_key);

    let best = records
        .iter()
        .filter(|r| r.is_live && r.user_key == full_key)
        .max_by_key(|r| r.seq)?;

    let buf = &best.value;
    let mut pos = 0usize;
    let mut idx = 0u64;
    while pos < buf.len() {
        let blob_type = buf[pos];
        pos += 1;
        if blob_type != 0 && blob_type != 1 {
            return None;
        }
        let blob_number = read_varint_u64(buf, &mut pos).ok()?;
        let mime_chars = read_varint_u64(buf, &mut pos).ok()? as usize;
        pos = pos.checked_add(mime_chars.checked_mul(2)?)?;
        let _size = read_varint_u64(buf, &mut pos).ok()?;
        if blob_type == 1 {
            let fname_chars = read_varint_u64(buf, &mut pos).ok()? as usize;
            pos = pos.checked_add(fname_chars.checked_mul(2)?)?;
            let _last_mod = read_varint_u64(buf, &mut pos).ok()?;
        }
        if idx == target_index {
            return Some(blob_number);
        }
        idx += 1;
    }
    None
}

fn decode_blink_and_v8(
    buf: &[u8],
    db_id: u64,
    store_id: u64,
    raw_idb_key: &[u8],
    all_records: &[LdbRecord],
    blob_dir: Option<&Path>,
    recursion: usize,
) -> Result<V8Val> {
    if recursion > 4 {
        return Err(anyhow!("Blink 包装层递归过深"));
    }
    if buf.is_empty() || buf[0] != 0xff {
        return Err(anyhow!("缺少 Blink 0xFF 版本前导标签"));
    }
    let mut pos = 1usize;
    let blink_ver = read_varint_u64(buf, &mut pos)?;
    if blink_ver == 0x11 {
        if pos >= buf.len() {
            return Err(anyhow!("Blink 0x11 包装头截断"));
        }
        let wrap_tag = buf[pos];
        pos += 1;
        match wrap_tag {
            0x01 => {
                // kReplaceWithBlob
                let _blob_size = read_varint_u64(buf, &mut pos)?;
                let blob_idx = read_varint_u64(buf, &mut pos)?;
                let bdir = blob_dir.ok_or_else(|| anyhow!("缺少外部 IndexedDB blob 目录"))?;
                let blob_no =
                    parse_external_blob_number(all_records, db_id, store_id, raw_idb_key, blob_idx)
                        .ok_or_else(|| anyhow!("未找到外部 blob 索引 {}", blob_idx))?;
                let db_sub = bdir.join(format!("{:x}", db_id));
                let fanout_sub = db_sub.join(format!("{:02x}", (blob_no >> 8) & 0xff));
                for dir_part in [&db_sub, &fanout_sub] {
                    let dmeta = fs::symlink_metadata(dir_part).with_context(|| {
                        format!(
                            "读取外部 IndexedDB blob 目录元数据失败: {}",
                            redact_home_prefix(dir_part)
                        )
                    })?;
                    if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                        return Err(anyhow!(
                            "拒绝访问符号链接或非常规外部 IndexedDB blob 目录: {}",
                            redact_home_prefix(dir_part)
                        ));
                    }
                }
                let blob_path = fanout_sub.join(format!("{:x}", blob_no));
                let blob_bytes = read_bounded_leveldb_file(&blob_path, "外部 IndexedDB blob 文件")?;
                return decode_blink_and_v8(
                    &blob_bytes,
                    db_id,
                    store_id,
                    raw_idb_key,
                    all_records,
                    blob_dir,
                    recursion + 1,
                );
            }
            0x02 => {
                // kCompressedWithSnappy
                let decompressed = snappy_decompress(&buf[pos..])?;
                return decode_blink_and_v8(
                    &decompressed,
                    db_id,
                    store_id,
                    raw_idb_key,
                    all_records,
                    blob_dir,
                    recursion + 1,
                );
            }
            other => return Err(anyhow!("未知 Blink 0x11 包装标记: 0x{:02x}", other)),
        }
    }

    // Blink wire format >= 21 带有 13 字节 trailer header (0xFE + u64 BE + u32 BE)
    let v8_slice = if blink_ver >= 21 && pos + 13 <= buf.len() && buf[pos] == 0xfe {
        let trailer_offset = u64::from_be_bytes([
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
            buf[pos + 4],
            buf[pos + 5],
            buf[pos + 6],
            buf[pos + 7],
            buf[pos + 8],
        ]) as usize;
        pos += 13;
        if trailer_offset > pos && trailer_offset <= buf.len() {
            &buf[pos..trailer_offset]
        } else {
            &buf[pos..]
        }
    } else {
        &buf[pos..]
    };

    let mut de = V8Deserializer::new(v8_slice)?;
    de.read_object()
}

fn zeroize_v8_val(val: &mut V8Val) {
    match val {
        V8Val::String(s) => crate::storage::zeroize_string(s),
        V8Val::Bytes(b) => crate::storage::zeroize_slice(b),
        V8Val::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_v8_val(item);
            }
            arr.clear();
        }
        V8Val::Object(map) => {
            for v in map.values_mut() {
                zeroize_v8_val(v);
            }
            map.clear();
        }
        V8Val::Undefined | V8Val::Null | V8Val::Bool(_) | V8Val::Int(_) | V8Val::Float(_) => {}
    }
}

fn zeroize_v8_tables(tables: &mut HashMap<String, Vec<HashMap<String, V8Val>>>) {
    for rows in tables.values_mut() {
        for row in rows.iter_mut() {
            for v in row.values_mut() {
                zeroize_v8_val(v);
            }
            row.clear();
        }
        rows.clear();
    }
    tables.clear();
}

struct RawTermiusTables {
    tables: HashMap<String, Vec<HashMap<String, V8Val>>>,
    counts_before_dedup: HashMap<String, usize>,
    decode_errors: BTreeMap<String, usize>,
    leveldb_read_errors: Vec<String>,
    available_databases: Vec<String>,
}

fn coerce_entity_id(v: Option<&V8Val>) -> Option<String> {
    match v? {
        V8Val::Int(i) => Some(i.to_string()),
        V8Val::Float(f) if f.is_finite() && f.fract() == 0.0 => Some((*f as i64).to_string()),
        V8Val::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

/// 处理未同步记录（`id: undefined` 且仅在 IndexedDB record key 中携带 `local_id` 的行，对应 Trap 7）
fn adopt_record_key(mut row: HashMap<String, V8Val>, rec_key: &IdbKeyVal) -> HashMap<String, V8Val> {
    if let Some(rid) = coerce_entity_id(row.get("id")) {
        row.insert("id".to_string(), V8Val::String(rid));
    } else {
        row.remove("id");
    }

    if let Some(lid) = coerce_entity_id(row.get("local_id")) {
        row.insert("local_id".to_string(), V8Val::String(lid));
    } else {
        let from_key = match rec_key {
            IdbKeyVal::Number(f) if f.is_finite() && f.fract() == 0.0 => {
                Some((*f as i64).to_string())
            }
            IdbKeyVal::String(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        };
        if let Some(kid) = from_key {
            row.insert("local_id".to_string(), V8Val::String(kid));
        } else {
            row.remove("local_id");
        }
    }
    row
}

/// 统一解析 Termius 时间戳（支持 Unix 秒/毫秒数值、JS Date 毫秒与 RFC3339/ISO-8601 日期字符串），
/// 消除跨格式或不同位数数值字符串字典序比较误选旧记录的缺陷（修复 [MED-06]）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TermiusTimestampKey {
    kind: u8,
    epoch_ms: i64,
    fallback: String,
}

fn parse_termius_timestamp(v: Option<&V8Val>) -> TermiusTimestampKey {
    fn from_numeric_epoch(raw: i64) -> TermiusTimestampKey {
        // 1973~2286 年间的 10 位秒级时间戳统一归一化为毫秒级
        let ms = if (100_000_000..10_000_000_000).contains(&raw) {
            raw.saturating_mul(1000)
        } else {
            raw
        };
        TermiusTimestampKey {
            kind: 2,
            epoch_ms: ms,
            fallback: String::new(),
        }
    }

    match v {
        Some(V8Val::Int(i)) if *i > 0 => return from_numeric_epoch(*i),
        Some(V8Val::Float(f)) if f.is_finite() && *f > 0.0 => {
            return from_numeric_epoch(f.round() as i64);
        }
        _ => {}
    }

    let raw = v8_text(v);
    if raw.is_empty() {
        return TermiusTimestampKey {
            kind: 0,
            epoch_ms: 0,
            fallback: String::new(),
        };
    }
    if let Ok(num) = raw.parse::<i64>()
        && num > 0
    {
        return from_numeric_epoch(num);
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&raw) {
        return TermiusTimestampKey {
            kind: 2,
            epoch_ms: dt.timestamp_millis(),
            fallback: String::new(),
        };
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(&raw, fmt) {
            return TermiusTimestampKey {
                kind: 2,
                epoch_ms: ndt.and_utc().timestamp_millis(),
                fallback: String::new(),
            };
        }
    }
    if let Ok(nd) = chrono::NaiveDate::parse_from_str(&raw, "%Y-%m-%d")
        && let Some(ndt) = nd.and_hms_opt(0, 0, 0)
    {
        return TermiusTimestampKey {
            kind: 2,
            epoch_ms: ndt.and_utc().timestamp_millis(),
            fallback: String::new(),
        };
    }

    TermiusTimestampKey {
        kind: 1,
        epoch_ms: 0,
        fallback: raw,
    }
}

fn dedup_latest_rows(rows: Vec<HashMap<String, V8Val>>) -> Vec<HashMap<String, V8Val>> {
    // 统一合并仅含 local_id 的本地旧记录与同步后同时含 (id, local_id) 的云端记录，防止同实体分裂成两条
    type RowSlot = (TermiusTimestampKey, bool, HashMap<String, V8Val>);
    let mut slots: Vec<Option<RowSlot>> = Vec::new();
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let mut by_lid: HashMap<String, usize> = HashMap::new();
    let mut keyless: Vec<HashMap<String, V8Val>> = Vec::new();

    for row in rows {
        let rid = coerce_entity_id(row.get("id"));
        let lid = coerce_entity_id(row.get("local_id"));
        if rid.is_none() && lid.is_none() {
            keyless.push(row);
            continue;
        }
        let has_rid = rid.is_some();
        let updated_at = parse_termius_timestamp(row.get("updated_at"));

        let s_id = rid.as_ref().and_then(|k| by_id.get(k).copied());
        let s_lid = lid.as_ref().and_then(|k| by_lid.get(k).copied());

        let target_idx = match (s_id, s_lid) {
            (Some(a), Some(b)) if a != b => {
                // 两个历史槽位因出现同时携带 id 与 local_id 的记录而桥接，合并为同一个槽位
                if let Some((ts_b, has_rid_b, row_b)) = slots[b].take() {
                    let replace_a = match &slots[a] {
                        None => true,
                        Some((ts_a, has_rid_a, _)) => (ts_b.clone(), has_rid_b) >= (ts_a.clone(), *has_rid_a),
                    };
                    if replace_a {
                        slots[a] = Some((ts_b, has_rid_b, row_b));
                    }
                }
                for v in by_id.values_mut() {
                    if *v == b {
                        *v = a;
                    }
                }
                for v in by_lid.values_mut() {
                    if *v == b {
                        *v = a;
                    }
                }
                Some(a)
            }
            (Some(a), _) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        let idx = if let Some(idx) = target_idx {
            let replace = match &slots[idx] {
                None => true,
                Some((prev_ts, prev_has_rid, _)) => {
                    (&updated_at, has_rid) >= (prev_ts, *prev_has_rid)
                }
            };
            if replace {
                slots[idx] = Some((updated_at, has_rid, row));
            }
            idx
        } else {
            let idx = slots.len();
            slots.push(Some((updated_at, has_rid, row)));
            idx
        };

        if let Some(k) = rid {
            by_id.insert(k, idx);
        }
        if let Some(k) = lid {
            by_lid.insert(k, idx);
        }
    }

    let mut out: Vec<HashMap<String, V8Val>> = slots
        .into_iter()
        .flatten()
        .map(|(_, _, r)| r)
        .collect();
    out.extend(keyless);
    out
}

fn read_termius_indexeddb_tables(leveldb_dir: &Path) -> Result<RawTermiusTables> {
    let scan = read_leveldb_all_records(leveldb_dir)?;
    let all_records = scan.records;
    let leveldb_read_errors = scan.read_errors;
    let blob_dir = sibling_blob_dir(leveldb_dir);

    // 1. 解析每个 LevelDB user_key 的最新状态（按 seq 最大者胜出，正确处理删除 tombstone）
    let mut latest_by_key: HashMap<&[u8], &LdbRecord> = HashMap::new();
    for rec in &all_records {
        let entry = latest_by_key.entry(rec.user_key.as_slice());
        entry
            .and_modify(|cur| {
                if rec.seq >= cur.seq {
                    *cur = rec;
                }
            })
            .or_insert(rec);
    }

    // 2. GlobalMetadata: 数据库名 -> db_id (key prefix: 00 00 00 00 C9)
    let mut db_ids_by_name: HashMap<String, u64> = HashMap::new();
    for rec in latest_by_key.values() {
        if !rec.is_live || !rec.user_key.starts_with(&[0, 0, 0, 0, 0xc9]) {
            continue;
        }
        let mut pos = 5usize;
        let Ok(origin_chars) = read_varint_u64(&rec.user_key, &mut pos) else {
            continue;
        };
        let Some(origin_bytes) = usize::try_from(origin_chars)
            .ok()
            .and_then(|c| c.checked_mul(2))
        else {
            continue;
        };
        let Some(next_pos) = pos.checked_add(origin_bytes) else {
            continue;
        };
        if next_pos > rec.user_key.len() {
            continue;
        }
        pos = next_pos;
        let Ok(name_chars) = read_varint_u64(&rec.user_key, &mut pos) else {
            continue;
        };
        let Some(name_bytes) = usize::try_from(name_chars)
            .ok()
            .and_then(|c| c.checked_mul(2))
        else {
            continue;
        };
        let Some(name_end) = pos.checked_add(name_bytes) else {
            continue;
        };
        if name_end > rec.user_key.len() {
            continue;
        }
        let db_name = decode_utf16_be(&rec.user_key[pos..name_end]);
        if let Ok(db_id) = decode_truncated_int(&rec.value) {
            db_ids_by_name.insert(db_name, db_id);
        }
    }

    let mut tables = HashMap::new();
    let mut counts_before_dedup = HashMap::new();
    let mut decode_errors: BTreeMap<String, usize> = BTreeMap::new();
    let mut available_databases: Vec<String> = db_ids_by_name.keys().cloned().collect();
    available_databases.sort();

    for &db_name in WANTED_DATABASES {
        let Some(&db_id) = db_ids_by_name.get(db_name) else {
            continue;
        };

        // 3. ObjectStoreMetadata (make_prefix(db_id, 0, 0, &[50])) — 取每个库首个对象仓库（对应 Trap 2）
        let store_meta_prefix = make_idb_prefix(db_id, 0, 0, &[50]);
        let mut store_ids: BTreeMap<u64, String> = BTreeMap::new();
        for rec in latest_by_key.values() {
            if !rec.is_live || !rec.user_key.starts_with(&store_meta_prefix) {
                continue;
            }
            let mut pos = store_meta_prefix.len();
            let Ok(store_id) = read_varint_u64(&rec.user_key, &mut pos) else {
                continue;
            };
            if pos < rec.user_key.len() && rec.user_key[pos] == 0 {
                store_ids.insert(store_id, decode_utf16_be(&rec.value));
            }
        }
        let Some((&first_store_id, _)) = store_ids.iter().next() else {
            continue;
        };

        // 4. 遍历该 ObjectStore 的全部存活数据记录 (make_prefix(db_id, first_store_id, 1, &[]))
        let data_prefix = make_idb_prefix(db_id, first_store_id, 1, &[]);
        let mut rows = Vec::new();
        for rec in latest_by_key.values() {
            if !rec.is_live || !rec.user_key.starts_with(&data_prefix) || rec.value.is_empty() {
                continue;
            }
            let raw_idb_key = &rec.user_key[data_prefix.len()..];
            let (idb_key, key_len) = match decode_idb_key(raw_idb_key) {
                Ok(v) => v,
                Err(err) => {
                    *decode_errors
                        .entry(format!("{}:idb_key:{}", db_name, err))
                        .or_insert(0) += 1;
                    continue;
                }
            };
            let mut vpos = 0usize;
            if let Err(err) = read_varint_u64(&rec.value, &mut vpos) {
                *decode_errors
                    .entry(format!("{}:val_ver:{}", db_name, err))
                    .or_insert(0) += 1;
                continue;
            }
            let v8_val = match decode_blink_and_v8(
                &rec.value[vpos..],
                db_id,
                first_store_id,
                &raw_idb_key[..key_len],
                &all_records,
                blob_dir.as_deref(),
                0,
            ) {
                Ok(v) => v,
                Err(err) => {
                    *decode_errors
                        .entry(format!("{}:v8:{}", db_name, err))
                        .or_insert(0) += 1;
                    continue;
                }
            };
            if let V8Val::Object(map) = v8_val {
                rows.push(adopt_record_key(map, &idb_key));
            }
        }

        counts_before_dedup.insert(db_name.to_string(), rows.len());
        tables.insert(db_name.to_string(), dedup_latest_rows(rows));
    }

    Ok(RawTermiusTables {
        tables,
        counts_before_dedup,
        decode_errors,
        leveldb_read_errors,
        available_databases,
    })
}

/// 仅统计本地 Termius IndexedDB 表结构与记录数（严格只读、不访问钥匙串、不解密任何密文）
#[derive(Debug, Clone, Default)]
pub struct TermiusDbStats {
    pub leveldb_path: PathBuf,
    pub available_databases: Vec<String>,
    pub raw_counts: BTreeMap<String, usize>,
    pub dedup_counts: BTreeMap<String, usize>,
    pub decode_errors: BTreeMap<String, usize>,
}

pub fn inspect_termius_db_stats(data_dir_override: Option<&Path>) -> Result<TermiusDbStats> {
    let data_dir = match data_dir_override {
        Some(p) => p.to_path_buf(),
        None => default_termius_data_dir()
            .ok_or_else(|| anyhow!("未能自动检测到本机 Termius 数据目录"))?,
    };
    let leveldb_dir = locate_termius_leveldb(&data_dir)?;
    let raw = read_termius_indexeddb_tables(&leveldb_dir)?;
    let raw_counts: BTreeMap<String, usize> = raw.counts_before_dedup.into_iter().collect();
    let dedup_counts: BTreeMap<String, usize> = raw
        .tables
        .into_iter()
        .map(|(k, v)| (k, v.len()))
        .collect();
    Ok(TermiusDbStats {
        leveldb_path: leveldb_dir,
        available_databases: raw.available_databases,
        raw_counts,
        dedup_counts,
        decode_errors: raw.decode_errors,
    })
}

// ============================================================================
// 6. 跨平台系统凭据库读取 Termius localKey（参考 termius-export/localkey.py）
// ============================================================================

fn read_local_key_from_os_keyring(service: &str) -> Option<(String, String)> {
    #[cfg(target_os = "macos")]
    {
        let mut out = std::process::Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                service,
                "-a",
                KEYRING_ACCOUNT,
                "-w",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            crate::storage::zeroize_slice(&mut out.stdout);
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        crate::storage::zeroize_slice(&mut out.stdout);
        if val.is_empty() {
            return None;
        }
        Some((
            val,
            format!("macOS Keychain (service={}, account={})", service, KEYRING_ACCOUNT),
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        let mut out = std::process::Command::new("secret-tool")
            .args(["lookup", "service", service, "account", KEYRING_ACCOUNT])
            .output()
            .ok()?;
        if !out.status.success() {
            crate::storage::zeroize_slice(&mut out.stdout);
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        crate::storage::zeroize_slice(&mut out.stdout);
        if val.is_empty() {
            return None;
        }
        Some((
            val,
            format!("secret-tool (service={}, account={})", service, KEYRING_ACCOUNT),
        ))
    }

    #[cfg(target_os = "windows")]
    {
        read_windows_credential_blob(service)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd"
    )))]
    {
        let _ = service;
        None
    }
}

#[cfg(target_os = "windows")]
fn read_windows_credential_blob(service: &str) -> Option<(String, String)> {
    use windows::Win32::Security::Credentials::{
        CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
    };
    use windows::core::PCWSTR;

    let target: Vec<u16> = format!("{}/{}\0", service, KEYRING_ACCOUNT)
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

        let decoded = decode_windows_cred_blob(&blob);
        crate::storage::zeroize_slice(&mut blob);
        let (val, enc) = decoded?;
        Some((
            val,
            format!(
                "Windows Credential Manager ({}/{}, {})",
                service, KEYRING_ACCOUNT, enc
            ),
        ))
    }
}

#[cfg(any(target_os = "windows", test))]
fn decode_windows_cred_blob(blob: &[u8]) -> Option<(String, &'static str)> {
    if let Ok(s) = std::str::from_utf8(blob) {
        let trimmed = s.trim();
        if parse_local_key_b64(trimmed).is_ok() {
            return Some((trimmed.to_string(), "utf-8"));
        }
    }
    if blob.len().is_multiple_of(2) {
        let mut utf16 = decode_utf16_le(blob);
        let trimmed = utf16.trim();
        let res = parse_local_key_b64(trimmed)
            .ok()
            .map(|_| (trimmed.to_string(), "utf-16-le"));
        crate::storage::zeroize_string(&mut utf16);
        if res.is_some() {
            return res;
        }
    }
    None
}

/// 查找并校验 Termius `localKey`（显式文件优先；否则枚举系统凭据库并通过 Poly1305 实测首个能解密的条目）
fn resolve_termius_local_key(
    local_key_file: Option<&Path>,
    sample_ciphertext: Option<&str>,
) -> Result<(String, String)> {
    if let Some(path) = local_key_file {
        let mut raw_bytes =
            read_bounded_regular_file(path, MAX_LOCAL_KEY_FILE_BYTES, "localKey 文件")?;
        let raw_utf8 = String::from_utf8(std::mem::take(&mut raw_bytes));
        crate::storage::zeroize_slice(&mut raw_bytes);
        let mut raw = raw_utf8.map_err(|_| {
            anyhow!(
                "localKey 文件包含非 UTF-8 内容: {}",
                redact_home_prefix(path)
            )
        })?;
        let mut trimmed = raw.trim().to_string();
        crate::storage::zeroize_string(&mut raw);
        if let Err(err) = parse_local_key_b64(&trimmed) {
            crate::storage::zeroize_string(&mut trimmed);
            return Err(err);
        }
        return Ok((trimmed, format!("本地文件 ({})", redact_home_prefix(path))));
    }

    let mut rejected = Vec::new();
    for &service in CANDIDATE_KEYRING_SERVICES {
        let Some((mut candidate_key, source_desc)) = read_local_key_from_os_keyring(service) else {
            continue;
        };
        if let Some(sample) = sample_ciphertext {
            let valid = match TermiusDecryptor::from_base64(&candidate_key, true)
                .and_then(|mut dec| dec.decrypt_str(sample))
            {
                Ok(mut plain) => {
                    crate::storage::zeroize_string(&mut plain);
                    true
                }
                Err(_) => false,
            };
            if !valid {
                crate::storage::zeroize_string(&mut candidate_key);
                rejected.push(source_desc);
                continue;
            }
        } else if parse_local_key_b64(&candidate_key).is_err() {
            crate::storage::zeroize_string(&mut candidate_key);
            rejected.push(source_desc);
            continue;
        }
        return Ok((candidate_key, source_desc));
    }

    if !rejected.is_empty() {
        return Err(anyhow!(
            "在系统凭据库中找到了 Termius localKey，但均无法通过 Poly1305 解密校验（已尝试：{}）。\n\
             若该目录来自其他机器或不同安装包（DMG / App Store），请通过 --local-key-file 手动指定对应密钥文件。",
            rejected.join("、")
        ));
    }

    Err(anyhow!(
        "未能从系统凭据库自动读取 Termius localKey（已尝试服务名：{}，account={}）。\n\
         请确认本机已登录过 Termius 并允许钥匙串/凭据库访问（Linux 需安装 libsecret/secret-tool），或使用 --local-key-file 指定密钥。",
        CANDIDATE_KEYRING_SERVICES.join(", "),
        KEYRING_ACCOUNT
    ))
}

// ============================================================================
// 7. Termius 实体关系归约与导入 AgentGate 加密仓库（参考 termius-export/normalize.py）
// ============================================================================

fn v8_text(v: Option<&V8Val>) -> String {
    match v {
        Some(V8Val::String(s)) => s.trim().to_string(),
        Some(V8Val::Int(i)) => i.to_string(),
        Some(V8Val::Float(f)) if f.is_finite() => {
            if f.fract() == 0.0 {
                (*f as i64).to_string()
            } else {
                f.to_string()
            }
        }
        _ => String::new(),
    }
}

fn entity_key(row: &HashMap<String, V8Val>) -> String {
    let rid = coerce_entity_id(row.get("id")).unwrap_or_default();
    let lid = coerce_entity_id(row.get("local_id")).unwrap_or_default();
    format!("{}/{}", rid, lid)
}

fn split_termius_entity_key(tid: &str) -> (Option<&str>, Option<&str>) {
    let trimmed = tid.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((rid, lid)) = trimmed.split_once('/') {
        let r = (!rid.trim().is_empty()).then_some(rid.trim());
        let l = (!lid.trim().is_empty()).then_some(lid.trim());
        (r, l)
    } else {
        (Some(trimmed), None)
    }
}

/// 弹性匹配 Termius 实体 ID（`"{cloud_id}/{local_id}"`）：
/// - 若双方均有云端 `cloud_id`，以稳定云端 ID 判等（兼容重新登录或重建库后 `local_id` 变化）；
/// - 若有一方尚未同步云端 ID（仅含 `local_id`），则回退比对 `local_id`。
fn termius_id_matches(a: &str, b: &str) -> bool {
    let ta = a.trim();
    let tb = b.trim();
    if ta.is_empty() || tb.is_empty() {
        return false;
    }
    if ta == tb {
        return true;
    }
    let (ra, la) = split_termius_entity_key(ta);
    let (rb, lb) = split_termius_entity_key(tb);
    match (ra, rb) {
        (Some(xa), Some(xb)) => xa == xb,
        _ => matches!((la, lb), (Some(ya), Some(yb)) if ya == yb),
    }
}

/// 规范化远端主机地址用于去重比较：
/// 去除空白与 IPv6 方括号、展开 Termius 32 位压缩 IPv4、按 RFC 5952 归一化 IPv6（含 IPv4-mapped IPv6）、
/// 以及域名转小写并去除末尾 FQDN 点号。
pub(crate) fn canonicalize_endpoint_host(host: &str) -> String {
    let stripped = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if stripped.is_empty() {
        return String::new();
    }
    let expanded = expand_packed_ipv4(stripped);
    if let Ok(ip) = expanded.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    v4.to_string()
                } else {
                    v6.to_string()
                }
            }
        };
    }
    expanded.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn canonical_endpoint_key(host: &str, port: u16, user: &str) -> (String, u16, String) {
    (
        canonicalize_endpoint_host(host),
        port,
        user.trim().to_string(),
    )
}

fn build_row_index(rows: &[HashMap<String, V8Val>]) -> HashMap<String, usize> {
    let mut idx = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        if let Some(rid) = coerce_entity_id(r.get("id")) {
            idx.insert(format!("id:{}", rid), i);
        }
        if let Some(lid) = coerce_entity_id(r.get("local_id")) {
            idx.insert(format!("lid:{}", lid), i);
        }
    }
    idx
}

fn deref_row<'a>(
    ref_val: Option<&V8Val>,
    rows: &'a [HashMap<String, V8Val>],
    idx: &HashMap<String, usize>,
) -> Option<&'a HashMap<String, V8Val>> {
    let rv = ref_val?;
    match rv {
        V8Val::Object(map) => {
            if let Some(rid) = coerce_entity_id(map.get("id"))
                && let Some(&pos) = idx.get(&format!("id:{}", rid))
            {
                return rows.get(pos);
            }
            if let Some(lid) = coerce_entity_id(map.get("local_id"))
                && let Some(&pos) = idx.get(&format!("lid:{}", lid))
            {
                return rows.get(pos);
            }
            None
        }
        other => {
            let cid = coerce_entity_id(Some(other))?;
            idx.get(&format!("id:{}", cid))
                .or_else(|| idx.get(&format!("lid:{}", cid)))
                .and_then(|&pos| rows.get(pos))
        }
    }
}

/// 将 Termius 压缩的 32 位十进制整数 IPv4 还原为点分十进制（如 `"3221226008"` -> `"192.0.2.24"`）
pub(crate) fn expand_packed_ipv4(value: &str) -> String {
    let trimmed = value.trim();
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit())
        && let Ok(packed) = trimmed.parse::<u32>()
    {
        return Ipv4Addr::from(packed).to_string();
    }
    trimmed.to_string()
}

fn host_key_alg_priority(alg: &russh::keys::ssh_key::Algorithm) -> u8 {
    use russh::keys::ssh_key::{Algorithm, EcdsaCurve};
    match alg {
        Algorithm::Ed25519 => 5,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        } => 4,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        } => 3,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        } => 2,
        Algorithm::Rsa { .. } => 1,
        _ => 0,
    }
}

fn find_matching_known_host_key(
    known_hosts: &[HashMap<String, V8Val>],
    host: &str,
    port: u16,
) -> Option<String> {
    let target_canon = canonicalize_endpoint_host(host);
    let target_plain = host.trim().to_ascii_lowercase();
    let target_bracketed = format!("[{}]:{}", target_plain, port);
    let target_colon = format!("{}:{}", target_plain, port);

    // 收集所有匹配且通过 PublicKey::from_openssh 合法性校验与规范化的候选公钥：
    // 优先选择最新 updated_at/created_at（统一归一化毫秒时间戳），同时间再按现代算法优先级（Ed25519 > ECDSA > RSA）选取
    let mut best: Option<(TermiusTimestampKey, u8, String)> = None;

    for row in known_hosts {
        let marker = v8_text(row.get("marker"));
        if !marker.is_empty() {
            continue;
        }
        let hostnames = v8_text(row.get("hostnames"));
        let raw_key = v8_text(row.get("key"));
        if hostnames.is_empty() || raw_key.is_empty() || hostnames.starts_with("|1|") {
            continue;
        }
        let matched = hostnames.split(',').any(|pat| {
            let p = pat.trim().to_ascii_lowercase();
            if p.is_empty() {
                return false;
            }
            // 1. 标准 OpenSSH `[host]:port` 形式（支持 IPv6 压缩/展开/大小写规范化）
            if let Some((h_part, port_part)) =
                p.strip_prefix('[').and_then(|s| s.rsplit_once("]:"))
            {
                return port_part.parse::<u16>().ok() == Some(port)
                    && canonicalize_endpoint_host(h_part) == target_canon;
            }
            // 2. 非裸 IPv6 的 `host:port` 形式
            if p.parse::<IpAddr>().is_err()
                && let Some((h_part, port_part)) = p.rsplit_once(':')
                && let Ok(parsed_port) = port_part.parse::<u16>()
            {
                return parsed_port == port
                    && canonicalize_endpoint_host(h_part) == target_canon;
            }
            // 3. 无显式端口记录（仅当目标端口为 22 时匹配，覆盖裸 IPv6、压缩 IPv4、尾随点域名等）
            if port == 22 {
                let expanded = expand_packed_ipv4(&p).to_ascii_lowercase();
                canonicalize_endpoint_host(&p) == target_canon
                    || p == target_plain
                    || expanded == target_plain
                    || p == target_bracketed
                    || p == target_colon
            } else {
                p == target_bracketed || p == target_colon
            }
        });
        if !matched {
            continue;
        }

        // 兼容单独存储 key_type/type/algorithm 字段的情况，并强制经过 PublicKey 解析与去注释规范化
        let normalized = crate::ssh_relay::normalize_openssh_host_key(&raw_key).or_else(|| {
            let alg_hint = ["key_type", "type", "algorithm"]
                .iter()
                .map(|k| v8_text(row.get(*k)))
                .find(|s| !s.is_empty())?;
            let combined = format!("{} {}", alg_hint, raw_key.trim());
            crate::ssh_relay::normalize_openssh_host_key(&combined)
        });
        let Some((pk, canonical)) = normalized else {
            continue;
        };
        let alg = pk.algorithm();
        if !crate::ssh_relay::is_supported_upstream_host_key_alg(&alg) {
            continue;
        }

        let ts = {
            let u = parse_termius_timestamp(row.get("updated_at"));
            if u.kind > 0 {
                u
            } else {
                parse_termius_timestamp(row.get("created_at"))
            }
        };
        let prio = host_key_alg_priority(&alg);
        let is_better = match &best {
            None => true,
            Some((best_ts, best_prio, _)) => (&ts, prio) > (best_ts, *best_prio),
        };
        if is_better {
            best = Some((ts, prio, canonical));
        }
    }

    best.map(|(_, _, canonical)| canonical)
}

#[derive(Debug, Clone)]
struct TermiusKeyRecord {
    private_key: String,
    passphrase: Option<String>,
}

impl Drop for TermiusKeyRecord {
    fn drop(&mut self) {
        crate::storage::zeroize_string(&mut self.private_key);
        if let Some(p) = self.passphrase.as_mut() {
            crate::storage::zeroize_string(p);
        }
    }
}

#[derive(Debug, Clone)]
struct ResolvedTermiusHost {
    termius_id: String,
    alias_termius_ids: Vec<String>,
    updated_at: TermiusTimestampKey,
    raw_label: String,
    display_name: String,
    group: String,
    safe_label: String,
    real_host: String,
    real_port: u16,
    real_user: String,
    real_auth: RealAuthConfig,
    has_exportable_auth: bool,
    proxy: ProxyConfig,
    pinned_host_key_openssh: Option<String>,
    auth_warning: Option<String>,
}

fn host_has_non_empty_auth(auth: &RealAuthConfig) -> bool {
    match auth {
        RealAuthConfig::Password { password } => !password.is_empty(),
        RealAuthConfig::PrivateKey {
            private_key_pem,
            fallback_password,
            ..
        } => {
            !private_key_pem.trim().is_empty()
                || fallback_password.as_deref().is_some_and(|p| !p.is_empty())
        }
    }
}

/// 按 Termius 继承层级（主机自身 -> 直接分组 -> 上级分组）就近决策上游认证方式：
/// - 在首个显式配置了认证凭据（密码或私钥）的层级立即收敛，绝不让父分组默认私钥抢占主机自身显式配置的密码；
/// - 若同一决策层同时配置了可导出私钥与密码，则保留私钥为主认证并携带 `fallback_password` 供公钥被拒时自动回退；
/// - 若某层未配置任何认证凭据（如仅覆写用户名或端口），则继续向上一层分组继承。
fn resolve_termius_layer_auth(
    ident_layers: &[Vec<&HashMap<String, V8Val>>],
    key_rows: &[HashMap<String, V8Val>],
    key_idx: &HashMap<String, usize>,
    keys_by_entity: &HashMap<String, TermiusKeyRecord>,
) -> (RealAuthConfig, bool, Option<String>) {
    for layer in ident_layers {
        let mut layer_exportable_key: Option<&TermiusKeyRecord> = None;
        let mut layer_has_unexportable_key = false;
        let mut layer_password: Option<String> = None;

        for ident in layer {
            if layer_exportable_key.is_none()
                && let Some(krow) = deref_row(ident.get("ssh_key"), key_rows, key_idx)
            {
                if let Some(krec) = keys_by_entity.get(&entity_key(krow)) {
                    layer_exportable_key = Some(krec);
                } else {
                    layer_has_unexportable_key = true;
                }
            }
            if layer_password.is_none() {
                let pwd = v8_text(ident.get("password"));
                if !pwd.is_empty() {
                    layer_password = Some(pwd);
                }
            }
        }

        if layer_exportable_key.is_none() && layer_password.is_none() && !layer_has_unexportable_key
        {
            continue;
        }

        if let Some(krec) = layer_exportable_key {
            return match decode_upstream_private_key(&krec.private_key, krec.passphrase.as_deref())
            {
                Ok(_) => (
                    RealAuthConfig::PrivateKey {
                        private_key_pem: krec.private_key.clone(),
                        passphrase: krec.passphrase.clone(),
                        fallback_password: layer_password,
                    },
                    true,
                    None,
                ),
                Err(err) => {
                    if let Some(pwd) = layer_password {
                        (
                            RealAuthConfig::Password { password: pwd },
                            true,
                            Some(format!("Termius 关联私钥解析失败（{}），已回退同层密码认证", err)),
                        )
                    } else {
                        (
                            RealAuthConfig::Password {
                                password: String::new(),
                            },
                            false,
                            Some(format!(
                                "Termius 关联私钥解析失败（{}），已保留现有可用认证配置",
                                err
                            )),
                        )
                    }
                }
            };
        }

        if let Some(pwd) = layer_password {
            let warn = layer_has_unexportable_key.then(|| {
                "该主机在 Termius 关联的私钥不可导出，已优先使用同层密码认证".to_string()
            });
            return (RealAuthConfig::Password { password: pwd }, true, warn);
        }

        return (
            RealAuthConfig::Password {
                password: String::new(),
            },
            false,
            Some(
                "该主机在 Termius 关联的私钥不可导出（可能为硬件钥匙/Secure Enclave），已保留现有可用认证配置"
                    .to_string(),
            ),
        );
    }

    (
        RealAuthConfig::Password {
            password: String::new(),
        },
        false,
        Some("在 Termius 中未检测到本地密码或可导出私钥（可能为硬件钥匙/Secure Enclave）".to_string()),
    )
}

/// 从本地 Termius 数据目录离线读取、全量解析、去重并以 Termius 为准覆盖同步到 AgentGate `EncryptedStorage`
pub fn import_termius_local(
    data_dir_override: Option<&Path>,
    local_key_file: Option<&Path>,
    storage: &EncryptedStorage,
    dry_run: bool,
) -> Result<TermiusImportReport> {
    let data_dir = match data_dir_override {
        Some(p) => p.to_path_buf(),
        None => default_termius_data_dir().ok_or_else(|| {
            anyhow!(
                "未能自动检测到本机 Termius 数据目录，请确认已安装 Termius 或手动选择 Termius 数据/备份目录。"
            )
        })?,
    };
    let leveldb_dir = locate_termius_leveldb(&data_dir)?;
    let raw_tables = read_termius_indexeddb_tables(&leveldb_dir)?;
    let raw_host_rows = raw_tables
        .counts_before_dedup
        .get("hosts")
        .copied()
        .unwrap_or(0);
    let decode_errors_total: usize = raw_tables.decode_errors.values().sum();
    let hosts_decode_errors: usize = raw_tables
        .decode_errors
        .iter()
        .filter(|(k, _)| k.starts_with("hosts:"))
        .map(|(_, v)| *v)
        .sum();
    let leveldb_read_errors = raw_tables.leveldb_read_errors;

    let sample_ct = first_ciphertext_in_tables(&raw_tables.tables);
    let (mut key_b64, key_source) =
        resolve_termius_local_key(local_key_file, sample_ct.as_deref())?;

    let dec_res = TermiusDecryptor::from_base64(&key_b64, true);
    crate::storage::zeroize_string(&mut key_b64);
    let mut dec = dec_res?;
    struct ZeroizingV8Tables(HashMap<String, Vec<HashMap<String, V8Val>>>);
    impl Drop for ZeroizingV8Tables {
        fn drop(&mut self) {
            zeroize_v8_tables(&mut self.0);
        }
    }
    let mut decrypted_guard = ZeroizingV8Tables(HashMap::new());
    for (tname, rows) in raw_tables.tables {
        let out_rows = decrypted_guard.0.entry(tname).or_default();
        out_rows.reserve(rows.len());
        for row in rows {
            match dec.walk_val(V8Val::Object(row))? {
                V8Val::Object(map) => out_rows.push(map),
                _ => unreachable!(),
            }
        }
    }
    let decrypted = &decrypted_guard.0;

    let key_rows = decrypted.get("keys").map(Vec::as_slice).unwrap_or(&[]);
    let ident_rows = decrypted
        .get("ssh_identities")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let cfg_rows = decrypted
        .get("ssh_configs")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let proxy_rows = decrypted.get("proxies").map(Vec::as_slice).unwrap_or(&[]);
    let group_rows = decrypted.get("groups").map(Vec::as_slice).unwrap_or(&[]);
    let host_rows = decrypted.get("hosts").map(Vec::as_slice).unwrap_or(&[]);
    let known_host_rows = decrypted
        .get("known_hosts")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let cfg_ident_links = decrypted
        .get("ssh_config_identities")
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let cfg_ident_shared_links = decrypted
        .get("ssh_config_identities_shared")
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let key_idx = build_row_index(key_rows);
    let ident_idx = build_row_index(ident_rows);
    let cfg_idx = build_row_index(cfg_rows);
    let proxy_idx = build_row_index(proxy_rows);
    let group_idx = build_row_index(group_rows);

    let mut keys_by_entity: HashMap<String, TermiusKeyRecord> = HashMap::new();
    for row in key_rows {
        let mut priv_raw = v8_text(row.get("private_key"));
        if priv_raw.is_empty() {
            continue;
        }
        let pass = v8_text(row.get("passphrase"));
        let normalized_priv = normalize_private_key_pem(&priv_raw);
        crate::storage::zeroize_string(&mut priv_raw);
        keys_by_entity.insert(
            entity_key(row),
            TermiusKeyRecord {
                private_key: normalized_priv,
                passphrase: (!pass.is_empty()).then_some(pass),
            },
        );
    }

    // 新版 Termius 通过 `ssh_config_identities` 及共享表 `ssh_config_identities_shared` 关联配置与凭据；
    // 同一 ssh_config 可能存在多条关联记录，按 (个人关联优先, updated_at 降序) 稳定排序保留全部凭据
    type CfgIdentLink<'a> = (&'a HashMap<String, V8Val>, bool, TermiusTimestampKey);
    let mut identities_by_cfg: HashMap<String, Vec<CfgIdentLink<'_>>> = HashMap::new();
    for (is_personal, links) in [
        (false, cfg_ident_shared_links),
        (true, cfg_ident_links),
    ] {
        for link in links {
            if let Some(cfg_row) = deref_row(link.get("ssh_config"), cfg_rows, &cfg_idx)
                && let Some(ident_row) = deref_row(link.get("identity"), ident_rows, &ident_idx)
            {
                let ts = parse_termius_timestamp(link.get("updated_at"));
                identities_by_cfg
                    .entry(entity_key(cfg_row))
                    .or_default()
                    .push((ident_row, is_personal, ts));
            }
        }
    }
    for links in identities_by_cfg.values_mut() {
        links.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    }

    let resolve_cfg_identities = |cfg: &HashMap<String, V8Val>| -> Vec<&HashMap<String, V8Val>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if let Some(i) = deref_row(cfg.get("identity"), ident_rows, &ident_idx)
            && seen.insert(entity_key(i))
        {
            out.push(i);
        }
        let ek = entity_key(cfg);
        if let Some(links) = identities_by_cfg.get(&ek) {
            for (ident_row, _, _) in links {
                if seen.insert(entity_key(ident_row)) {
                    out.push(*ident_row);
                }
            }
        }
        out
    };

    let mut report = TermiusImportReport {
        leveldb_path: leveldb_dir,
        key_source,
        raw_host_rows,
        deduped_hosts: 0,
        decrypted_fields: dec.decrypted_count,
        decode_errors: decode_errors_total,
        imported: Vec::new(),
        updated: Vec::new(),
        deduped_removed: 0,
        pruned_removed: 0,
        skipped: Vec::new(),
        warnings: Vec::new(),
        dry_run,
    };
    if !leveldb_read_errors.is_empty() {
        report.warnings.push(format!(
            "Termius LevelDB 存在 {} 个文件读取异常（可能正处于后台 Compaction），为防误删已禁用本次旧条目删除裁剪",
            leveldb_read_errors.len()
        ));
    }
    if decode_errors_total > 0 {
        report.warnings.push(format!(
            "Termius IndexedDB 中有 {} 条非标准记录未能反序列化，已自动忽略",
            decode_errors_total
        ));
    }

    // Phase A: 解析全部 Termius 主机并在 Termius 内部按 (real_host, real_port, real_user) 去重（保留最新且信息最全者）
    let mut resolved_by_ep: HashMap<(String, u16, String), ResolvedTermiusHost> = HashMap::new();
    let mut termius_internal_dups = 0usize;

    let normalize_termius_addr = |raw: &str| -> String {
        let expanded = expand_packed_ipv4(raw);
        match expanded
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|inner| inner.parse::<IpAddr>().ok())
        {
            Some(ip) => ip.to_string(),
            None => expanded,
        }
    };

    for row in host_rows {
        let raw_label = v8_text(row.get("label"));
        let real_host = normalize_termius_addr(&v8_text(row.get("address")));
        if real_host.is_empty() {
            let safe_skipped = sanitize_import_display_name(&raw_label, "", "");
            report.skipped.push(format!(
                "主机 `{}` 缺少真实地址，已跳过",
                if raw_label.is_empty() {
                    "(未命名)"
                } else {
                    safe_skipped.as_str()
                }
            ));
            continue;
        }

        // 解析分组继承链: host -> group -> parent_group -> ...
        let mut group_chain: Vec<&HashMap<String, V8Val>> = Vec::new();
        let mut seen_groups: HashSet<String> = HashSet::new();
        let mut cur_group = deref_row(row.get("group"), group_rows, &group_idx);
        while let Some(g) = cur_group {
            let ek = entity_key(g);
            if !seen_groups.insert(ek) {
                break;
            }
            group_chain.push(g);
            cur_group = deref_row(g.get("parent_group"), group_rows, &group_idx);
        }

        let host_cfg = deref_row(row.get("ssh_config"), cfg_rows, &cfg_idx);
        let mut cfgs: Vec<&HashMap<String, V8Val>> = Vec::new();
        if let Some(c) = host_cfg {
            cfgs.push(c);
        }
        for g in &group_chain {
            if let Some(c) = deref_row(g.get("ssh_config"), cfg_rows, &cfg_idx) {
                cfgs.push(c);
            }
        }

        let mut ident_layers: Vec<Vec<&HashMap<String, V8Val>>> = Vec::new();
        let mut host_layer: Vec<&HashMap<String, V8Val>> = Vec::new();
        let mut seen_host_idents: HashSet<String> = HashSet::new();
        if let Some(c) = host_cfg {
            for i in resolve_cfg_identities(c) {
                if seen_host_idents.insert(entity_key(i)) {
                    host_layer.push(i);
                }
            }
        }
        if let Some(i) = deref_row(row.get("identity"), ident_rows, &ident_idx)
            && seen_host_idents.insert(entity_key(i))
        {
            host_layer.push(i);
        }
        if !host_layer.is_empty() {
            ident_layers.push(host_layer);
        }

        for g in &group_chain {
            let mut group_layer: Vec<&HashMap<String, V8Val>> = Vec::new();
            let mut seen_group_idents: HashSet<String> = HashSet::new();
            if let Some(c) = deref_row(g.get("ssh_config"), cfg_rows, &cfg_idx) {
                for i in resolve_cfg_identities(c) {
                    if seen_group_idents.insert(entity_key(i)) {
                        group_layer.push(i);
                    }
                }
            }
            if let Some(i) = deref_row(g.get("identity"), ident_rows, &ident_idx)
                && seen_group_idents.insert(entity_key(i))
            {
                group_layer.push(i);
            }
            if !group_layer.is_empty() {
                ident_layers.push(group_layer);
            }
        }

        let real_port: u16 = cfgs
            .iter()
            .filter_map(|c| v8_text(c.get("port")).parse::<u16>().ok())
            .find(|&p| p > 0)
            .unwrap_or(22);

        let real_user_raw = ident_layers
            .iter()
            .flatten()
            .map(|i| v8_text(i.get("username")))
            .find(|v| !v.is_empty())
            .unwrap_or_default();
        let real_user = if real_user_raw.is_empty() {
            "root".to_string()
        } else {
            real_user_raw
        };

        // 按层就近决策认证方式：主机自身已显式配置密码且无私钥时，绝不向下继承父分组默认私钥；
        // 同层同时配私钥与密码时保留 fallback_password 供公钥被拒后自动回退。
        let (real_auth, has_exportable_auth, auth_warning) =
            resolve_termius_layer_auth(&ident_layers, key_rows, &key_idx, &keys_by_entity);

        // 解析代理（SOCKS5 / HTTP CONNECT 及代理认证凭据）
        let proxy = cfgs
            .iter()
            .find_map(|c| deref_row(c.get("proxycommand"), proxy_rows, &proxy_idx))
            .and_then(|prow| {
                let phost = normalize_termius_addr(&v8_text(prow.get("hostname")));
                let pport: u16 = v8_text(prow.get("port")).parse().ok().filter(|&p| p > 0)?;
                if phost.is_empty() {
                    return None;
                }
                let pident = deref_row(prow.get("identity"), ident_rows, &ident_idx);
                let puser = pident
                    .map(|i| v8_text(i.get("username")))
                    .filter(|s| !s.is_empty());
                let ppass = pident
                    .map(|i| v8_text(i.get("password")))
                    .filter(|s| !s.is_empty());
                let kind = v8_text(prow.get("type")).to_ascii_lowercase();
                if kind.contains("http") {
                    Some(ProxyConfig::HttpConnect {
                        host: phost,
                        port: pport,
                        username: puser,
                        password: ppass,
                    })
                } else {
                    Some(ProxyConfig::Socks5 {
                        host: phost,
                        port: pport,
                        username: puser,
                        password: ppass,
                    })
                }
            })
            .unwrap_or(ProxyConfig::None);

        // 原生分组路径与脱敏安全备注（不再将分组拼接进 label，也不把真实地址/用户名写入 label）
        let raw_group_path: String = group_chain
            .iter()
            .rev()
            .map(|g| v8_text(g.get("label")))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        let group = RelayHost::normalize_group(&raw_group_path);
        let cleaned_alias = sanitize_import_alias_seed_with_context(
            &raw_label,
            &real_host,
            real_port,
            &real_user,
            Some(&proxy),
            "",
        );
        let safe_label = if cleaned_alias.is_empty() {
            "导入自 Termius".to_string()
        } else {
            cleaned_alias
        };
        let display_name = if raw_label.is_empty() {
            "termius-host".to_string()
        } else {
            sanitize_import_display_name_with_context(
                &raw_label,
                &real_host,
                real_port,
                &real_user,
                Some(&proxy),
            )
        };
        let pinned_host_key_openssh =
            find_matching_known_host_key(known_host_rows, &real_host, real_port);

        let ep_key = canonical_endpoint_key(&real_host, real_port, &real_user);
        let candidate = ResolvedTermiusHost {
            termius_id: entity_key(row),
            alias_termius_ids: Vec::new(),
            updated_at: parse_termius_timestamp(row.get("updated_at")),
            raw_label,
            display_name,
            group,
            safe_label,
            real_host,
            real_port,
            real_user,
            real_auth,
            has_exportable_auth,
            proxy,
            pinned_host_key_openssh,
            auth_warning,
        };

        if let Some(prev) = resolved_by_ep.get_mut(&ep_key) {
            termius_internal_dups += 1;
            let cand_rank = (
                candidate.has_exportable_auth,
                !candidate.raw_label.is_empty(),
                !candidate.group.is_empty(),
                &candidate.updated_at,
            );
            let prev_rank = (
                prev.has_exportable_auth,
                !prev.raw_label.is_empty(),
                !prev.group.is_empty(),
                &prev.updated_at,
            );
            if cand_rank >= prev_rank {
                let mut merged_aliases = std::mem::take(&mut prev.alias_termius_ids);
                merged_aliases.push(prev.termius_id.clone());
                let mut winner = candidate;
                winner.alias_termius_ids = merged_aliases;
                *prev = winner;
            } else {
                prev.alias_termius_ids.push(candidate.termius_id);
            }
        } else {
            resolved_by_ep.insert(ep_key, candidate);
        }
    }

    let mut termius_hosts: Vec<ResolvedTermiusHost> = resolved_by_ep.into_values().collect();
    // 按 (分组, 名称) 稳定排序，使同分组主机紧凑归类
    termius_hosts.sort_by(|a, b| {
        a.group
            .to_ascii_lowercase()
            .cmp(&b.group.to_ascii_lowercase())
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
            .then_with(|| a.termius_id.cmp(&b.termius_id))
    });
    report.deduped_hosts = termius_hosts.len();
    if termius_internal_dups > 0 {
        report.warnings.push(format!(
            "Termius 源数据内部存在 {} 条重复 endpoint 记录，已自动去重并保留最新版本",
            termius_internal_dups
        ));
    }

    // Phase A 结束后立即零化内存中的全表解密明文（含所有未导出的私钥/密码/代理凭据，修复 [MED-03] / [LOW-01]）
    drop(keys_by_entity);
    drop(decrypted_guard);

    let (default_bind_host, default_agent_auth_mode) =
        crate::storage::load_import_defaults(storage.base_dir());

    let allow_prune = leveldb_read_errors.is_empty()
        && hosts_decode_errors == 0
        && !termius_hosts.is_empty();

    type MergeOutcome = (TermiusImportReport, Vec<(Uuid, String)>, Vec<RelayHost>);
    // Phase B: 与本地加密仓库原子合并去重，并以 Termius 为权威数据源覆盖更新
    let merge_into_hosts =
        |existing_hosts: &mut Vec<RelayHost>| -> Result<(bool, MergeOutcome)> {
        let mut report = report;
        let mut obsolete_key_files: Vec<(Uuid, String)> = Vec::new();
        let mut sync_key_host_ids: HashSet<Uuid> = HashSet::new();
        let mut used_codenames: HashSet<String> = existing_hosts
            .iter()
            .map(|h| h.codename.to_ascii_lowercase())
            .collect();
        let mut used_ports: HashSet<(String, u16)> = existing_hosts
            .iter()
            .map(|h| (h.local_bind_host.clone(), h.local_port))
            .collect();

        let mut claimed_existing: HashSet<usize> = HashSet::new();
        let mut remove_existing: HashSet<usize> = HashSet::new();
        let mut active_termius_ids: Vec<String> = Vec::new();
        let mut newly_added: Vec<RelayHost> = Vec::new();
        let now = RelayHost::now_str();

        for th in termius_hosts {
            active_termius_ids.push(th.termius_id.clone());
            active_termius_ids.extend(th.alias_termius_ids.iter().cloned());
            let ep_key = canonical_endpoint_key(&th.real_host, th.real_port, &th.real_user);

            let matches_th_id = |hid: &str| -> bool {
                termius_id_matches(hid, &th.termius_id)
                    || th
                        .alias_termius_ids
                        .iter()
                        .any(|aid| termius_id_matches(hid, aid))
            };

            let matching_indices: Vec<usize> = existing_hosts
                .iter()
                .enumerate()
                .filter(|(i, h)| {
                    !claimed_existing.contains(i)
                        && !remove_existing.contains(i)
                        && (h.termius_host_id.as_deref().is_some_and(&matches_th_id)
                            || canonical_endpoint_key(&h.real_host, h.real_port, &h.real_user)
                                == ep_key)
                })
                .map(|(i, _)| i)
                .collect();

            if !matching_indices.is_empty() {
                // 优先保留已有 termius_host_id 匹配的条目，其余重复条目标记删除去重
                let primary_idx = matching_indices
                    .iter()
                    .copied()
                    .find(|&i| {
                        existing_hosts[i]
                            .termius_host_id
                            .as_deref()
                            .is_some_and(|hid| termius_id_matches(hid, &th.termius_id))
                    })
                    .or_else(|| {
                        matching_indices.iter().copied().find(|&i| {
                            existing_hosts[i]
                                .termius_host_id
                                .as_deref()
                                .is_some_and(&matches_th_id)
                        })
                    })
                    .unwrap_or(matching_indices[0]);
                claimed_existing.insert(primary_idx);
                for &dup_idx in &matching_indices {
                    if dup_idx != primary_idx {
                        remove_existing.insert(dup_idx);
                        report.deduped_removed += 1;
                    }
                }

                let target = &mut existing_hosts[primary_idx];
                let endpoint_changed = canonicalize_endpoint_host(&target.real_host)
                    != canonicalize_endpoint_host(&th.real_host)
                    || target.real_port != th.real_port;
                target.termius_host_id = Some(th.termius_id);
                target.real_host = th.real_host;
                target.real_port = th.real_port;
                target.real_user = th.real_user;
                // 若 Termius 侧更新的 real_user 恰好与现有代号重合，先清洗 raw_label 再强制重分配安全代号并迁移本地专用密钥（修复 [MED-04]）
                if target.codename.eq_ignore_ascii_case(&target.real_user) {
                    let old_codename = target.codename.clone();
                    let alias_seed = sanitize_import_alias_seed_with_context(
                        &th.raw_label,
                        &target.real_host,
                        target.real_port,
                        &target.real_user,
                        Some(&th.proxy),
                        "termius-node",
                    );
                    let new_codename = normalize_and_dedup_codename(
                        &alias_seed,
                        &target.real_user,
                        &mut used_codenames,
                    );
                    if !dry_run {
                        obsolete_key_files.push((target.id, old_codename));
                    }
                    target.codename = new_codename;
                    if !dry_run {
                        storage.prepare_dedicated_agent_key_in_memory(target, false)?;
                        sync_key_host_ids.insert(target.id);
                    }
                    report.warnings.push(format!(
                        "[{}] 原代号与 Termius 远端用户名冲突，已自动重命名为 `{}` 以维持身份隔离",
                        target.codename, target.codename
                    ));
                }
                target.group = th.group;
                target.label = th.safe_label;
                target.proxy = th.proxy;
                if th.has_exportable_auth || !host_has_non_empty_auth(&target.real_auth) {
                    target.real_auth = th.real_auth;
                }
                if let Some(pk) = th.pinned_host_key_openssh {
                    target.pinned_host_key_openssh = Some(pk);
                } else if endpoint_changed {
                    target.pinned_host_key_openssh = None;
                } else if let Some(existing_pin) = target.pinned_host_key_openssh.as_deref() {
                    // 清理历史同步遗留的损坏/非合法格式公钥，或将带注释旧记录规范化为标准 `<algo> <base64>`
                    target.pinned_host_key_openssh =
                        crate::ssh_relay::normalize_openssh_host_key(existing_pin)
                            .map(|(_, canonical)| canonical);
                }
                target.updated_at = now.clone();

                if let Some(w) = th.auth_warning {
                    report.warnings.push(format!("[{}] {}", target.codename, w));
                }
                report.updated.push(ImportedHostSummary {
                    codename: target.codename.clone(),
                    original_alias: th.display_name,
                    auth_label: target.real_auth.label(),
                    proxy_badge: target.proxy.redacted_badge_text().to_string(),
                });
                continue;
            }

            // 未命中任何已有条目 -> 作为全新主机导入（严格剥离真实 IP/域名/用户名/非 22 端口/代理信息，修复 [HIGH-02] / [LOW-04]）
            let alias_seed = sanitize_import_alias_seed_with_context(
                &th.raw_label,
                &th.real_host,
                th.real_port,
                &th.real_user,
                Some(&th.proxy),
                "termius-node",
            );
            let codename =
                normalize_and_dedup_codename(&alias_seed, &th.real_user, &mut used_codenames);
            if let Some(w) = th.auth_warning {
                report.warnings.push(format!("[{}] {}", codename, w));
            }

            let bind_host = default_bind_host.clone();
            let local_port = RelayHost::allocate_unique_local_port(&bind_host, &used_ports);
            used_ports.insert((bind_host.clone(), local_port));

            let mut host = RelayHost {
                id: Uuid::new_v4(),
                codename: codename.clone(),
                label: th.safe_label,
                group: th.group,
                local_bind_host: bind_host,
                local_port,
                agent_password: RelayHost::generate_ephemeral_password(),
                real_host: th.real_host,
                real_port: th.real_port,
                real_user: th.real_user,
                real_auth: th.real_auth,
                proxy: th.proxy,
                agent_auth_mode: default_agent_auth_mode,
                dedicated_key_openssh_pem: None,
                pinned_host_key_openssh: th.pinned_host_key_openssh,
                termius_host_id: Some(th.termius_id),
                created_at: now.clone(),
                updated_at: now.clone(),
            };

            if !dry_run {
                storage.prepare_dedicated_agent_key_in_memory(&mut host, false)?;
                sync_key_host_ids.insert(host.id);
            }

            report.imported.push(ImportedHostSummary {
                codename,
                original_alias: th.display_name,
                auth_label: host.real_auth.label(),
                proxy_badge: host.proxy.redacted_badge_text().to_string(),
            });
            newly_added.push(host);
        }

        let is_active_tid = |tid: &str| -> bool {
            active_termius_ids
                .iter()
                .any(|aid| termius_id_matches(tid, aid))
        };

        // 仅在 LevelDB 快照完整、hosts 表无解码错误且结果非空时，清理已在 Termius 中删除的旧同步记录（修复 [HIGH-01]）
        if allow_prune {
            for (i, h) in existing_hosts.iter().enumerate() {
                if remove_existing.contains(&i) || claimed_existing.contains(&i) {
                    continue;
                }
                if let Some(tid) = h.termius_host_id.as_deref()
                    && !is_active_tid(tid)
                {
                    remove_existing.insert(i);
                    report.pruned_removed += 1;
                }
            }
        } else {
            let skipped_prune_count = existing_hosts
                .iter()
                .enumerate()
                .filter(|(i, h)| {
                    !remove_existing.contains(i)
                        && !claimed_existing.contains(i)
                        && h.termius_host_id
                            .as_deref()
                            .is_some_and(|tid| !is_active_tid(tid))
                })
                .count();
            if skipped_prune_count > 0 {
                report.warnings.push(format!(
                    "检测到不完整或空的 Termius 主机快照，已保护性保留 {} 台本地已同步主机（未执行自动删除裁剪）",
                    skipped_prune_count
                ));
            }
        }

        if !remove_existing.is_empty() {
            let mut kept = Vec::with_capacity(existing_hosts.len());
            for (i, h) in existing_hosts.drain(..).enumerate() {
                if remove_existing.contains(&i) {
                    if !dry_run {
                        obsolete_key_files.push((h.id, h.codename.clone()));
                    }
                } else {
                    kept.push(h);
                }
            }
            *existing_hosts = kept;
        }

        existing_hosts.extend(newly_added);

        // Phase C: 全库归一化端点兜底去重（清理历史遗留的同 (canonical_host, port, user) 重复条目；
        // 对纯手动主机保留不同代理路由配置，避免误删用户为同一目标手动建立的直连/备用代理双线路，修复 [MED-04]）
        fn canonical_proxy_dedup_key(proxy: &ProxyConfig) -> (u8, String, u16) {
            match proxy {
                ProxyConfig::None => (0, String::new(), 0),
                ProxyConfig::Socks5 { host, port, .. } => {
                    (1, canonicalize_endpoint_host(host), *port)
                }
                ProxyConfig::HttpConnect { host, port, .. } => {
                    (2, canonicalize_endpoint_host(host), *port)
                }
            }
        }
        let mut vault_ep_groups: HashMap<(String, u16, String), Vec<usize>> = HashMap::new();
        for (i, h) in existing_hosts.iter().enumerate() {
            let key = canonical_endpoint_key(&h.real_host, h.real_port, &h.real_user);
            if !key.0.is_empty() {
                vault_ep_groups.entry(key).or_default().push(i);
            }
        }
        let mut extra_dup_remove: HashSet<usize> = HashSet::new();
        for indices in vault_ep_groups.values() {
            if indices.len() <= 1 {
                continue;
            }
            let has_termius_managed = indices
                .iter()
                .any(|&idx| existing_hosts[idx].termius_host_id.is_some());
            if has_termius_managed {
                let winner = *indices
                    .iter()
                    .max_by_key(|&&idx| {
                        let h = &existing_hosts[idx];
                        (
                            h.termius_host_id.is_some(),
                            host_has_non_empty_auth(&h.real_auth),
                            !h.group.is_empty(),
                            h.pinned_host_key_openssh.is_some(),
                            h.updated_at.as_str(),
                        )
                    })
                    .unwrap();
                for &idx in indices {
                    if idx != winner {
                        extra_dup_remove.insert(idx);
                        report.deduped_removed += 1;
                    }
                }
            } else {
                // 全为手动主机时仅合并同端点且同代理路由的真实重复项，保留异构代理线路
                let mut by_proxy: HashMap<(u8, String, u16), Vec<usize>> = HashMap::new();
                for &idx in indices {
                    by_proxy
                        .entry(canonical_proxy_dedup_key(&existing_hosts[idx].proxy))
                        .or_default()
                        .push(idx);
                }
                for sub_indices in by_proxy.values() {
                    if sub_indices.len() <= 1 {
                        continue;
                    }
                    let winner = *sub_indices
                        .iter()
                        .max_by_key(|&&idx| {
                            let h = &existing_hosts[idx];
                            (
                                host_has_non_empty_auth(&h.real_auth),
                                !h.group.is_empty(),
                                h.pinned_host_key_openssh.is_some(),
                                h.updated_at.as_str(),
                            )
                        })
                        .unwrap();
                    for &idx in sub_indices {
                        if idx != winner {
                            extra_dup_remove.insert(idx);
                            report.deduped_removed += 1;
                        }
                    }
                }
            }
        }
        if !extra_dup_remove.is_empty() {
            let mut kept = Vec::with_capacity(existing_hosts.len());
            for (i, h) in existing_hosts.drain(..).enumerate() {
                if extra_dup_remove.contains(&i) {
                    if !dry_run {
                        obsolete_key_files.push((h.id, h.codename.clone()));
                    }
                } else {
                    kept.push(h);
                }
            }
            *existing_hosts = kept;
        }

        // 零泄漏可读提示：对未自动合并的「同机多账号 / 同指纹多入口 / 非 Termius 手动条目」给出脱敏说明
        let mut by_host_port: BTreeMap<(String, u16), Vec<String>> = BTreeMap::new();
        let mut by_tofu_key: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut local_unmanaged_count = 0usize;
        for h in existing_hosts.iter() {
            if h.termius_host_id.is_none() {
                local_unmanaged_count += 1;
            }
            let chost = canonicalize_endpoint_host(&h.real_host);
            if !chost.is_empty() {
                by_host_port
                    .entry((chost, h.real_port))
                    .or_default()
                    .push(format!("[{}]", h.codename));
            }
            if let Some(pk) = h.pinned_host_key_openssh.as_deref()
                && !pk.trim().is_empty()
            {
                by_tofu_key
                    .entry(pk.trim().to_string())
                    .or_default()
                    .push(format!("[{}]", h.codename));
            }
        }
        let multi_user_groups: Vec<String> = by_host_port
            .values()
            .filter(|v| v.len() > 1)
            .map(|v| v.join(" / "))
            .collect();
        if !multi_user_groups.is_empty() {
            report.warnings.push(format!(
                "同地址同端口存在多 SSH 账号条目（已分别保留）：{}",
                multi_user_groups.join("；")
            ));
        }
        let multi_user_set: HashSet<String> = multi_user_groups.into_iter().collect();
        let shared_tofu_groups: Vec<String> = by_tofu_key
            .values()
            .filter(|v| v.len() > 1)
            .map(|v| v.join(" / "))
            .filter(|label| !multi_user_set.contains(label))
            .collect();
        if !shared_tofu_groups.is_empty() {
            report.warnings.push(format!(
                "检测到相同主机指纹的多入口条目（如 IPv4/IPv6，已分别保留）：{}",
                shared_tofu_groups.join("；")
            ));
        }
        if local_unmanaged_count > 0 {
            report.warnings.push(format!(
                "仓库中另有 {} 台非 Termius 同步的本地/手动主机已保留（如需清理可在「批量管理」中勾选删除）",
                local_unmanaged_count
            ));
        }

        let hosts_to_sync: Vec<RelayHost> = if dry_run || sync_key_host_ids.is_empty() {
            Vec::new()
        } else {
            existing_hosts
                .iter()
                .filter(|h| sync_key_host_ids.contains(&h.id))
                .cloned()
                .collect()
        };
        let changed = !dry_run
            && (!report.imported.is_empty()
                || !report.updated.is_empty()
                || report.deduped_removed > 0
                || report.pruned_removed > 0);
        Ok((changed, (report, obsolete_key_files, hosts_to_sync)))
    };

    if dry_run {
        let mut existing_hosts = storage.load_hosts()?;
        let (_, (report, _, _)) = merge_into_hosts(&mut existing_hosts)?;
        Ok(report)
    } else {
        let (report, obsolete_key_files, hosts_to_sync) =
            storage.transact_hosts(merge_into_hosts)?;
        // 仅在 vault.enc 事务提交成功后同步新增/重命名主机的磁盘专用密钥并清理旧密钥文件（修复 [MED-04] / [LOW-01]）
        for host in &hosts_to_sync {
            storage.sync_dedicated_key_file(host)?;
        }
        for (hid, cname) in obsolete_key_files {
            storage.remove_dedicated_key_file(&hid, &cname);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AgentAuthMode;
    use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};

    fn write_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_utf16_be(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_be_bytes());
        }
        out
    }

    /// 极简 Snappy Literal 压缩编码（供测试验证 LevelDB 块解压与 Blink 0xFF 0x11 0x02 包装）
    fn snappy_compress_literals_and_repeat(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_varint(&mut out, input.len() as u64);
        let mut pos = 0usize;
        while pos < input.len() {
            let chunk = (input.len() - pos).min(60);
            out.push(((chunk - 1) as u8) << 2);
            out.extend_from_slice(&input[pos..pos + chunk]);
            pos += chunk;
        }
        out
    }

    fn encode_v8_object(fields: &[(&str, V8Val)]) -> Vec<u8> {
        fn enc_str(out: &mut Vec<u8>, s: &str) {
            out.push(b'"');
            write_varint(out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        fn enc_val(out: &mut Vec<u8>, v: &V8Val) {
            match v {
                V8Val::Undefined => out.push(b'_'),
                V8Val::Null => out.push(b'0'),
                V8Val::Bool(true) => out.push(b'T'),
                V8Val::Bool(false) => out.push(b'F'),
                V8Val::Int(i) => {
                    out.push(b'I');
                    let zz = ((*i << 1) ^ (*i >> 63)) as u64;
                    write_varint(out, zz);
                }
                V8Val::Float(f) => {
                    out.push(b'N');
                    out.extend_from_slice(&f.to_le_bytes());
                }
                V8Val::String(s) => {
                    if s.is_ascii() {
                        enc_str(out, s);
                    } else {
                        out.push(b'c');
                        let utf16: Vec<u8> =
                            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
                        write_varint(out, utf16.len() as u64);
                        out.extend_from_slice(&utf16);
                    }
                }
                V8Val::Object(map) => {
                    out.push(b'o');
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort();
                    for k in &keys {
                        enc_str(out, k);
                        enc_val(out, &map[*k]);
                    }
                    out.push(b'{');
                    write_varint(out, keys.len() as u64);
                }
                V8Val::Array(arr) => {
                    out.push(b'A');
                    write_varint(out, arr.len() as u64);
                    for item in arr {
                        enc_val(out, item);
                    }
                    out.push(b'$');
                    write_varint(out, 0);
                    write_varint(out, arr.len() as u64);
                }
                V8Val::Bytes(b) => {
                    out.push(b'B');
                    write_varint(out, b.len() as u64);
                    out.extend_from_slice(b);
                }
            }
        }
        let mut out = vec![0xff, 15]; // V8 version 15
        out.push(b'o');
        for (k, v) in fields {
            enc_str(&mut out, k);
            enc_val(&mut out, v);
        }
        out.push(b'{');
        write_varint(&mut out, fields.len() as u64);
        out
    }

    fn wrap_idb_value(v8_bytes: &[u8], use_snappy: bool) -> Vec<u8> {
        // Blink version 20 + V8 bytes
        let mut blink = vec![0xff, 20];
        blink.extend_from_slice(v8_bytes);
        let payload = if use_snappy {
            let mut wrapped = vec![0xff, 0x11, 0x02];
            wrapped.extend_from_slice(&snappy_compress_literals_and_repeat(&blink));
            wrapped
        } else {
            blink
        };
        let mut out = Vec::new();
        write_varint(&mut out, 1); // IDB value version
        out.extend_from_slice(&payload);
        out
    }

    fn build_ldb_file(entries: &[(Vec<u8>, u64, bool, Vec<u8>)], compress: bool) -> Vec<u8> {
        let mut sorted: Vec<(Vec<u8>, Vec<u8>)> = entries
            .iter()
            .map(|(uk, seq, live, val)| {
                let mut ik = uk.clone();
                let tag = (*seq << 8) | u64::from(*live);
                ik.extend_from_slice(&tag.to_le_bytes());
                (ik, val.clone())
            })
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));

        let build_block = |items: &[(Vec<u8>, Vec<u8>)]| -> Vec<u8> {
            let mut blk = Vec::new();
            for (k, v) in items {
                write_varint(&mut blk, 0); // shared = 0
                write_varint(&mut blk, k.len() as u64);
                write_varint(&mut blk, v.len() as u64);
                blk.extend_from_slice(k);
                blk.extend_from_slice(v);
            }
            blk.extend_from_slice(&0u32.to_le_bytes()); // restart[0] = 0
            blk.extend_from_slice(&1u32.to_le_bytes()); // num_restarts = 1
            blk
        };

        let raw_data_blk = build_block(&sorted);
        let (data_payload, comp_byte) = if compress {
            (snappy_compress_literals_and_repeat(&raw_data_blk), 1u8)
        } else {
            (raw_data_blk, 0u8)
        };

        let mut file = Vec::new();
        let data_off = 0u64;
        let data_len = data_payload.len() as u64;
        file.extend_from_slice(&data_payload);
        file.push(comp_byte);
        file.extend_from_slice(&0u32.to_le_bytes()); // dummy crc

        let mut handle_val = Vec::new();
        write_varint(&mut handle_val, data_off);
        write_varint(&mut handle_val, data_len);
        let last_key = sorted
            .last()
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| b"z".to_vec());
        let index_blk = build_block(&[(last_key, handle_val)]);
        let index_off = file.len() as u64;
        let index_len = index_blk.len() as u64;
        file.extend_from_slice(&index_blk);
        file.push(0); // uncompressed index
        file.extend_from_slice(&0u32.to_le_bytes());

        let mut footer = Vec::new();
        write_varint(&mut footer, 0); // metaindex off
        write_varint(&mut footer, 0); // metaindex len
        write_varint(&mut footer, index_off);
        write_varint(&mut footer, index_len);
        footer.resize(40, 0);
        footer.extend_from_slice(&LDB_MAGIC.to_le_bytes());
        file.extend_from_slice(&footer);
        file
    }

    fn build_log_file(seq: u64, ops: &[(bool, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut batch = Vec::new();
        batch.extend_from_slice(&seq.to_le_bytes());
        batch.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        for (live, k, v) in ops {
            batch.push(u8::from(*live));
            write_varint(&mut batch, k.len() as u64);
            batch.extend_from_slice(k);
            if *live {
                write_varint(&mut batch, v.len() as u64);
                batch.extend_from_slice(v);
            }
        }
        let mut log = Vec::new();
        log.extend_from_slice(&0u32.to_le_bytes()); // crc
        log.extend_from_slice(&(batch.len() as u16).to_le_bytes());
        log.push(1); // Full record
        log.extend_from_slice(&batch);
        log
    }

    #[test]
    fn test_poly1305_rfc8439_and_nacl_secretbox_official_vectors() {
        // 1) RFC 8439 Section 2.5.2 Poly1305 official vector
        let rfc_key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let rfc_msg = b"Cryptographic Forum Research Group";
        let rfc_expected: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        assert_eq!(poly1305_mac(&rfc_key, rfc_msg), rfc_expected);

        // 2) Official NaCl crypto_secretbox test vector (tests/secretbox.c)
        let key: [u8; 32] = [
            0x1b, 0x27, 0x55, 0x64, 0x73, 0xe9, 0x85, 0xd4, 0x62, 0xcd, 0x51, 0x19, 0x7a, 0x9a,
            0x46, 0xc7, 0x60, 0x09, 0x54, 0x9e, 0xac, 0x64, 0x74, 0xf2, 0x06, 0xc4, 0xee, 0x08,
            0x44, 0xf6, 0x83, 0x89,
        ];
        let nonce: [u8; 24] = [
            0x69, 0x69, 0x6e, 0xe9, 0x55, 0xb6, 0x2b, 0x73, 0xcd, 0x62, 0xbd, 0xa8, 0x75, 0xfc,
            0x73, 0xd6, 0x82, 0x19, 0xe0, 0x03, 0x6b, 0x7a, 0x0b, 0x37,
        ];
        let msg: [u8; 131] = [
            0xbe, 0x07, 0x5f, 0xc5, 0x3c, 0x81, 0xf2, 0xd5, 0xcf, 0x14, 0x13, 0x16, 0xeb, 0xeb,
            0x0c, 0x7b, 0x52, 0x28, 0xc5, 0x2a, 0x4c, 0x62, 0xcb, 0xd4, 0x4b, 0x66, 0x84, 0x9b,
            0x64, 0x24, 0x4f, 0xfc, 0xe5, 0xec, 0xba, 0xaf, 0x33, 0xbd, 0x75, 0x1a, 0x1a, 0xc7,
            0x28, 0xd4, 0x5e, 0x6c, 0x61, 0x29, 0x6c, 0xdc, 0x3c, 0x01, 0x23, 0x35, 0x61, 0xf4,
            0x1d, 0xb6, 0x6c, 0xce, 0x31, 0x4a, 0xdb, 0x31, 0x0e, 0x3b, 0xe8, 0x25, 0x0c, 0x46,
            0xf0, 0x6d, 0xce, 0xea, 0x3a, 0x7f, 0xa1, 0x34, 0x80, 0x57, 0xe2, 0xf6, 0x55, 0x6a,
            0xd6, 0xb1, 0x31, 0x8a, 0x02, 0x4a, 0x83, 0x8f, 0x21, 0xaf, 0x1f, 0xde, 0x04, 0x89,
            0x77, 0xeb, 0x48, 0xf5, 0x9f, 0xfd, 0x49, 0x24, 0xca, 0x1c, 0x60, 0x90, 0x2e, 0x52,
            0xf0, 0xa0, 0x89, 0xbc, 0x76, 0x89, 0x70, 0x40, 0xe0, 0x82, 0xf9, 0x37, 0x76, 0x38,
            0x48, 0x64, 0x5e, 0x07, 0x05,
        ];
        let expected_box: [u8; 147] = [
            0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5, 0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33,
            0x05, 0xd9, 0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
            0x32, 0xfc, 0x76, 0xce, 0x48, 0x33, 0x2e, 0xa7, 0x16, 0x4d, 0x96, 0xa4, 0x47, 0x6f,
            0xb8, 0xc5, 0x31, 0xa1, 0x18, 0x6a, 0xc0, 0xdf, 0xc1, 0x7c, 0x98, 0xdc, 0xe8, 0x7b,
            0x4d, 0xa7, 0xf0, 0x11, 0xec, 0x48, 0xc9, 0x72, 0x71, 0xd2, 0xc2, 0x0f, 0x9b, 0x92,
            0x8f, 0xe2, 0x27, 0x0d, 0x6f, 0xb8, 0x63, 0xd5, 0x17, 0x38, 0xb4, 0x8e, 0xee, 0xe3,
            0x14, 0xa7, 0xcc, 0x8a, 0xb9, 0x32, 0x16, 0x45, 0x48, 0xe5, 0x26, 0xae, 0x90, 0x22,
            0x43, 0x68, 0x51, 0x7a, 0xcf, 0xea, 0xbd, 0x6b, 0xb3, 0x73, 0x2b, 0xc0, 0xe9, 0xda,
            0x99, 0x83, 0x2b, 0x61, 0xca, 0x01, 0xb6, 0xde, 0x56, 0x24, 0x4a, 0x9e, 0x88, 0xd5,
            0xf9, 0xb3, 0x79, 0x73, 0xf6, 0x22, 0xa4, 0x3d, 0x14, 0xa6, 0x59, 0x9b, 0x1f, 0x65,
            0x4c, 0xb4, 0x5a, 0x74, 0xe3, 0x55, 0xa5,
        ];
        assert_eq!(secretbox_seal(&key, &nonce, &msg), expected_box);
        assert_eq!(secretbox_open(&key, &nonce, &expected_box).unwrap(), msg);

        // 篡改密文或错误密钥必须失败
        let mut bad_box = expected_box;
        bad_box[20] ^= 0x01;
        assert!(secretbox_open(&key, &nonce, &bad_box).is_err());

        // 验证 Termius 0x0401 空字符串密文解密为 Ok("")（Trap 2）
        let empty_ct = seal_termius_field(&key, &nonce, "");
        assert!(is_termius_envelope(&empty_ct));
        let mut dec = TermiusDecryptor::from_base64(&BASE64.encode(&key), true).unwrap();
        assert_eq!(dec.decrypt_str(&empty_ct).unwrap(), "");
        assert_eq!(dec.decrypted_count, 1);

        // 未知版本头在严格模式下必须报错
        let mut unknown_hdr = vec![0x05, 0x02];
        unknown_hdr.extend_from_slice(&[0xaa; 50]);
        assert!(dec.decrypt_str(&BASE64.encode(&unknown_hdr)).is_err());
    }

    #[test]
    fn test_snappy_copy_overlap_and_packed_ipv4_and_windows_blob_decode() {
        // RLE 重叠 copy: literal "ab" + copy(len=6, offset=2) => "abababab"
        let encoded = vec![8, 0x04, b'a', b'b', ((6 - 4) << 2) | 1, 2];
        assert_eq!(snappy_decompress(&encoded).unwrap(), b"abababab");

        assert_eq!(expand_packed_ipv4("3221226008"), "192.0.2.24");
        assert_eq!(expand_packed_ipv4("ssh.example.com"), "ssh.example.com");
        assert_eq!(expand_packed_ipv4("99999999999"), "99999999999");

        let key_b64 = BASE64.encode(&[0x42u8; 32]);
        let utf16_bytes: Vec<u8> = key_b64.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(
            decode_windows_cred_blob(key_b64.as_bytes()).unwrap(),
            (key_b64.clone(), "utf-8")
        );
        assert_eq!(
            decode_windows_cred_blob(&utf16_bytes).unwrap(),
            (key_b64, "utf-16-le")
        );
    }

    #[test]
    fn test_termius_leveldb_indexeddb_full_offline_import_e2e() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let termius_dir = tmp.path().join("Termius");
        let ldb_dir = termius_dir
            .join("IndexedDB")
            .join("file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let key = [0x7au8; 32];
        let nonce = [0x11u8; 24];
        let key_file = tmp.path().join("localkey.txt");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();

        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let priv_pem = priv_key.to_openssh(LineEnding::LF).unwrap().to_string();
        let server_pub = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .to_openssh()
            .unwrap();

        let enc = |s: &str| V8Val::String(seal_termius_field(&key, &nonce, s));
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(i) = id {
                m.insert("id".to_string(), V8Val::Int(i));
            }
            if let Some(l) = lid {
                m.insert("local_id".to_string(), V8Val::Int(l));
            }
            V8Val::Object(m)
        };

        let mut ldb_entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = Vec::new();
        let mut seq = 1u64;
        let dbs = [
            (1u64, "hosts"),
            (2, "keys"),
            (3, "ssh_identities"),
            (4, "ssh_configs"),
            (5, "proxies"),
            (6, "groups"),
            (7, "known_hosts"),
            (8, "ssh_config_identities"),
        ];
        for (db_id, name) in dbs {
            // GlobalMetadata: db name -> db_id
            let mut gk = vec![0, 0, 0, 0, 0xc9];
            let origin = "file__0";
            write_varint(&mut gk, origin.len() as u64);
            gk.extend_from_slice(&encode_utf16_be(origin));
            write_varint(&mut gk, name.len() as u64);
            gk.extend_from_slice(&encode_utf16_be(name));
            ldb_entries.push((gk, seq, true, vec![db_id as u8]));
            seq += 1;

            // ObjectStoreMetadata: store 1 -> name
            let mut sk = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut sk, 1);
            sk.push(0); // StoreName
            ldb_entries.push((sk, seq, true, encode_utf16_be("records")));
            seq += 1;
        }

        let make_row_key = |db_id: u64, num_key: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3); // IdbKeyType::Number
            k.extend_from_slice(&num_key.to_le_bytes());
            k
        };

        // keys (db 2): id=10 -> Ed25519 私钥
        ldb_entries.push((
            make_row_key(2, 10.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(10)),
                    ("label", enc("Prod Key")),
                    ("private_key", enc(&priv_pem)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // ssh_identities (db 3):
        // id=20 -> 组共享密钥身份 (ubuntu + key 10)
        // id=21 -> 代理认证身份 (puser / ppass)
        // id=22 -> 独立密码身份 (ops / SuperSecret#9)
        ldb_entries.push((
            make_row_key(3, 20.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(20)),
                    ("username", enc("ubuntu")),
                    ("ssh_key", obj_ref(Some(10), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                true, // Snappy 压缩包装测试
            ),
        ));
        seq += 1;
        ldb_entries.push((
            make_row_key(3, 21.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(21)),
                    ("username", enc("puser")),
                    ("password", enc("ppass")),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;
        ldb_entries.push((
            make_row_key(3, 22.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(22)),
                    ("username", enc("ops")),
                    ("password", enc("SuperSecret#9")),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // proxies (db 5): id=30 -> SOCKS5 代理带认证
        ldb_entries.push((
            make_row_key(5, 30.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(30)),
                    ("type", V8Val::String("socks5".into())),
                    ("hostname", enc("127.0.0.1")),
                    ("port", V8Val::Int(1080)),
                    ("identity", obj_ref(Some(21), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // ssh_configs (db 4):
        // id=40 -> 根组配置 (port=2222, proxy=30; identity 通过 ssh_config_identities 关联 id=20)
        // id=41 -> 主机 1 自身配置（不设 port/identity，验证向上继承组配置）
        // local_id=145 -> 未同步主机 2 的配置（id=Undefined，靠 record_key 145.0 关联）
        ldb_entries.push((
            make_row_key(4, 40.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(40)),
                    ("port", V8Val::Int(2222)),
                    ("proxycommand", obj_ref(Some(30), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;
        ldb_entries.push((
            make_row_key(4, 41.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(41)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;
        ldb_entries.push((
            make_row_key(4, 145.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Undefined),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(22), None)),
                    ("updated_at", V8Val::String("2026-01-02".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // ssh_config_identities (db 8): cfg 40 -> identity 20
        ldb_entries.push((
            make_row_key(8, 1.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("ssh_config", obj_ref(Some(40), None)),
                    ("identity", obj_ref(Some(20), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // groups (db 6): 嵌套分组 Prod(50) -> Web(51)
        ldb_entries.push((
            make_row_key(6, 50.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(50)),
                    ("label", enc("Prod")),
                    ("ssh_config", obj_ref(Some(40), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;
        ldb_entries.push((
            make_row_key(6, 51.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(51)),
                    ("label", enc("Web")),
                    ("parent_group", obj_ref(Some(50), None)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // known_hosts (db 7): 匹配 [192.0.2.24]:2222
        ldb_entries.push((
            make_row_key(7, 1.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("hostnames", enc("[192.0.2.24]:2222")),
                    ("key", enc(&server_pub)),
                    ("updated_at", V8Val::String("2026-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // hosts (db 1):
        // - id=100 旧版本（应在 .log 中被新版本覆盖，验证多代去重 Trap 1）
        // - id=101 已在 .log 中被删除（验证 LevelDB tombstone）
        ldb_entries.push((
            make_row_key(1, 100.0),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(100)),
                    ("label", enc("Old Web Name")),
                    ("address", enc("10.0.0.1")),
                    ("group", obj_ref(Some(51), None)),
                    ("ssh_config", obj_ref(Some(41), None)),
                    ("updated_at", V8Val::String("2025-01-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;
        let deleted_host_key = make_row_key(1, 101.0);
        ldb_entries.push((
            deleted_host_key.clone(),
            seq,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(101)),
                    ("label", enc("Deleted Host")),
                    ("address", enc("10.9.9.9")),
                    ("updated_at", V8Val::String("2025-05-01".into())),
                ]),
                false,
            ),
        ));
        seq += 1;

        // 写入 Snappy 压缩的 000001.ldb
        fs::write(ldb_dir.join("000001.ldb"), build_ldb_file(&ldb_entries, true)).unwrap();

        // 写入 000002.log：
        // 1) id=100 新一代记录（使用压缩 32 位 IPv4 `3221226008` = 192.0.2.24）
        // 2) 未同步主机 local_id=145（id=Undefined, label=加密空串, address=10.20.30.40）
        // 3) 删除 id=101 的 tombstone
        let log_ops = vec![
            (
                true,
                make_row_key(1, 200.0),
                wrap_idb_value(
                    &encode_v8_object(&[
                        ("id", V8Val::Int(100)),
                        ("label", enc("API Edge 01")),
                        ("address", enc("3221226008")),
                        ("group", obj_ref(Some(51), None)),
                        ("ssh_config", obj_ref(Some(41), None)),
                        ("updated_at", V8Val::String("2026-06-01".into())),
                    ]),
                    true,
                ),
            ),
            (
                true,
                make_row_key(1, 145.0),
                wrap_idb_value(
                    &encode_v8_object(&[
                        ("id", V8Val::Undefined),
                        ("label", enc("")),
                        ("address", enc("10.20.30.40")),
                        ("ssh_config", obj_ref(None, Some(145))),
                        ("updated_at", V8Val::String("2026-06-02".into())),
                    ]),
                    false,
                ),
            ),
            (false, deleted_host_key, Vec::new()),
        ];
        fs::write(ldb_dir.join("000002.log"), build_log_file(seq + 10, &log_ops)).unwrap();

        // 预先写入两条与 Termius 冲突的旧重复记录（旧密码/旧分组/无代理）以及一条纯手工维护的主机
        let storage = EncryptedStorage::new_in_dir(tmp.path().join("agentgate_data")).unwrap();
        let mut stale_primary = RelayHost::new_template(0);
        stale_primary.codename = "existing-edge".to_string();
        stale_primary.label = "旧备注".to_string();
        stale_primary.group = "OldGroup".to_string();
        stale_primary.real_host = "192.0.2.24".to_string();
        stale_primary.real_port = 2222;
        stale_primary.real_user = "ubuntu".to_string();
        stale_primary.real_auth = RealAuthConfig::Password {
            password: "stale-password".to_string(),
        };
        stale_primary.proxy = ProxyConfig::None;
        let saved_local_port = stale_primary.local_port;
        let saved_local_pwd = stale_primary.agent_password.clone();

        let mut stale_dup = RelayHost::new_template(1);
        stale_dup.codename = "dup-edge".to_string();
        stale_dup.real_host = "192.0.2.24".to_string();
        stale_dup.real_port = 2222;
        stale_dup.real_user = "ubuntu".to_string();

        let mut manual_host = RelayHost::new_template(2);
        manual_host.codename = "manual-box".to_string();
        manual_host.group = "Manual".to_string();
        manual_host.real_host = "198.51.100.77".to_string();
        manual_host.real_port = 22;
        manual_host.real_user = "admin".to_string();
        storage
            .save_hosts(&[stale_primary, stale_dup, manual_host])
            .unwrap();

        // 执行全量离线同步（去重并以 Termius 为准覆盖）
        let report =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report.deduped_hosts, 2);
        assert_eq!(report.imported.len(), 1); // 10.20.30.40 新增
        assert_eq!(report.updated.len(), 1); // 192.0.2.24 以 Termius 为准覆盖
        assert_eq!(report.deduped_removed, 1); // dup-edge 去重移除

        let hosts = storage.load_hosts().unwrap();
        assert_eq!(hosts.len(), 3); // 2 台 Termius + 1 台手工主机

        // 192.0.2.24 保留原本地代号/固定端口/本地密码，但分组/备注/私钥/代理/TOFU 全量以 Termius 为准覆盖
        let h1 = hosts.iter().find(|h| h.real_host == "192.0.2.24").expect("h1");
        assert_eq!(h1.codename, "existing-edge");
        assert_eq!(h1.local_port, saved_local_port);
        assert_eq!(h1.agent_password, saved_local_pwd);
        assert_eq!(h1.group, "Prod/Web");
        assert_eq!(h1.label, "API Edge 01");
        assert_eq!(h1.real_port, 2222);
        assert_eq!(h1.real_user, "ubuntu");
        assert!(matches!(h1.real_auth, RealAuthConfig::PrivateKey { .. }));
        assert_eq!(h1.pinned_host_key_openssh.as_deref(), Some(server_pub.as_str()));
        assert!(matches!(
            &h1.proxy,
            ProxyConfig::Socks5 {
                host,
                port: 1080,
                username: Some(u),
                password: Some(p),
            } if host == "127.0.0.1" && u == "puser" && p == "ppass"
        ));

        let h2 = hosts.iter().find(|h| h.real_host == "10.20.30.40").expect("h2");
        assert_eq!(h2.codename, "termius-node");
        assert_eq!(h2.group, "");
        assert_eq!(h2.label, "导入自 Termius");
        assert_eq!(h2.real_port, 22);
        assert_eq!(h2.real_user, "ops");
        assert!(matches!(
            &h2.real_auth,
            RealAuthConfig::Password { password } if password == "SuperSecret#9"
        ));

        // 手工主机未受影响
        assert!(hosts.iter().any(|h| h.codename == "manual-box" && h.group == "Manual"));

        // 二次同步验证：Termius 中删除 local_id=145 且改了 id=100 的地址 -> 精准按 termius_host_id 更新并清理已删节点
        let log_ops_v2 = vec![
            (
                true,
                make_row_key(1, 200.0),
                wrap_idb_value(
                    &encode_v8_object(&[
                        ("id", V8Val::Int(100)),
                        ("label", enc("API Edge Renamed")),
                        ("address", enc("192.0.2.99")),
                        ("group", obj_ref(Some(50), None)), // 改到父组 Prod
                        ("ssh_config", obj_ref(Some(41), None)),
                        ("updated_at", V8Val::String("2026-07-01".into())),
                    ]),
                    false,
                ),
            ),
            (false, make_row_key(1, 145.0), Vec::new()),
        ];
        fs::write(ldb_dir.join("000003.log"), build_log_file(seq + 30, &log_ops_v2)).unwrap();

        let report2 =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report2.imported.len(), 0);
        assert_eq!(report2.updated.len(), 1);
        assert_eq!(report2.pruned_removed, 1);

        let hosts2 = storage.load_hosts().unwrap();
        assert_eq!(hosts2.len(), 2); // 1 台 Termius + 1 台手工主机
        let h1_updated = hosts2
            .iter()
            .find(|h| h.codename == "existing-edge")
            .expect("h1 updated in place");
        assert_eq!(h1_updated.real_host, "192.0.2.99");
        assert_eq!(h1_updated.group, "Prod");
        assert_eq!(h1_updated.label, "API Edge Renamed");
        assert!(h1_updated.pinned_host_key_openssh.is_none()); // 地址变更后清除旧 TOFU

        // 三次同步验证：若 Termius 侧将远端用户名修改为恰好等于现有 codename (`existing-edge`)，
        // 必须自动重分配安全代号以维持 `codename != real_user` 隔离不变量
        let log_ops_v3 = vec![(
            true,
            make_row_key(3, 20.0),
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(20)),
                    ("username", enc("existing-edge")),
                    ("ssh_key", obj_ref(Some(10), None)),
                    ("updated_at", V8Val::String("2026-08-01".into())),
                ]),
                false,
            ),
        )];
        fs::write(ldb_dir.join("000004.log"), build_log_file(seq + 60, &log_ops_v3)).unwrap();
        let report3 =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report3.updated.len(), 1);
        assert!(report3.warnings.iter().any(|w| w.contains("身份隔离")));
        let hosts3 = storage.load_hosts().unwrap();
        let h1_rotated = hosts3
            .iter()
            .find(|h| h.real_host == "192.0.2.99")
            .expect("h1 still tracked");
        assert!(h1_rotated.termius_host_id.is_some());
        assert_eq!(h1_rotated.real_user, "existing-edge");
        assert!(
            !h1_rotated.codename.eq_ignore_ascii_case(&h1_rotated.real_user),
            "codename must never equal real_user after Termius in-place sync"
        );
        assert!(
            !h1_rotated.codename.eq_ignore_ascii_case("agent"),
            "codename must never equal reserved name `agent`"
        );
        assert!(
            RelayHost::validate_loopback_bind_host(&h1_rotated.local_bind_host).is_ok(),
            "synced host bind_host must remain strict loopback"
        );
    }

    #[test]
    fn test_v8_reader_rejects_oversized_dense_array_without_oom() {
        let mut payload = vec![0xFF, 15, b'A'];
        write_varint(&mut payload, 500_000);
        let mut dec = V8Deserializer::new(&payload).expect("valid v8 header");
        let err = dec
            .read_object()
            .expect_err("oversized V8 dense array must fail");
        assert!(err.to_string().contains("超过上限"));
    }

    #[test]
    fn test_find_matching_known_host_key_canonicalizes_filters_and_ranks() {
        use russh::keys::ssh_key::EcdsaCurve;

        let ed = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let ecdsa = PrivateKey::random(
            &mut rand::rng(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let ed_pub = ed.public_key().to_openssh().unwrap();
        let ecdsa_pub = ecdsa.public_key().to_openssh().unwrap();
        let ecdsa_b64 = ecdsa_pub.split_whitespace().nth(1).unwrap().to_string();

        let make_kh = |hostnames: &str, key: &str, marker: &str, updated_at: &str| {
            let mut m = HashMap::new();
            m.insert("hostnames".to_string(), V8Val::String(hostnames.to_string()));
            m.insert("key".to_string(), V8Val::String(key.to_string()));
            m.insert("marker".to_string(), V8Val::String(marker.to_string()));
            m.insert(
                "updated_at".to_string(),
                V8Val::String(updated_at.to_string()),
            );
            m
        };

        // 1. 仅含损坏格式或 @revoked 标记时，不得强行绑定无效指纹
        let only_bad = vec![
            make_kh("150.138.73.61", "not-a-valid-openssh-key", "", "2026-01-01"),
            make_kh("150.138.73.61", &ed_pub, "@revoked", "2026-02-01"),
        ];
        assert!(find_matching_known_host_key(&only_bad, "150.138.73.61", 22).is_none());

        // 2. 带尾注释的 ECDSA 与裸 Base64 wire 格式均可解析并规范化为无注释 `<algo> <base64>`
        let with_comment = vec![make_kh(
            "150.138.73.61",
            &format!("{} root@oldbox", ecdsa_pub),
            "",
            "2026-03-01",
        )];
        assert_eq!(
            find_matching_known_host_key(&with_comment, "150.138.73.61", 22).as_deref(),
            Some(ecdsa_pub.as_str())
        );

        let raw_b64_row = vec![make_kh("[150.138.73.61]:2222", &ecdsa_b64, "", "2026-03-01")];
        assert_eq!(
            find_matching_known_host_key(&raw_b64_row, "150.138.73.61", 2222).as_deref(),
            Some(ecdsa_pub.as_str())
        );

        // 3. 同时间戳多算法并存时优先选现代 ssh-ed25519；新时间戳则以最新重装后的密钥为准
        let same_ts = vec![
            make_kh("150.138.73.61", &ecdsa_pub, "", "2026-05-01"),
            make_kh("150.138.73.61", &ed_pub, "", "2026-05-01"),
        ];
        assert_eq!(
            find_matching_known_host_key(&same_ts, "150.138.73.61", 22).as_deref(),
            Some(ed_pub.as_str())
        );

        let newer_ecdsa = vec![
            make_kh("150.138.73.61", &ed_pub, "", "2025-01-01"),
            make_kh("150.138.73.61", &ecdsa_pub, "", "2026-09-01"),
        ];
        assert_eq!(
            find_matching_known_host_key(&newer_ecdsa, "150.138.73.61", 22).as_deref(),
            Some(ecdsa_pub.as_str())
        );

        // 4. 混合时间戳格式（2025 ISO 字符串 vs 2026 Unix 毫秒时间戳 / 秒级时间戳）必须按真实时间比较，而非 ASCII 字典序
        let mut mixed_iso = make_kh("150.138.73.61", &ed_pub, "", "2025-01-01T00:00:00Z");
        mixed_iso.insert("id".to_string(), V8Val::Int(1));
        let mut mixed_ms = make_kh("150.138.73.61", &ecdsa_pub, "", "");
        mixed_ms.insert("updated_at".to_string(), V8Val::Float(1_780_000_000_000.0)); // 2026-05-28
        assert_eq!(
            find_matching_known_host_key(&[mixed_iso, mixed_ms], "150.138.73.61", 22).as_deref(),
            Some(ecdsa_pub.as_str()),
            "newer epoch-ms timestamp must beat older ISO string despite ASCII '1' < '2'"
        );
    }

    #[test]
    fn test_idb_nested_array_key_depth_limit_and_mixed_timestamp_dedup() {
        // 深度超过 MAX_IDB_KEY_DEPTH 的嵌套数组键必须快速报错而非栈溢出
        let mut nested = Vec::new();
        for _ in 0..32 {
            nested.push(4u8); // Array key
            nested.push(1u8); // count = 1
        }
        nested.push(0u8); // Null leaf
        let err = decode_idb_key(&nested).expect_err("excessive nested IDB key must fail");
        assert!(err.to_string().contains("嵌套深度超过上限"));

        // dedup_latest_rows: 秒级 (9位/10位) 与毫秒级 (13位) 数值及 ISO 字符串混合比较
        let mut old_iso = HashMap::new();
        old_iso.insert("id".to_string(), V8Val::Int(42));
        old_iso.insert("label".to_string(), V8Val::String("old".to_string()));
        old_iso.insert(
            "updated_at".to_string(),
            V8Val::String("2025-01-01T00:00:00Z".to_string()),
        );
        let mut new_epoch = HashMap::new();
        new_epoch.insert("id".to_string(), V8Val::Int(42));
        new_epoch.insert("label".to_string(), V8Val::String("new".to_string()));
        new_epoch.insert("updated_at".to_string(), V8Val::Int(1_780_000_000)); // 2026-05-28 (sec)

        let deduped = dedup_latest_rows(vec![old_iso, new_epoch]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(v8_text(deduped[0].get("label")), "new");
    }

    #[test]
    fn test_termius_layer_nearest_auth_prevents_group_key_preemption_and_preserves_fallback_password()
    {
        let group_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let group_pem = group_key.to_openssh(LineEnding::LF).unwrap().to_string();
        let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_pem = host_key.to_openssh(LineEnding::LF).unwrap().to_string();

        let make_key_row = |id: i64| {
            let mut m = HashMap::new();
            m.insert("id".to_string(), V8Val::Int(id));
            m
        };
        let key_rows = vec![make_key_row(100), make_key_row(101), make_key_row(102)];
        let key_idx = build_row_index(&key_rows);

        let mut keys_by_entity = HashMap::new();
        keys_by_entity.insert(
            entity_key(&key_rows[0]),
            TermiusKeyRecord {
                private_key: group_pem.clone(),
                passphrase: None,
            },
        );
        keys_by_entity.insert(
            entity_key(&key_rows[1]),
            TermiusKeyRecord {
                private_key: host_pem.clone(),
                passphrase: None,
            },
        );
        // key id=102 故意不写入 keys_by_entity，模拟不可导出的硬件钥匙 / Secure Enclave

        let make_ident = |id: i64, user: &str, pwd: &str, key_id: Option<i64>| {
            let mut m = HashMap::new();
            m.insert("id".to_string(), V8Val::Int(id));
            if !user.is_empty() {
                m.insert("username".to_string(), V8Val::String(user.to_string()));
            }
            if !pwd.is_empty() {
                m.insert("password".to_string(), V8Val::String(pwd.to_string()));
            }
            if let Some(kid) = key_id {
                let mut r = HashMap::new();
                r.insert("id".to_string(), V8Val::Int(kid));
                m.insert("ssh_key".to_string(), V8Val::Object(r));
            }
            m
        };

        let group_key_ident = make_ident(1, "root", "", Some(100));
        let host_pwd_only = make_ident(2, "root", "HostOnlyPass!2026", None);
        let host_both_same_ident = make_ident(3, "root", "HostFallbackPass!2026", Some(101));
        let host_user_only = make_ident(4, "ubuntu", "", None);
        let host_unexportable_with_pwd = make_ident(5, "root", "PwdBesideHardwareKey!9", Some(102));
        let host_unexportable_only = make_ident(6, "root", "", Some(102));

        // 1. 主机自身仅配置密码，父分组挂有默认私钥：不得被父分组私钥抢占！
        let (auth1, exportable1, warn1) = resolve_termius_layer_auth(
            &[vec![&host_pwd_only], vec![&group_key_ident]],
            &key_rows,
            &key_idx,
            &keys_by_entity,
        );
        assert!(exportable1);
        assert!(warn1.is_none());
        assert!(matches!(
            auth1,
            RealAuthConfig::Password { ref password } if password == "HostOnlyPass!2026"
        ));

        // 2. 主机自身同层同时配置私钥与密码（含同一 identity 或同层多 identity）：保留私钥并携带 fallback_password
        let (auth2, exportable2, warn2) = resolve_termius_layer_auth(
            &[vec![&host_both_same_ident], vec![&group_key_ident]],
            &key_rows,
            &key_idx,
            &keys_by_entity,
        );
        assert!(exportable2);
        assert!(warn2.is_none());
        assert!(matches!(
            auth2,
            RealAuthConfig::PrivateKey {
                ref private_key_pem,
                fallback_password: Some(ref fp),
                ..
            } if private_key_pem == &host_pem && fp == "HostFallbackPass!2026"
        ));
        assert_eq!(auth2.label(), "真实私钥认证 (含密码回退)");

        // 3. 主机自身仅覆写用户名未配凭据：正常向上继承父分组私钥
        let (auth3, exportable3, warn3) = resolve_termius_layer_auth(
            &[vec![&host_user_only], vec![&group_key_ident]],
            &key_rows,
            &key_idx,
            &keys_by_entity,
        );
        assert!(exportable3);
        assert!(warn3.is_none());
        assert!(matches!(
            auth3,
            RealAuthConfig::PrivateKey {
                ref private_key_pem,
                fallback_password: None,
                ..
            } if private_key_pem == &group_pem
        ));

        // 4. 主机层私钥不可导出但同层配有密码：降级为同层密码并给提示
        let (auth4, exportable4, warn4) = resolve_termius_layer_auth(
            &[vec![&host_unexportable_with_pwd], vec![&group_key_ident]],
            &key_rows,
            &key_idx,
            &keys_by_entity,
        );
        assert!(exportable4);
        assert!(warn4.is_some());
        assert!(matches!(
            auth4,
            RealAuthConfig::Password { ref password } if password == "PwdBesideHardwareKey!9"
        ));

        // 5. 主机层私钥不可导出且无同层密码：不得偷用父分组私钥，返回 has_exportable_auth = false 以保留仓库现有可用凭据
        let (_auth5, exportable5, warn5) = resolve_termius_layer_auth(
            &[vec![&host_unexportable_only], vec![&group_key_ident]],
            &key_rows,
            &key_idx,
            &keys_by_entity,
        );
        assert!(!exportable5);
        assert!(warn5.is_some());
    }

    #[test]
    fn test_termius_corrupt_ldb_disables_pruning_and_strips_ip_from_codename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let termius_dir = dir.path().join("termius");
        let ldb_dir = termius_dir.join("IndexedDB").join("file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let key = [0x66u8; 32];
        let nonce = [0x22u8; 24];
        let key_file = dir.path().join("local_key.txt");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();
        let enc = |s: &str| V8Val::String(seal_termius_field(&key, &nonce, s));
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(i) = id {
                m.insert("id".to_string(), V8Val::Int(i));
            }
            if let Some(l) = lid {
                m.insert("local_id".to_string(), V8Val::Int(l));
            }
            V8Val::Object(m)
        };
        let make_row_key = |db_id: u64, num_key: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3); // IdbKeyType::Number
            k.extend_from_slice(&num_key.to_le_bytes());
            k
        };

        let mut ops: Vec<(bool, Vec<u8>, Vec<u8>)> = Vec::new();
        for (db_id, name) in [(1u64, "hosts"), (2, "ssh_configs"), (3, "ssh_identities")] {
            let mut gk = vec![0, 0, 0, 0, 0xc9];
            let origin = "file__0";
            write_varint(&mut gk, origin.len() as u64);
            gk.extend_from_slice(&encode_utf16_be(origin));
            write_varint(&mut gk, name.len() as u64);
            gk.extend_from_slice(&encode_utf16_be(name));
            ops.push((true, gk, vec![db_id as u8]));

            let mut sk = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut sk, 1);
            sk.push(0);
            ops.push((true, sk, encode_utf16_be("records")));
        }
        ops.push((
            true,
            make_row_key(3, 1.0),
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("username", enc("ops_admin")),
                    ("password", enc("TermiusSec!99")),
                ]),
                false,
            ),
        ));
        ops.push((
            true,
            make_row_key(2, 1.0),
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        // 主机 1: label 直接为真实公网 IP；主机 2: label 嵌带连字符真实 IP
        ops.push((
            true,
            make_row_key(1, 10.0),
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(10)),
                    ("label", enc("45.138.15.230")),
                    ("address", enc("45.138.15.230")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        ops.push((
            true,
            make_row_key(1, 11.0),
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(11)),
                    ("label", enc("nl-vla-150-138-73-61")),
                    ("address", enc("150.138.73.61")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        fs::write(ldb_dir.join("000001.log"), build_log_file(1, &ops)).unwrap();

        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).unwrap();
        let report1 =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report1.imported.len(), 2);

        // 1. 验证 [HIGH-02]：生成的 codename、label 及 CLI 报告中均绝不含真实 IPv4（含连字符变形）
        let hosts1 = storage.load_hosts().unwrap();
        let formatted = format_termius_import_report(&report1);
        for forbidden in ["45.138.15.230", "45-138-15-230", "150.138.73.61", "150-138-73-61"] {
            assert!(
                !formatted.contains(forbidden),
                "CLI report leaked `{}`: {}",
                forbidden,
                formatted
            );
            for h in &hosts1 {
                assert!(
                    !h.codename.contains(forbidden),
                    "codename leaked `{}`: {}",
                    forbidden,
                    h.codename
                );
                assert!(
                    !h.label.contains(forbidden),
                    "label leaked `{}`: {}",
                    forbidden,
                    h.label
                );
            }
        }
        assert!(hosts1.iter().any(|h| h.codename == "nl-vla"));

        // 2. 验证 [HIGH-01]：向 LevelDB 目录写入损坏的 .ldb 并模拟缺失 id=11 的不完整快照 -> 严禁触发误删裁剪！
        let partial_ops: Vec<(bool, Vec<u8>, Vec<u8>)> = vec![
            (false, make_row_key(1, 11.0), Vec::new()),
        ];
        fs::write(ldb_dir.join("000002.log"), build_log_file(100, &partial_ops)).unwrap();
        // 写入一个大于 48 字节但魔数错误的损坏 .ldb 文件（模拟损坏或未落盘完的 Compaction 文件）
        fs::write(ldb_dir.join("000003.ldb"), vec![0xDEu8; 64]).unwrap();

        let report2 =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(
            report2.pruned_removed, 0,
            "corrupted LevelDB file must disable destructive pruning"
        );
        assert!(
            report2.warnings.iter().any(|w| w.contains("保护性保留") || w.contains("禁用本次旧条目删除裁剪")),
            "expected protective warning, got: {:?}",
            report2.warnings
        );
        let hosts2 = storage.load_hosts().unwrap();
        assert_eq!(hosts2.len(), 2, "both Termius hosts must remain intact");
    }

    #[test]
    fn test_canonical_endpoint_and_termius_id_matching() {
        // IPv6 括号/大小写/前导零归一化 + IPv4-mapped IPv6 + 压缩整数 IPv4 + FQDN 尾点归一化
        assert_eq!(
            canonicalize_endpoint_host("[2001:0DB8:0000:0000::1]"),
            "2001:db8::1"
        );
        assert_eq!(
            canonicalize_endpoint_host("::ffff:192.0.2.24"),
            "192.0.2.24"
        );
        assert_eq!(
            canonicalize_endpoint_host("3221226008"),
            "192.0.2.24"
        );
        assert_eq!(
            canonicalize_endpoint_host("  Prod.Example.COM.  "),
            "prod.example.com"
        );
        assert_eq!(
            canonical_endpoint_key("[2001:0DB8::1]", 22, " root "),
            canonical_endpoint_key("2001:db8::1", 22, "root")
        );

        // 弹性 Termius ID 匹配：同云端 ID 即使重新登录更换 local_id 也应命中；本地未同步记录可按 local_id 升级衔接
        assert!(termius_id_matches("901147411/75", "901147411/12"));
        assert!(termius_id_matches("/75", "901147411/75"));
        assert!(termius_id_matches("901147411/75", "/75"));
        assert!(!termius_id_matches("901147411/75", "901147412/75"));
        assert!(!termius_id_matches("", "901147411/75"));
    }

    #[test]
    fn test_dedup_latest_rows_unifies_local_and_cloud_synced_records() {
        let mut r_local = HashMap::new();
        r_local.insert("local_id".to_string(), V8Val::Int(75));
        r_local.insert("updated_at".to_string(), V8Val::Int(1_700_000_100));
        r_local.insert("label".to_string(), V8Val::String("old-local".to_string()));

        let mut r_relogin = HashMap::new();
        r_relogin.insert("id".to_string(), V8Val::Int(901));
        r_relogin.insert("local_id".to_string(), V8Val::Int(12));
        r_relogin.insert("updated_at".to_string(), V8Val::Int(1_700_000_300));
        r_relogin.insert("label".to_string(), V8Val::String("newest-relogin".to_string()));

        let mut r_bridge = HashMap::new();
        r_bridge.insert("id".to_string(), V8Val::Int(901));
        r_bridge.insert("local_id".to_string(), V8Val::Int(75));
        r_bridge.insert("updated_at".to_string(), V8Val::Int(1_700_000_200));
        r_bridge.insert("label".to_string(), V8Val::String("synced-mid".to_string()));

        // 刻意按 local -> relogin -> bridge 乱序输入，验证桥接后三者合一并保留最新记录
        let deduped = dedup_latest_rows(vec![r_local, r_relogin, r_bridge]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(v8_text(deduped[0].get("label")), "newest-relogin");
    }

    #[test]
    fn test_manifest_filters_obsolete_ldb_and_phase_c_dedup_and_cloned_storage() {
        let dir = tempfile::tempdir().unwrap();
        let termius_dir = dir.path().join("Termius");
        let ldb_dir = termius_dir.join("IndexedDB/file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();

        let key = [0x44u8; 32];
        let key_file = dir.path().join("local.key");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();
        let mut nonce_seq = 1u8;
        let mut enc = |plain: &str| {
            let n = [nonce_seq; 24];
            nonce_seq = nonce_seq.wrapping_add(1);
            V8Val::String(seal_termius_field(&key, &n, plain))
        };
        let make_db_meta = |db_name: &str, db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = vec![0, 0, 0, 0, 0xc9];
            write_varint(&mut k, 0);
            write_varint(&mut k, db_name.len() as u64);
            k.extend_from_slice(&encode_utf16_be(db_name));
            let mut v = Vec::new();
            let mut x = db_id;
            loop {
                v.push((x & 0xff) as u8);
                x >>= 8;
                if x == 0 {
                    break;
                }
            }
            (k, v)
        };
        let make_store_meta = |db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut k, 1);
            k.push(0);
            (k, encode_utf16_be("items"))
        };
        let make_row_key = |db_id: u64, row_id: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3);
            k.extend_from_slice(&row_id.to_le_bytes());
            k
        };
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(v) = id {
                m.insert("id".to_string(), V8Val::Int(v));
            }
            if let Some(v) = lid {
                m.insert("local_id".to_string(), V8Val::Int(v));
            }
            V8Val::Object(m)
        };
        let build_manifest_batch = |deleted_tbl: u64, live_tbl: u64, log_no: u64| -> Vec<u8> {
            let mut payload = Vec::new();
            // Tag 2: kLogNumber
            write_varint(&mut payload, 2);
            write_varint(&mut payload, log_no);
            // Tag 7: kNewFile (level=1, file=deleted_tbl)
            write_varint(&mut payload, 7);
            write_varint(&mut payload, 1);
            write_varint(&mut payload, deleted_tbl);
            write_varint(&mut payload, 100);
            write_varint(&mut payload, 1);
            payload.push(b'a');
            write_varint(&mut payload, 1);
            payload.push(b'z');
            // Tag 6: kDeletedFile (level=1, file=deleted_tbl)
            write_varint(&mut payload, 6);
            write_varint(&mut payload, 1);
            write_varint(&mut payload, deleted_tbl);
            // Tag 7: kNewFile (level=2, file=live_tbl)
            write_varint(&mut payload, 7);
            write_varint(&mut payload, 2);
            write_varint(&mut payload, live_tbl);
            write_varint(&mut payload, 200);
            write_varint(&mut payload, 1);
            payload.push(b'a');
            write_varint(&mut payload, 1);
            payload.push(b'z');

            // 包装为 1 条 LevelDB Log Full Record (type=1)
            let mut out = Vec::with_capacity(7 + payload.len());
            out.extend_from_slice(&0u32.to_le_bytes()); // crc placeholder
            out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            out.push(1); // Full
            out.extend_from_slice(&payload);
            out
        };

        // 000001.ldb: 已 Compaction 淘汰但仍残留磁盘的旧 SSTable，包含幽灵已删主机 ghost-deleted (id=99)
        let mut stale_entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = vec![(
            make_row_key(1, 99.0),
            5,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(99)),
                    ("local_id", V8Val::Int(99)),
                    ("label", enc("ghost-deleted")),
                    ("address", enc("198.51.100.99")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        )];
        stale_entries.sort_by(|a, b| a.0.cmp(&b.0));
        fs::write(ldb_dir.join("000001.ldb"), build_ldb_file(&stale_entries, false)).unwrap();

        // 000002.ldb: MANIFEST 标记为唯一活跃的 SSTable，仅包含 1 台 IPv6 主机 (id=11, local_id=88)
        let mut live_entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = Vec::new();
        for (name, id) in [("hosts", 1), ("ssh_configs", 2), ("ssh_identities", 3)] {
            let (dk, dv) = make_db_meta(name, id);
            live_entries.push((dk, 10, true, dv));
            let (sk, sv) = make_store_meta(id);
            live_entries.push((sk, 11, true, sv));
        }
        live_entries.push((
            make_row_key(3, 1.0),
            12,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("username", enc("ops")),
                    ("password", enc("live-pass")),
                ]),
                false,
            ),
        ));
        live_entries.push((
            make_row_key(2, 1.0),
            13,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        live_entries.push((
            make_row_key(1, 11.0),
            14,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(11)),
                    ("local_id", V8Val::Int(88)),
                    ("label", enc("edge-v6")),
                    ("address", enc("2001:db8::1")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        live_entries.sort_by(|a, b| a.0.cmp(&b.0));
        fs::write(ldb_dir.join("000002.ldb"), build_ldb_file(&live_entries, false)).unwrap();
        fs::write(ldb_dir.join("MANIFEST-000001"), build_manifest_batch(1, 2, 3)).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        // 预置本地仓库：
        // 1) 同 IPv6 主机的两条变形重复项（带方括号/前导零 + 不同 local_id 的云端 ID 匹配）
        // 2) 非 Termius 手动主机的两条归一化重复项（10.20.30.40 vs ::ffff:10.20.30.40）
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).unwrap();
        let make_host = |codename: &str, real_host: &str, user: &str, tid: Option<&str>, port: u16| RelayHost {
            id: Uuid::new_v4(),
            codename: codename.to_string(),
            label: String::new(),
            group: String::new(),
            local_bind_host: "127.0.0.1".to_string(),
            local_port: port,
            agent_password: RelayHost::generate_ephemeral_password(),
            real_host: real_host.to_string(),
            real_port: 22,
            real_user: user.to_string(),
            real_auth: RealAuthConfig::Password {
                password: "old".to_string(),
            },
            proxy: ProxyConfig::None,
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            termius_host_id: tid.map(str::to_string),
            created_at: "2026-01-01 00:00:00".to_string(),
            updated_at: "2026-01-01 00:00:00".to_string(),
        };
        storage
            .save_hosts(&[
                make_host("v6-primary", "[2001:0DB8::1]", "ops", Some("11/12"), 22101),
                make_host("v6-dup", "2001:db8:0000::1", " ops ", None, 22102),
                make_host("manual-a", "10.20.30.40", "admin", None, 22103),
                make_host("manual-dup", "::ffff:10.20.30.40", "admin", None, 22104),
            ])
            .unwrap();

        // 模拟桌面端后台线程通过 storage.clone() 执行同步（验证共享主密钥缓存正常工作）
        let cloned_st = storage.clone();
        let t_dir = termius_dir.clone();
        let k_file = key_file.clone();
        let report = std::thread::spawn(move || {
            import_termius_local(Some(&t_dir), Some(&k_file), &cloned_st, false)
        })
        .join()
        .unwrap()
        .unwrap();

        // 1) 淘汰的 000001.ldb 中的 ghost-deleted 绝不可被复活
        let final_hosts = storage.load_hosts().unwrap();
        assert!(
            !final_hosts.iter().any(|h| h.codename.contains("ghost")),
            "obsolete compacted .ldb must be ignored via MANIFEST"
        );
        // 2) v6-primary 与 v6-dup 合并为 1 条；manual-a 与 manual-dup 经 Phase C 合并为 1 条 -> 最终仅剩 2 条
        assert_eq!(final_hosts.len(), 2, "expected 2 deduped hosts, got {:?}", final_hosts.iter().map(|h| &h.codename).collect::<Vec<_>>());
        assert_eq!(report.deduped_removed, 2);
        assert_eq!(report.updated.len(), 1);
        assert!(final_hosts.iter().any(|h| h.codename == "v6-primary" && h.termius_host_id.as_deref() == Some("11/88")));
    }

    #[test]
    fn test_known_hosts_ipv6_canonical_matching_and_import_defaults() {
        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pub_openssh = priv_key.public_key().to_openssh().unwrap();

        // 1. 验证 [LOW-01]：IPv6 压缩态/展开态/带端口方括号形式均可正确匹配 known_hosts
        let mut kh_row_22 = HashMap::new();
        kh_row_22.insert(
            "hostnames".to_string(),
            V8Val::String("2001:0DB8:0000:0000::1".to_string()),
        );
        kh_row_22.insert("key".to_string(), V8Val::String(pub_openssh.clone()));

        let mut kh_row_2222 = HashMap::new();
        kh_row_2222.insert(
            "hostnames".to_string(),
            V8Val::String("[2001:0db8::2]:2222".to_string()),
        );
        kh_row_2222.insert("key".to_string(), V8Val::String(pub_openssh.clone()));

        let rows = vec![kh_row_22, kh_row_2222];
        assert!(
            find_matching_known_host_key(&rows, "2001:db8::1", 22).is_some(),
            "expanded IPv6 known_hosts entry must match compressed IPv6 on port 22"
        );
        assert!(
            find_matching_known_host_key(&rows, "[2001:db8::2]", 2222).is_some(),
            "bracketed IPv6:port known_hosts entry must match on non-22 port"
        );
        assert!(
            find_matching_known_host_key(&rows, "2001:db8::1", 2222).is_none(),
            "port-22 bare IPv6 known_hosts entry must not match port 2222"
        );

        // 2. 验证 [MED-06]：Termius 新导入主机遵循 ui_state.json 的默认回环地址与认证方式
        let dir = tempfile::tempdir().unwrap();
        let termius_dir = dir.path().join("termius");
        let ldb_dir = termius_dir.join("IndexedDB/file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();

        let key = [0x42u8; 32];
        let key_file = dir.path().join("local.key");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();
        let mut nonce_seq = 1u8;
        let mut enc = |plain: &str| {
            let n = [nonce_seq; 24];
            nonce_seq = nonce_seq.wrapping_add(1);
            V8Val::String(seal_termius_field(&key, &n, plain))
        };
        let make_db_meta = |db_name: &str, db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = vec![0, 0, 0, 0, 0xc9];
            write_varint(&mut k, 0);
            write_varint(&mut k, db_name.len() as u64);
            k.extend_from_slice(&encode_utf16_be(db_name));
            let mut v = Vec::new();
            let mut x = db_id;
            loop {
                v.push((x & 0xff) as u8);
                x >>= 8;
                if x == 0 {
                    break;
                }
            }
            (k, v)
        };
        let make_store_meta = |db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut k, 1);
            k.push(0);
            (k, encode_utf16_be("items"))
        };
        let make_row_key = |db_id: u64, row_id: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3);
            k.extend_from_slice(&row_id.to_le_bytes());
            k
        };
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(v) = id {
                m.insert("id".to_string(), V8Val::Int(v));
            }
            if let Some(v) = lid {
                m.insert("local_id".to_string(), V8Val::Int(v));
            }
            V8Val::Object(m)
        };

        let mut entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = Vec::new();
        for (idx, (db_name, db_id)) in [("hosts", 1u64), ("ssh_configs", 2u64), ("ssh_identities", 3u64)]
            .into_iter()
            .enumerate()
        {
            let (dk, dv) = make_db_meta(db_name, db_id);
            entries.push((dk, (idx as u64) * 2 + 1, true, dv));
            let (sk, sv) = make_store_meta(db_id);
            entries.push((sk, (idx as u64) * 2 + 2, true, sv));
        }
        entries.push((
            make_row_key(3, 1.0),
            10,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("username", enc("ops")),
                    ("password", enc("Pwd#2026")),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(2, 1.0),
            11,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(1, 1.0),
            12,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("label", enc("defaults-v6")),
                    ("address", enc("[2001:db8::9]")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        fs::write(ldb_dir.join("000001.ldb"), build_ldb_file(&entries, false)).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let vault_dir = dir.path().join("vault");
        let storage = EncryptedStorage::new_in_dir(&vault_dir).unwrap();
        fs::write(
            vault_dir.join("ui_state.json"),
            r#"{"default_local_bind_host":"::1","default_agent_auth_mode":"dedicated_key"}"#,
        )
        .unwrap();

        let report =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        let hosts = storage.load_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].local_bind_host, "::1");
        assert_eq!(hosts[0].agent_auth_mode, AgentAuthMode::DedicatedKey);
        assert_eq!(hosts[0].real_host, "2001:db8::9");

        // 验证 redact_home_prefix 折叠本机用户主目录前缀以隐藏 OS 账户名（修复 [MED-02]）
        if let Some(home) = dirs::home_dir() {
            let sub = home.join("Library").join("Application Support").join("Termius");
            let redacted = redact_home_prefix(&sub);
            assert!(
                redacted.starts_with('~'),
                "home path should collapse to ~ prefix, got: {}",
                redacted
            );
            assert!(redacted.ends_with("Termius"));
        }
    }

    #[test]
    fn test_termius_conflict_rename_sanitizes_ip_label_and_hides_real_user_in_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let termius_dir = dir.path().join("Termius");
        let ldb_dir = termius_dir
            .join("IndexedDB")
            .join("file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();

        let key = [0x33u8; 32];
        let key_file = dir.path().join("local_key.b64");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();
        let enc = |s: &str| V8Val::String(seal_termius_field(&key, &[0x44u8; 24], s));
        let make_db_meta = |db_name: &str, db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = vec![0, 0, 0, 0, 0xc9];
            write_varint(&mut k, 0);
            write_varint(&mut k, db_name.len() as u64);
            k.extend_from_slice(&encode_utf16_be(db_name));
            let mut v = Vec::new();
            let mut x = db_id;
            loop {
                v.push((x & 0xff) as u8);
                x >>= 8;
                if x == 0 {
                    break;
                }
            }
            (k, v)
        };
        let make_store_meta = |db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut k, 1);
            k.push(0);
            (k, encode_utf16_be("items"))
        };
        let make_row_key = |db_id: u64, row_id: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3);
            k.extend_from_slice(&row_id.to_le_bytes());
            k
        };
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(v) = id {
                m.insert("id".to_string(), V8Val::Int(v));
            }
            if let Some(v) = lid {
                m.insert("local_id".to_string(), V8Val::Int(v));
            }
            V8Val::Object(m)
        };

        let mut entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = Vec::new();
        for (idx, (db_name, db_id)) in [("hosts", 1u64), ("ssh_configs", 2u64), ("ssh_identities", 3u64)]
            .into_iter()
            .enumerate()
        {
            let (dk, dv) = make_db_meta(db_name, db_id);
            entries.push((dk, (idx as u64) * 2 + 1, true, dv));
            let (sk, sv) = make_store_meta(db_id);
            entries.push((sk, (idx as u64) * 2 + 2, true, sv));
        }
        entries.push((
            make_row_key(3, 1.0),
            10,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("username", enc("opsadmin")),
                    ("password", enc("SyncSecret#99")),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(2, 1.0),
            11,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(1, 1.0),
            12,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(77)),
                    ("label", enc("hk-198.51.100.77")),
                    ("address", enc("198.51.100.77")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        fs::write(ldb_dir.join("000001.ldb"), build_ldb_file(&entries, false)).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).unwrap();
        let mut pre = RelayHost::new_template(0);
        pre.codename = "opsadmin".to_string();
        pre.real_host = "198.51.100.77".to_string();
        pre.real_port = 22;
        pre.real_user = "olduser".to_string();
        pre.termius_host_id = Some("77/".to_string());
        storage.save_hosts(std::slice::from_ref(&pre)).unwrap();

        let report =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report.updated.len(), 1);
        let hosts = storage.load_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        let new_code = &hosts[0].codename;
        assert!(
            !new_code.contains("198")
                && !new_code.contains("100")
                && !new_code.eq_ignore_ascii_case("opsadmin"),
            "conflict rename must strip real IP and avoid real_user, got: {}",
            new_code
        );
        let report_text = format_termius_import_report(&report);
        assert!(
            !report_text.contains("opsadmin") && !report_text.contains("198.51.100.77"),
            "conflict rename warning must not leak real_user or real IP: {}",
            report_text
        );
    }

    #[test]
    fn test_malformed_varint_overflows_return_err_without_panic_and_proxy_addr_normalized() {
        // 1. 验证 [HIGH-03]：u64::MAX 级别恶意 varint 在 LevelDB / Log / IndexedDB / V8 中必须返回 Err/空而不 Panic
        let max_varint: [u8; 10] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01];

        // 1a. parse_ldb_block: shared=0, non_shared=u64::MAX, val_len=1, footer=1 restart (0) + count=1
        let mut bad_block = vec![0u8];
        bad_block.extend_from_slice(&max_varint);
        bad_block.push(1u8);
        bad_block.extend_from_slice(&0u32.to_le_bytes());
        bad_block.extend_from_slice(&1u32.to_le_bytes());
        assert!(parse_ldb_block(&bad_block).is_err());

        // 1b. read_log_file: Full batch with count=1, vtype=1, klen=u64::MAX
        let dir = tempfile::tempdir().expect("tempdir");
        let bad_log_path = dir.path().join("000001.log");
        let mut batch = Vec::new();
        batch.extend_from_slice(&1u64.to_le_bytes()); // seq
        batch.extend_from_slice(&1u32.to_le_bytes()); // count
        batch.push(1u8); // vtype = live
        batch.extend_from_slice(&max_varint); // klen = u64::MAX
        let mut log_bytes = Vec::new();
        log_bytes.extend_from_slice(&0u32.to_le_bytes()); // crc
        log_bytes.extend_from_slice(&(batch.len() as u16).to_le_bytes());
        log_bytes.push(1u8); // Full record
        log_bytes.extend_from_slice(&batch);
        fs::write(&bad_log_path, &log_bytes).unwrap();
        assert!(read_log_file(&bad_log_path).unwrap().is_empty());

        // 1c. decode_idb_key: String (type=1) & Binary (type=6) with u64::MAX length
        let mut bad_idb_str = vec![1u8];
        bad_idb_str.extend_from_slice(&max_varint);
        assert!(decode_idb_key(&bad_idb_str).is_err());
        let mut bad_idb_bin = vec![6u8];
        bad_idb_bin.extend_from_slice(&max_varint);
        assert!(decode_idb_key(&bad_idb_bin).is_err());

        // 1d. V8Deserializer::read_bigint & ArrayBufferView ('V') overflow
        let mut bad_bigint = vec![0xff, 15, b'Z'];
        bad_bigint.extend_from_slice(&max_varint);
        assert!(V8Deserializer::new(&bad_bigint).and_then(|mut d| d.read_object()).is_err());

        let mut bad_view = vec![0xff, 15, b'B', 4, 1, 2, 3, 4, b'V', 0];
        bad_view.extend_from_slice(&max_varint); // byte_offset = u64::MAX
        bad_view.push(4); // byte_length = 4 (u64::MAX + 4 wraps to 3 <= 4 if unchecked!)
        bad_view.push(0); // flags (version >= 14)
        let view_res = V8Deserializer::new(&bad_view).and_then(|mut d| d.read_object());
        assert!(
            matches!(view_res, Ok(V8Val::Bytes(ref b)) if b == &[1, 2, 3, 4]),
            "overflowing ArrayBufferView slice must not panic or slice out of bounds: {:?}",
            view_res
        );

        // 2. 验证 [LOW-01]：Termius 代理主机地址支持 32 位压缩 IPv4 (`2130706433`) 展开与方括号 IPv6 (`[::1]`) 剥离
        let termius_dir = dir.path().join("termius_proxy_norm");
        let ldb_dir = termius_dir.join("IndexedDB").join("file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();
        let key = [0x35u8; 32];
        let key_file = dir.path().join("termius_proxy.key");
        fs::write(&key_file, BASE64.encode(&key)).unwrap();
        let enc = |plain: &str| V8Val::String(seal_termius_field(&key, &[0x45u8; 24], plain));
        let make_db_meta = |db_name: &str, db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = vec![0, 0, 0, 0, 0xc9];
            write_varint(&mut k, 0);
            write_varint(&mut k, db_name.len() as u64);
            k.extend_from_slice(&encode_utf16_be(db_name));
            let mut v = Vec::new();
            let mut x = db_id;
            loop {
                v.push((x & 0xff) as u8);
                x >>= 8;
                if x == 0 {
                    break;
                }
            }
            (k, v)
        };
        let make_store_meta = |db_id: u64| -> (Vec<u8>, Vec<u8>) {
            let mut k = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut k, 1);
            k.push(0);
            (k, encode_utf16_be("items"))
        };
        let make_row_key = |db_id: u64, row_id: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3);
            k.extend_from_slice(&row_id.to_le_bytes());
            k
        };
        let obj_ref = |id: Option<i64>, lid: Option<i64>| -> V8Val {
            let mut m = HashMap::new();
            if let Some(v) = id {
                m.insert("id".to_string(), V8Val::Int(v));
            }
            if let Some(v) = lid {
                m.insert("local_id".to_string(), V8Val::Int(v));
            }
            V8Val::Object(m)
        };

        let mut entries: Vec<(Vec<u8>, u64, bool, Vec<u8>)> = Vec::new();
        for (idx, &(db_name, db_id)) in [
            ("hosts", 1u64),
            ("ssh_configs", 2),
            ("ssh_identities", 3),
            ("proxies", 4),
        ]
        .iter()
        .enumerate()
        {
            let (dk, dv) = make_db_meta(db_name, db_id);
            entries.push((dk, (idx as u64) * 2 + 1, true, dv));
            let (sk, sv) = make_store_meta(db_id);
            entries.push((sk, (idx as u64) * 2 + 2, true, sv));
        }
        entries.push((
            make_row_key(3, 1.0),
            10,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("username", enc("ops")),
                    ("password", enc("ProxyNormSecret#1")),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(4, 1.0),
            11,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("type", V8Val::String("socks5".to_string())),
                    ("hostname", enc("2130706433")), // 127.0.0.1 packed decimal IPv4
                    ("port", V8Val::Int(7890)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(4, 2.0),
            12,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(2)),
                    ("type", V8Val::String("http".to_string())),
                    ("hostname", enc("[::1]")),
                    ("port", V8Val::Int(8080)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(2, 1.0),
            13,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(1)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                    ("proxycommand", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(2, 2.0),
            14,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(2)),
                    ("port", V8Val::Int(22)),
                    ("identity", obj_ref(Some(1), None)),
                    ("proxycommand", obj_ref(Some(2), None)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(1, 1.0),
            15,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(101)),
                    ("label", enc("packed-proxy-node")),
                    ("address", enc("198.51.100.101")),
                    ("ssh_config", obj_ref(Some(1), None)),
                ]),
                false,
            ),
        ));
        entries.push((
            make_row_key(1, 2.0),
            16,
            true,
            wrap_idb_value(
                &encode_v8_object(&[
                    ("id", V8Val::Int(102)),
                    ("label", enc("bracket-v6-proxy-node")),
                    ("address", enc("198.51.100.102")),
                    ("ssh_config", obj_ref(Some(2), None)),
                ]),
                false,
            ),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        fs::write(ldb_dir.join("000001.ldb"), build_ldb_file(&entries, false)).unwrap();
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();

        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault_proxy")).unwrap();
        let report =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 2);
        let hosts = storage.load_hosts().unwrap();
        let h1 = hosts.iter().find(|h| h.real_host == "198.51.100.101").unwrap();
        let h2 = hosts.iter().find(|h| h.real_host == "198.51.100.102").unwrap();
        assert!(matches!(
            &h1.proxy,
            ProxyConfig::Socks5 { host, port: 7890, .. } if host == "127.0.0.1"
        ));
        assert!(matches!(
            &h2.proxy,
            ProxyConfig::HttpConnect { host, port: 8080, .. } if host == "::1"
        ));
    }

    #[test]
    fn test_termius_import_rejects_symlinks_oversized_key_and_decodes_high_blob_number() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. 验证 [HIGH-01]：超大 localKey 文件（> 4 KiB）被拒绝，避免无界内存读取
        let oversized_key = dir.path().join("oversized.key");
        fs::write(&oversized_key, "A".repeat(8192)).unwrap();
        let err_big = resolve_termius_local_key(Some(&oversized_key), None)
            .expect_err("oversized local_key_file must be rejected");
        assert!(
            err_big.to_string().contains("安全上限"),
            "unexpected error: {}",
            err_big
        );

        // 2. 验证 [HIGH-01]：符号链接 localKey 与符号链接 .ldb 文件均被 fail-closed 拦截
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_key = dir.path().join("real.key");
            fs::write(&real_key, BASE64.encode(&[0x33u8; 32])).unwrap();
            let link_key = dir.path().join("link.key");
            symlink(&real_key, &link_key).unwrap();
            assert!(
                resolve_termius_local_key(Some(&link_key), None).is_err(),
                "symlink local_key_file must be rejected"
            );

            let ldb_dir = dir.path().join("ldb_symlink");
            fs::create_dir_all(&ldb_dir).unwrap();
            let outside = dir.path().join("outside.ldb");
            fs::write(&outside, b"not-allowed").unwrap();
            symlink(&outside, ldb_dir.join("000001.ldb")).unwrap();
            assert!(
                scan_leveldb_once(&ldb_dir).is_err(),
                "symlinked .ldb inside LevelDB dir must abort scan"
            );
        }

        // 3. 验证 [MED-05]：blob_no >= 0x10000 (65536) 时二级目录取 `(blob_no >> 8) & 0xff`
        //    blob_no = 0x10203 -> db_id=1, fanout=`02`, filename=`10203`
        let push_varint = |mut v: u64, out: &mut Vec<u8>| {
            loop {
                let byte = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    out.push(byte);
                    break;
                }
                out.push(byte | 0x80);
            }
        };
        let db_id = 1u64;
        let store_id = 1u64;
        let blob_no = 0x10203u64;
        let raw_idb_key = vec![0x01u8, 0x02, 0x03];
        let mut ext_key = make_idb_prefix(db_id, store_id, 3, &[]);
        ext_key.extend_from_slice(&raw_idb_key);

        let mut ext_val = Vec::new();
        ext_val.push(0u8); // blob_type = Blob
        push_varint(blob_no, &mut ext_val);
        push_varint(0, &mut ext_val); // mime_chars = 0
        push_varint(64, &mut ext_val); // size

        let all_records = vec![LdbRecord {
            seq: 1,
            is_live: true,
            user_key: ext_key,
            value: ext_val,
        }];

        // 构造外部 blob 目录 `<bdir>/1/02/10203`，写入合法 Blink+V8 对象
        let blob_root = dir.path().join("file__0.indexeddb.blob");
        let blob_file = blob_root.join("1").join("02").join("10203");
        fs::create_dir_all(blob_file.parent().unwrap()).unwrap();
        let inner_v8 = encode_v8_object(&[("note", V8Val::String("high-blob-ok".to_string()))]);
        let mut inner_blink = vec![0xffu8, 0x14];
        inner_blink.extend_from_slice(&inner_v8);
        fs::write(&blob_file, &inner_blink).unwrap();

        // 构造 Blink 0x11 kReplaceWithBlob(0x01) 外壳（size=inner_blink.len(), blob_idx=0）
        let mut wrapper = vec![0xffu8, 0x11, 0x01];
        push_varint(inner_blink.len() as u64, &mut wrapper);
        push_varint(0, &mut wrapper);

        let decoded = decode_blink_and_v8(
            &wrapper,
            db_id,
            store_id,
            &raw_idb_key,
            &all_records,
            Some(&blob_root),
            0,
        )
        .expect("high blob_no >= 65536 must resolve fanout dir via (blob_no >> 8) & 0xff");
        match decoded {
            V8Val::Object(map) => {
                assert_eq!(v8_text(map.get("note")), "high-blob-ok");
            }
            other => panic!("unexpected decoded V8 value: {:?}", other),
        }

        // 4. 验证 [HIGH-01]：外部 blob 文件替换为符号链接时拒绝读取
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let moved = dir.path().join("moved_blob");
            fs::rename(&blob_file, &moved).unwrap();
            symlink(&moved, &blob_file).unwrap();
            assert!(
                decode_blink_and_v8(
                    &wrapper,
                    db_id,
                    store_id,
                    &raw_idb_key,
                    &all_records,
                    Some(&blob_root),
                    0,
                )
                .is_err(),
                "symlinked external IndexedDB blob file must be rejected"
            );
        }
    }

    #[test]
    fn test_termius_phase_c_preserves_distinct_manual_proxy_routes_and_redacts_alias_port_user() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");

        // 预先写入两条纯手动主机：指向同一远端 (10.50.60.70:22, root)，但分别走直连与 SOCKS5 灾备代理
        let mut manual_direct = RelayHost::new_template(0);
        manual_direct.codename = "manual-direct".to_string();
        manual_direct.real_host = "10.50.60.70".to_string();
        manual_direct.real_port = 22;
        manual_direct.real_user = "root".to_string();
        manual_direct.proxy = ProxyConfig::None;
        manual_direct.termius_host_id = None;

        let mut manual_backup = RelayHost::new_template(1);
        manual_backup.codename = "manual-socks-backup".to_string();
        manual_backup.real_host = "10.50.60.70".to_string();
        manual_backup.real_port = 22;
        manual_backup.real_user = "root".to_string();
        manual_backup.proxy = ProxyConfig::Socks5 {
            host: "127.0.0.1".to_string(),
            port: 7890,
            username: None,
            password: None,
        };
        manual_backup.termius_host_id = None;
        storage
            .save_hosts(&[manual_direct, manual_backup])
            .expect("seed manual routes");

        // 构造包含一台带 `real_user@` + 非 22 端口的 Termius 离线数据库
        let raw_mk = [0x42u8; 32];
        let key_file = dir.path().join("termius_mk.key");
        fs::write(&key_file, BASE64.encode(&raw_mk)).unwrap();
        let termius_dir = dir.path().join("termius_data");
        let ldb_dir = termius_dir
            .join("IndexedDB")
            .join("file__0.indexeddb.leveldb");
        fs::create_dir_all(&ldb_dir).unwrap();

        let enc_label = seal_termius_field(&raw_mk, &[1u8; 24], "ops@sg-edge:22022");
        let enc_addr = seal_termius_field(&raw_mk, &[2u8; 24], "198.51.100.99");
        let enc_user = seal_termius_field(&raw_mk, &[3u8; 24], "ops");
        let enc_pwd = seal_termius_field(&raw_mk, &[4u8; 24], "SgPwd!2026");

        let make_db_meta = |db_name: &str, db_id: u64| -> (bool, Vec<u8>, Vec<u8>) {
            let mut k = vec![0, 0, 0, 0, 0xc9];
            write_varint(&mut k, 0);
            write_varint(&mut k, db_name.len() as u64);
            k.extend_from_slice(&encode_utf16_be(db_name));
            (true, k, vec![db_id as u8])
        };
        let make_store_meta = |db_id: u64| -> (bool, Vec<u8>, Vec<u8>) {
            let mut k = make_idb_prefix(db_id, 0, 0, &[50]);
            write_varint(&mut k, 1);
            k.push(0);
            (true, k, encode_utf16_be("items"))
        };
        let make_row_key = |db_id: u64, row_id: f64| -> Vec<u8> {
            let mut k = make_idb_prefix(db_id, 1, 1, &[]);
            k.push(3);
            k.extend_from_slice(&row_id.to_le_bytes());
            k
        };

        let host_obj = encode_v8_object(&[
            ("id", V8Val::Int(101)),
            ("label", V8Val::String(enc_label)),
            ("address", V8Val::String(enc_addr)),
            ("port", V8Val::Int(22022)),
            (
                "ssh_config",
                V8Val::Object(HashMap::from([("id".to_string(), V8Val::Int(301))])),
            ),
        ]);
        let ssh_cfg_obj = encode_v8_object(&[
            ("id", V8Val::Int(301)),
            ("port", V8Val::Int(22022)),
            (
                "identity",
                V8Val::Object(HashMap::from([("id".to_string(), V8Val::Int(201))])),
            ),
        ]);
        let ident_obj = encode_v8_object(&[
            ("id", V8Val::Int(201)),
            ("username", V8Val::String(enc_user)),
            ("password", V8Val::String(enc_pwd)),
        ]);

        let ops = vec![
            make_db_meta("hosts", 1),
            make_store_meta(1),
            (true, make_row_key(1, 1.0), wrap_idb_value(&host_obj, false)),
            make_db_meta("ssh_configs", 2),
            make_store_meta(2),
            (
                true,
                make_row_key(2, 1.0),
                wrap_idb_value(&ssh_cfg_obj, false),
            ),
            make_db_meta("ssh_identities", 3),
            make_store_meta(3),
            (
                true,
                make_row_key(3, 1.0),
                wrap_idb_value(&ident_obj, false),
            ),
        ];
        fs::write(ldb_dir.join("CURRENT"), "MANIFEST-000001\n").unwrap();
        fs::write(ldb_dir.join("000003.log"), build_log_file(1, &ops)).unwrap();

        let report =
            import_termius_local(Some(&termius_dir), Some(&key_file), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.deduped_removed, 0);

        let final_hosts = storage.load_hosts().unwrap();
        // 验证 [MED-04]：两条异构代理的纯手动主机必须全部保留，不得被 Phase C 合并删除
        assert_eq!(
            final_hosts.len(),
            3,
            "both manual hosts with distinct proxy routes must survive Phase C: {:?}",
            final_hosts.iter().map(|h| &h.codename).collect::<Vec<_>>()
        );
        assert!(final_hosts.iter().any(|h| h.codename == "manual-direct"));
        assert!(final_hosts.iter().any(|h| h.codename == "manual-socks-backup"));

        // 验证 [LOW-04]：Termius 新导入主机的 codename、label 与报告摘要不得包含 `ops` 或 `22022`
        let imported_host = final_hosts
            .iter()
            .find(|h| h.termius_host_id.is_some())
            .expect("imported termius host");
        assert_eq!(imported_host.codename, "sg-edge");
        let summary = format_termius_import_report(&report);
        for forbidden in ["ops", "22022", "198.51.100.99"] {
            assert!(
                !imported_host.codename.contains(forbidden)
                    && !imported_host.label.contains(forbidden)
                    && !summary.contains(forbidden),
                "Termius import leaked `{}`: codename={}, label={}, report={}",
                forbidden,
                imported_host.codename,
                imported_host.label,
                summary
            );
        }
    }
}
