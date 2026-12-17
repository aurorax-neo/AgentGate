use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use uuid::Uuid;

use crate::models::{ProxyConfig, RealAuthConfig, RelayHost};
use crate::ssh_relay::{decode_upstream_private_key, normalize_private_key_pem};
use crate::storage::EncryptedStorage;

#[derive(Debug, Clone)]
pub struct ImportedHostSummary {
    pub codename: String,
    pub original_alias: String,
    pub auth_label: &'static str,
    pub proxy_badge: String,
}

#[derive(Debug, Clone, Default)]
pub struct SshConfigImportReport {
    pub imported: Vec<ImportedHostSummary>,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
struct RawSshHostEntry {
    alias: String,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_files: Vec<String>,
    proxy_command: Option<String>,
}

/// 单份 `ssh_config` 配置文件允许读取的最大体积（4 MiB，防大文件 OOM，修复 [LOW-01]）
const MAX_SSH_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// 从指定 OpenSSH / Termius `ssh_config` 文件批量导入主机到 `EncryptedStorage`
pub fn import_ssh_config_file(
    path: &Path,
    storage: &EncryptedStorage,
    dry_run: bool,
) -> Result<SshConfigImportReport> {
    let content = crate::storage::read_bounded_regular_file_to_string(
        path,
        MAX_SSH_CONFIG_FILE_BYTES,
        "ssh_config 文件",
    )?;
    import_ssh_config_str(&content, path.parent(), storage, dry_run)
}

/// 从 `ssh_config` 文本批量解析并导入主机到 `EncryptedStorage`
pub fn import_ssh_config_str(
    content: &str,
    base_dir: Option<&Path>,
    storage: &EncryptedStorage,
    dry_run: bool,
) -> Result<SshConfigImportReport> {
    let (entries, skipped, parse_warnings) = parse_ssh_config(content);
    let (default_bind_host, default_agent_auth_mode) =
        crate::storage::load_import_defaults(storage.base_dir());

    let apply_import =
        |hosts: &mut Vec<RelayHost>| -> Result<(bool, (SshConfigImportReport, Vec<RelayHost>))> {
        let mut hosts_to_sync: Vec<RelayHost> = Vec::new();
        let mut report = SshConfigImportReport {
            imported: Vec::new(),
            skipped: skipped.clone(),
            warnings: parse_warnings.clone(),
            dry_run,
        };
        let mut used_codenames: HashSet<String> = hosts
            .iter()
            .map(|h| h.codename.to_ascii_lowercase())
            .collect();
        let mut used_ports: HashSet<(String, u16)> = hosts
            .iter()
            .map(|h| (h.local_bind_host.clone(), h.local_port))
            .collect();
        let mut existing_endpoints: HashSet<(String, u16, String)> = hosts
            .iter()
            .map(|h| {
                crate::termius_import::canonical_endpoint_key(
                    &h.real_host,
                    h.real_port,
                    &h.real_user,
                )
            })
            .collect();

        for entry in &entries {
            let raw_host = match entry.hostname.as_deref().map(str::trim) {
                Some(h) if !h.is_empty() => h.to_string(),
                _ if looks_like_direct_host(&entry.alias) => entry.alias.clone(),
                _ => {
                    report.skipped.push(format!(
                        "Host `{}` 缺少 HostName，已跳过",
                        sanitize_import_display_name(&entry.alias, "", "")
                    ));
                    continue;
                }
            };
            let real_host = match raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|inner| inner.parse::<std::net::IpAddr>().ok())
            {
                Some(ip) => ip.to_string(),
                None => raw_host,
            };

            let real_port = entry.port.filter(|&p| p > 0).unwrap_or(22);
            let real_user = entry
                .user
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .unwrap_or("root")
                .to_string();

            let (proxy, proxy_warning) = match entry.proxy_command.as_deref() {
                Some(cmd) => parse_proxy_command(&entry.alias, cmd),
                None => (ProxyConfig::None, None),
            };

            let safe_alias_display = sanitize_import_display_name_with_context(
                &entry.alias,
                &real_host,
                real_port,
                &real_user,
                Some(&proxy),
            );
            let ep_key =
                crate::termius_import::canonical_endpoint_key(&real_host, real_port, &real_user);
            if !existing_endpoints.insert(ep_key) {
                report.skipped.push(format!(
                    "Host `{}` 对应的远端端点已存在于仓库中，已幂等跳过避免重复导入",
                    safe_alias_display
                ));
                continue;
            }

            let alias_seed = sanitize_import_alias_seed_with_context(
                &entry.alias,
                &real_host,
                real_port,
                &real_user,
                Some(&proxy),
                "ssh-node",
            );
            let codename =
                normalize_and_dedup_codename(&alias_seed, &real_user, &mut used_codenames);

            let (real_auth, auth_warnings) = resolve_real_auth(
                &codename,
                &entry.identity_files,
                base_dir,
                storage.base_dir(),
            );
            report.warnings.extend(auth_warnings);

            if let Some(w) = proxy_warning {
                // 使用脱敏后 codename 替换可能含原别名的前缀，避免警告行泄漏敏感别名
                let replaced = w.replacen(&format!("[{}]", entry.alias), &format!("[{}]", codename), 1);
                report.warnings.push(replaced);
            }

            let bind_host = default_bind_host.clone();
            let local_port = RelayHost::allocate_unique_local_port(&bind_host, &used_ports);
            used_ports.insert((bind_host.clone(), local_port));

            // 避免把真实远端 IP / 域名、真实远端用户名、非 22 端口或代理信息误写入 label 字段（修复 [HIGH-02] / [LOW-04]）
            let cleaned_label = sanitize_import_alias_seed_with_context(
                &entry.alias,
                &real_host,
                real_port,
                &real_user,
                Some(&proxy),
                "",
            );
            let label = if cleaned_label.is_empty()
                || cleaned_label.eq_ignore_ascii_case(&real_user)
            {
                "导入自 ssh_config".to_string()
            } else {
                cleaned_label
            };

            let now = RelayHost::now_str();
            let mut host = RelayHost {
                id: Uuid::new_v4(),
                codename: codename.clone(),
                label,
                group: String::new(),
                local_bind_host: bind_host,
                local_port,
                agent_password: RelayHost::generate_ephemeral_password(),
                real_host,
                real_port,
                real_user,
                real_auth,
                proxy,
                agent_auth_mode: default_agent_auth_mode,
                dedicated_key_openssh_pem: None,
                pinned_host_key_openssh: None,
                termius_host_id: None,
                created_at: now.clone(),
                updated_at: now,
            };

            if !dry_run {
                storage.prepare_dedicated_agent_key_in_memory(&mut host, false)?;
                hosts_to_sync.push(host.clone());
            }

            report.imported.push(ImportedHostSummary {
                codename,
                original_alias: safe_alias_display,
                auth_label: host.real_auth.label(),
                proxy_badge: host.proxy.redacted_badge_text().to_string(),
            });
            hosts.push(host);
        }

        let changed = !dry_run && !report.imported.is_empty();
        Ok((changed, (report, hosts_to_sync)))
    };

    if dry_run {
        let mut hosts = storage.load_hosts()?;
        let (_, (report, _)) = apply_import(&mut hosts)?;
        Ok(report)
    } else {
        let (report, hosts_to_sync) = storage.transact_hosts(apply_import)?;
        // 仅在 vault.enc 事务提交成功后才落盘专用密钥文件（修复 [MED-04]）
        for host in &hosts_to_sync {
            storage.sync_dedicated_key_file(host)?;
        }
        Ok(report)
    }
}

fn strip_ascii_ci(input: &str, needle: &str) -> String {
    if needle.is_empty() || needle.len() > input.len() {
        return input.to_string();
    }
    let in_b = input.as_bytes();
    let n_b = needle.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < in_b.len() {
        if i + n_b.len() <= in_b.len() && in_b[i..i + n_b.len()].eq_ignore_ascii_case(n_b) {
            i += n_b.len();
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn collapse_sep_variant(raw: &str, sep: char) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push(sep);
            prev_sep = true;
        }
    }
    while out.ends_with(sep) {
        out.pop();
    }
    out
}

fn strip_embedded_ipv4_literals(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if prev_ok && bytes[i].is_ascii_digit() {
            let mut j = i;
            let mut sep: Option<u8> = None;
            let mut octets = 0usize;
            let mut valid = true;
            while octets < 4 {
                let d_start = j;
                while j < bytes.len() && bytes[j].is_ascii_digit() && j - d_start < 4 {
                    j += 1;
                }
                let d_len = j - d_start;
                if d_len == 0 || d_len > 3 {
                    valid = false;
                    break;
                }
                let Ok(val) = input[d_start..j].parse::<u16>() else {
                    valid = false;
                    break;
                };
                if val > 255 {
                    valid = false;
                    break;
                }
                octets += 1;
                if octets < 4 {
                    if j >= bytes.len() {
                        valid = false;
                        break;
                    }
                    let s = bytes[j];
                    if s != b'.' && s != b'-' && s != b'_' {
                        valid = false;
                        break;
                    }
                    if let Some(prev_s) = sep {
                        if prev_s != s {
                            valid = false;
                            break;
                        }
                    } else {
                        sep = Some(s);
                    }
                    j += 1;
                }
            }
            let next_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
            if valid && octets == 4 && next_ok {
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// 仅在 ASCII 字母数字词元边界处按大小写无关剥离敏感词元（防止误伤如 `devops` 中的 `ops`）
fn strip_token_ascii_ci(input: &str, needle: &str) -> String {
    if needle.is_empty() || needle.len() > input.len() {
        return input.to_string();
    }
    let in_b = input.as_bytes();
    let n_b = needle.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < in_b.len() {
        let prev_ok = i == 0 || !in_b[i - 1].is_ascii_alphanumeric();
        if prev_ok
            && i + n_b.len() <= in_b.len()
            && in_b[i..i + n_b.len()].eq_ignore_ascii_case(n_b)
        {
            let end = i + n_b.len();
            let next_ok = end == in_b.len() || !in_b[end].is_ascii_alphanumeric();
            if next_ok {
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn push_host_variants(variants: &mut Vec<String>, raw_host: &str) {
    let host_clean = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host_clean.len() < 4 {
        return;
    }
    variants.push(host_clean.to_string());
    let dash = collapse_sep_variant(host_clean, '-');
    if dash.len() >= 4 {
        variants.push(dash);
    }
    let under = collapse_sep_variant(host_clean, '_');
    if under.len() >= 4 {
        variants.push(under);
    }
    if let Ok(std::net::IpAddr::V6(v6)) = host_clean.parse::<std::net::IpAddr>() {
        let canon = v6.to_string();
        let segs = v6.segments();
        let full_pad = segs.map(|s| format!("{:04x}", s)).join(":");
        let full_raw = segs.map(|s| format!("{:x}", s)).join(":");
        for v in [canon, full_pad, full_raw] {
            variants.push(v.clone());
            let d = collapse_sep_variant(&v, '-');
            if d.len() >= 4 {
                variants.push(d);
            }
        }
    }
}

/// 清洗导入来源的原始主机别名，剥离真实 IP / 域名（含连字符/下划线变形）、内嵌用户名、非 22 远端端口及代理主机/端口/凭据，
/// 防止将真实连接元数据编入暴露给 AI Agent 的 `codename`、`label` 或 CLI 摘要中（修复 [HIGH-02] / [LOW-04]）。
pub(crate) fn sanitize_import_alias_seed_with_context(
    raw_alias: &str,
    real_host: &str,
    real_port: u16,
    real_user: &str,
    proxy: Option<&ProxyConfig>,
    fallback: &str,
) -> String {
    let trimmed = raw_alias.trim();
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    let host_clean = real_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let user_clean = real_user.trim();
    if (!host_clean.is_empty() && trimmed.eq_ignore_ascii_case(host_clean))
        || (!user_clean.is_empty() && trimmed.eq_ignore_ascii_case(user_clean))
        || trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok()
    {
        return fallback.to_string();
    }

    let mut variants: Vec<String> = Vec::new();
    let mut token_variants: Vec<String> = Vec::new();
    push_host_variants(&mut variants, host_clean);

    if !user_clean.is_empty() {
        variants.push(format!("{}@", user_clean));
        if user_clean.len() >= 3 {
            token_variants.push(user_clean.to_string());
        }
    }
    if real_port != 0 && real_port != 22 {
        variants.push(format!(":{}", real_port));
        if real_port >= 100 {
            token_variants.push(real_port.to_string());
        }
    }
    if let Some(p) = proxy {
        match p {
            ProxyConfig::None => {}
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            }
            | ProxyConfig::HttpConnect {
                host,
                port,
                username,
                password,
            } => {
                push_host_variants(&mut variants, host);
                if *port > 0 {
                    variants.push(format!(":{}", port));
                    if *port >= 100 {
                        token_variants.push(port.to_string());
                    }
                }
                if let Some(pu) = username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    variants.push(format!("{}@", pu));
                    if pu.len() >= 3 {
                        token_variants.push(pu.to_string());
                    }
                }
                if let Some(pp) = password.as_deref().filter(|s| s.len() >= 2) {
                    variants.push(pp.to_string());
                }
            }
        }
    }

    variants.sort_by_key(|v| std::cmp::Reverse(v.len()));
    variants.dedup();
    token_variants.sort_by_key(|v| std::cmp::Reverse(v.len()));
    token_variants.dedup();

    let mut cleaned = trimmed.to_string();
    for v in &variants {
        cleaned = strip_ascii_ci(&cleaned, v);
    }
    for tv in &token_variants {
        cleaned = strip_token_ascii_ci(&cleaned, tv);
    }
    cleaned = strip_embedded_ipv4_literals(&cleaned);

    let cleaned = cleaned
        .trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '-' | '_' | '.' | ':' | '@' | '(' | ')' | '[' | ']')
        })
        .to_string();
    if cleaned.is_empty()
        || (!user_clean.is_empty() && cleaned.eq_ignore_ascii_case(user_clean))
    {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(crate) fn sanitize_import_alias_seed(
    raw_alias: &str,
    real_host: &str,
    real_user: &str,
    fallback: &str,
) -> String {
    sanitize_import_alias_seed_with_context(raw_alias, real_host, 22, real_user, None, fallback)
}

/// 生成供 CLI 终端导入摘要安全展示的脱敏别名（绝不向终端回显真实远端 IP / 域名、用户名、非 22 端口或代理信息）
pub(crate) fn sanitize_import_display_name_with_context(
    raw_alias: &str,
    real_host: &str,
    real_port: u16,
    real_user: &str,
    proxy: Option<&ProxyConfig>,
) -> String {
    sanitize_import_alias_seed_with_context(
        raw_alias,
        real_host,
        real_port,
        real_user,
        proxy,
        "<redacted-alias>",
    )
}

pub(crate) fn sanitize_import_display_name(
    raw_alias: &str,
    real_host: &str,
    real_user: &str,
) -> String {
    sanitize_import_alias_seed(raw_alias, real_host, real_user, "<redacted-alias>")
}

/// 规范化并去重 `codename`：
/// - 仅保留 `[a-zA-Z0-9_-]`；
/// - 禁止使用保留名 `agent`；
/// - 强制规避 `codename == real_user`（不区分大小写）；
/// - 对已存在及同批次导入的代号执行不区分大小写去重（追加 `-2`, `-3`, ...）。
pub fn normalize_and_dedup_codename(
    raw_alias: &str,
    real_user: &str,
    used_lower: &mut HashSet<String>,
) -> String {
    let mut base = String::with_capacity(raw_alias.len());
    let mut prev_dash = false;
    for ch in raw_alias.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            base.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '-' {
            if !prev_dash && !base.is_empty() {
                base.push('-');
                prev_dash = true;
            }
        } else if !prev_dash && !base.is_empty() {
            base.push('-');
            prev_dash = true;
        }
    }
    while base.ends_with('-') || base.ends_with('_') {
        base.pop();
    }
    while base.starts_with('-') || base.starts_with('_') {
        base.remove(0);
    }

    if base.is_empty() {
        base = "imported-host".to_string();
    }
    if base.eq_ignore_ascii_case("agent") {
        base = "agent-node".to_string();
    }
    if base.eq_ignore_ascii_case(real_user.trim()) {
        // 避免把真实远端用户名带入代号前缀，直接改用中性代号前缀
        base = "ssh-node".to_string();
    }

    let mut candidate = base.clone();
    let mut suffix = 2usize;
    while used_lower.contains(&candidate.to_ascii_lowercase())
        || candidate.eq_ignore_ascii_case("agent")
        || candidate.eq_ignore_ascii_case(real_user.trim())
    {
        candidate = format!("{}-{}", base, suffix);
        suffix += 1;
    }

    used_lower.insert(candidate.to_ascii_lowercase());
    candidate
}

fn parse_ssh_config(content: &str) -> (Vec<RawSshHostEntry>, Vec<String>, Vec<String>) {
    let cleaned = content.trim_start_matches('\u{feff}');

    #[derive(Clone, Copy)]
    enum ActiveScope {
        None,
        GlobalWildcard,
        Concrete,
    }

    let mut entries: Vec<RawSshHostEntry> = Vec::new();
    let mut global_defaults = RawSshHostEntry::default();
    let mut skipped: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut scope = ActiveScope::None;
    let mut active_indices: Vec<usize> = Vec::new();

    for (line_no, raw_line) in cleaned.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some((key, value)) = split_ssh_directive(trimmed) else {
            continue;
        };

        if key.eq_ignore_ascii_case("Match") {
            scope = ActiveScope::None;
            active_indices.clear();
            // 不回显原始 Match 条件（可能包含内网网段、私有域名或真实用户名，修复 [MED-02]）
            skipped.push(format!(
                "第 {} 行 `Match` 条件块暂不支持批量导入，已跳过",
                line_no + 1
            ));
            continue;
        }

        if key.eq_ignore_ascii_case("Host") {
            active_indices.clear();
            let patterns = split_ssh_tokens(value);
            if patterns.len() == 1 && patterns[0] == "*" {
                scope = ActiveScope::GlobalWildcard;
                continue;
            }

            let mut matched_any_concrete = false;
            for pat in patterns {
                if pat.contains('*') || pat.contains('?') || pat.starts_with('!') {
                    // 不回显通配/排除模式原文（可能包含企业私有域名后缀或网段，修复 [MED-02]）
                    skipped.push(format!(
                        "第 {} 行通配或排除模式 `Host` 规则已跳过",
                        line_no + 1
                    ));
                    continue;
                }
                matched_any_concrete = true;
                if let Some(idx) = entries
                    .iter()
                    .position(|e| e.alias.eq_ignore_ascii_case(&pat))
                {
                    active_indices.push(idx);
                } else {
                    entries.push(RawSshHostEntry {
                        alias: pat,
                        ..Default::default()
                    });
                    active_indices.push(entries.len() - 1);
                }
            }
            scope = if matched_any_concrete {
                ActiveScope::Concrete
            } else {
                ActiveScope::None
            };
            continue;
        }

        let unquoted = strip_quotes(value);
        match scope {
            ActiveScope::None => {}
            ActiveScope::GlobalWildcard => {
                apply_directive(
                    &mut global_defaults,
                    key,
                    unquoted,
                    line_no + 1,
                    &mut warnings,
                );
            }
            ActiveScope::Concrete => {
                for &idx in &active_indices {
                    apply_directive(
                        &mut entries[idx],
                        key,
                        unquoted,
                        line_no + 1,
                        &mut warnings,
                    );
                }
            }
        }
    }

    // OpenSSH 首次匹配优先：仅在具体 Host 块未声明时继承 `Host *` 默认项
    for entry in &mut entries {
        if entry.port.is_none() {
            entry.port = global_defaults.port;
        }
        if entry.user.is_none() {
            entry.user = global_defaults.user.clone();
        }
        if entry.proxy_command.is_none() {
            entry.proxy_command = global_defaults.proxy_command.clone();
        }
        for idf in &global_defaults.identity_files {
            if !entry.identity_files.contains(idf) {
                entry.identity_files.push(idf.clone());
            }
        }
    }

    (entries, skipped, warnings)
}

fn apply_directive(
    target: &mut RawSshHostEntry,
    key: &str,
    value: &str,
    line_no: usize,
    warnings: &mut Vec<String>,
) {
    if key.eq_ignore_ascii_case("HostName") {
        if target.hostname.is_none() && !value.is_empty() {
            target.hostname = Some(value.to_string());
        }
    } else if key.eq_ignore_ascii_case("Port") {
        if target.port.is_none() {
            match value.parse::<u16>() {
                Ok(p) if p > 0 => target.port = Some(p),
                _ => warnings.push(format!(
                    "第 {} 行 Port 值 `{}` 无效，已回退默认端口 22",
                    line_no, value
                )),
            }
        }
    } else if key.eq_ignore_ascii_case("User") {
        if target.user.is_none() && !value.is_empty() {
            target.user = Some(value.to_string());
        }
    } else if key.eq_ignore_ascii_case("IdentityFile") {
        if !value.is_empty() && !target.identity_files.iter().any(|p| p == value) {
            target.identity_files.push(value.to_string());
        }
    } else if key.eq_ignore_ascii_case("ProxyCommand")
        && target.proxy_command.is_none()
        && !value.is_empty()
        && !value.eq_ignore_ascii_case("none")
    {
        target.proxy_command = Some(value.to_string());
    }
}

fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let mut split_idx = None;
    for (i, ch) in line.char_indices() {
        if ch.is_whitespace() || ch == '=' {
            split_idx = Some(i);
            break;
        }
    }
    let idx = split_idx?;
    let key = line[..idx].trim();
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    Some((key, rest))
}

fn split_ssh_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in raw.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn strip_quotes(val: &str) -> &str {
    let t = val.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"'))
            || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim()
    } else {
        t
    }
}

fn looks_like_direct_host(alias: &str) -> bool {
    let trimmed = alias.trim();
    let unwrapped = trimmed.trim_start_matches('[').trim_end_matches(']');
    unwrapped.parse::<std::net::IpAddr>().is_ok()
        || (trimmed.contains('.') && !trimmed.contains(char::is_whitespace))
}

fn resolve_identity_path(raw: &str, base_dir: Option<&Path>) -> Option<PathBuf> {
    let trimmed = strip_quotes(raw);
    if trimmed.is_empty() {
        return None;
    }
    // 跳过含未展开 OpenSSH token（如 %r、%h）的动态路径
    if trimmed.contains('%') && !trimmed.replace("%%", "").is_empty() && trimmed.replace("%%", "").contains('%') {
        return None;
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return dirs::home_dir().map(|h| h.join(rest));
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        return Some(p);
    }
    if let Some(dir) = base_dir {
        let joined = dir.join(&p);
        if joined.exists() {
            return Some(joined);
        }
    }
    dirs::home_dir().map(|h| h.join(".ssh").join(p))
}

/// IdentityFile 最大读取体积限制（64 KiB），避免指向超大文件或非普通文件触发 OOM/挂起
const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;

/// 逐级检查目标路径及其祖先目录中是否存在符号链接，防止压缩包内目录软链绕过末级 `symlink_metadata` 检查（修复 [MED-02] / [MED-06]）
fn path_has_symlink_component(path: &Path, trusted_roots: &[Option<&Path>]) -> bool {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let abs_norm = crate::storage::strip_windows_verbatim_prefix(abs);

    // 优先匹配最长受信任根目录（支持 macOS/Windows 大小写无关与 verbatim 剥离），仅对根目录之下的相对组件做软链与 `..` 检查
    let mut best_match: Option<(usize, PathBuf, PathBuf)> = None;
    for root in trusted_roots.iter().flatten() {
        if let Some(rel) = crate::storage::strip_prefix_platform(&abs_norm, root) {
            let root_norm = crate::storage::strip_windows_verbatim_prefix(root.to_path_buf());
            let score = root_norm
                .components()
                .filter(|c| !matches!(c, std::path::Component::CurDir))
                .count();
            if best_match
                .as_ref()
                .is_none_or(|(best_score, _, _)| score > *best_score)
            {
                best_match = Some((score, root_norm, rel));
            }
        }
    }

    let (mut cur, tail) = match best_match {
        Some((_, root_norm, rel)) => (root_norm, rel),
        None => (PathBuf::new(), abs_norm),
    };
    for comp in tail.components() {
        if matches!(comp, std::path::Component::CurDir) {
            continue;
        }
        if matches!(comp, std::path::Component::ParentDir) {
            return true;
        }
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
    }
    false
}

fn resolve_real_auth(
    codename: &str,
    identity_files: &[String],
    base_dir: Option<&Path>,
    vault_dir: &Path,
) -> (RealAuthConfig, Vec<String>) {
    let mut warnings = Vec::new();
    let vault_canon = fs::canonicalize(vault_dir).unwrap_or_else(|_| vault_dir.to_path_buf());
    let base_canon = base_dir.and_then(|d| fs::canonicalize(d).ok());
    let ssh_dir_raw = dirs::home_dir().map(|h| h.join(".ssh"));
    let ssh_dir_canon = ssh_dir_raw
        .as_ref()
        .and_then(|d| fs::canonicalize(d).ok());

    for raw_path in identity_files {
        let Some(resolved) = resolve_identity_path(raw_path, base_dir) else {
            warnings.push(format!(
                "代号 [{}] 的 IdentityFile 含动态变量或无法展开，已跳过",
                codename
            ));
            continue;
        };
        if fs::symlink_metadata(&resolved).is_err() {
            warnings.push(format!(
                "代号 [{}] 的 IdentityFile 无法访问，已跳过",
                codename
            ));
            continue;
        }
        let Ok(canon) = fs::canonicalize(&resolved) else {
            warnings.push(format!(
                "代号 [{}] 的 IdentityFile 路径解析失败（可能为悬空符号链接），已跳过",
                codename
            ));
            continue;
        };
        // 安全拦截：禁止将 AgentGate 自身金库/专用密钥目录作为上游 IdentityFile 导入（跨平台忽略大小写与 verbatim 前缀，修复 [MED-02]）
        if crate::storage::path_starts_with_platform(&canon, &vault_canon) {
            warnings.push(format!(
                "代号 [{}] 的 IdentityFile 指向 AgentGate 内部金库目录，已出于安全隔离策略拒绝",
                codename
            ));
            continue;
        }
        // 安全拦截：若 IdentityFile 本身或其任一祖先目录为符号链接（或含 `..` 回溯），其真实目标必须位于 ~/.ssh 或 ssh_config 所在目录内（修复 [MED-06]）
        let has_symlink_or_traversal = path_has_symlink_component(
            &resolved,
            &[base_dir, base_canon.as_deref(), ssh_dir_raw.as_deref(), ssh_dir_canon.as_deref()],
        );
        if has_symlink_or_traversal {
            let in_trusted_dir = ssh_dir_canon
                .as_ref()
                .is_some_and(|d| crate::storage::path_starts_with_platform(&canon, d))
                || base_canon
                    .as_ref()
                    .is_some_and(|d| crate::storage::path_starts_with_platform(&canon, d));
            if !in_trusted_dir {
                warnings.push(format!(
                    "代号 [{}] 的 IdentityFile 符号链接指向受信任目录之外（或包含路径回溯），已出于安全隔离策略拒绝",
                    codename
                ));
                continue;
            }
        }
        let mut raw_pem = match crate::storage::read_bounded_regular_file_to_string(
            &canon,
            MAX_IDENTITY_FILE_BYTES,
            "IdentityFile",
        ) {
            Ok(content) => content,
            Err(_) => {
                warnings.push(format!(
                    "代号 [{}] 的 IdentityFile 非常规文件、无法读取或体积超过 {} KiB 上限，已跳过",
                    codename,
                    MAX_IDENTITY_FILE_BYTES / 1024
                ));
                continue;
            }
        };
        let mut normalized = normalize_private_key_pem(&raw_pem);
        crate::storage::zeroize_string(&mut raw_pem);
        match decode_upstream_private_key(&normalized, None) {
            Ok(_) => {
                return (
                    RealAuthConfig::PrivateKey {
                        private_key_pem: normalized,
                        passphrase: None,
                        fallback_password: None,
                    },
                    warnings,
                );
            }
            Err(err) => {
                let err_text = err.to_string();
                let is_encrypted_key = normalized.contains("-----BEGIN ")
                    && normalized.contains("PRIVATE KEY-----")
                    && (err_text.contains("口令")
                        || err_text.to_ascii_lowercase().contains("encrypted"));
                if is_encrypted_key {
                    warnings.push(format!(
                        "代号 [{}] 已导入受口令保护的私钥 PEM，请在工作台补充解密口令 ({})",
                        codename, err
                    ));
                    return (
                        RealAuthConfig::PrivateKey {
                            private_key_pem: normalized,
                            passphrase: None,
                            fallback_password: None,
                        },
                        warnings,
                    );
                }
                crate::storage::zeroize_string(&mut normalized);
                warnings.push(format!(
                    "代号 [{}] 的 IdentityFile 内容不是有效私钥，已跳过 ({})",
                    codename, err
                ));
            }
        }
    }

    if !identity_files.is_empty() {
        warnings.push(format!(
            "代号 [{}] 未找到可用私钥，已回退为空密码占位，请在工作台补充真实凭据",
            codename
        ));
    }
    (
        RealAuthConfig::Password {
            password: String::new(),
        },
        warnings,
    )
}

/// 解析常见 `ProxyCommand`（如 `nc -X 5 -x 127.0.0.1:1080 %h %p` / `nc -X connect -x ...` / `ncat --proxy`）
fn parse_proxy_command(codename: &str, cmd: &str) -> (ProxyConfig, Option<String>) {
    let tokens = split_ssh_tokens(cmd);
    let mut is_http = false;
    let mut is_socks5 = false;
    let mut proxy_endpoint: Option<String> = None;

    let mut i = 0usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if t == "-X" && i + 1 < tokens.len() {
            let mode = tokens[i + 1].as_str();
            if mode == "5" {
                is_socks5 = true;
            } else if mode.eq_ignore_ascii_case("connect") {
                is_http = true;
            }
            i += 2;
            continue;
        }
        if t == "-x" && i + 1 < tokens.len() {
            proxy_endpoint = Some(tokens[i + 1].clone());
            i += 2;
            continue;
        }
        if t == "--proxy-type" && i + 1 < tokens.len() {
            let mode = tokens[i + 1].to_ascii_lowercase();
            if mode == "socks5" {
                is_socks5 = true;
            } else if mode == "http" {
                is_http = true;
            }
            i += 2;
            continue;
        }
        if t == "--proxy" && i + 1 < tokens.len() {
            proxy_endpoint = Some(tokens[i + 1].clone());
            i += 2;
            continue;
        }
        i += 1;
    }

    if let Some(ep) = proxy_endpoint
        && let Some((host, port)) = split_host_port(&ep)
    {
        if is_http {
            return (
                ProxyConfig::HttpConnect {
                    host,
                    port,
                    username: None,
                    password: None,
                },
                None,
            );
        }
        if is_socks5 {
            return (
                ProxyConfig::Socks5 {
                    host,
                    port,
                    username: None,
                    password: None,
                },
                None,
            );
        }
    }

    (
        ProxyConfig::None,
        Some(format!(
            "代号 [{}] 的 ProxyCommand 暂无法自动映射为 SOCKS5/HTTP 代理，已按直连导入",
            codename
        )),
    )
}

fn split_host_port(ep: &str) -> Option<(String, u16)> {
    let trimmed = ep.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((host.to_string(), port));
    }
    let (host, port_part) = trimmed.rsplit_once(':')?;
    let port = port_part.parse::<u16>().ok().filter(|&p| p > 0)?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// 格式化适合 CLI 展示的脱敏导入摘要（不含任何明文密码/私钥或真实地址）
pub fn format_import_report(report: &SshConfigImportReport) -> String {
    let mut lines = Vec::new();
    let mode_tag = if report.dry_run { "（预演模式，未写入仓库）" } else { "" };
    lines.push(format!(
        "导入完成{}：成功 {} 台，跳过 {} 项，提示 {} 条",
        mode_tag,
        report.imported.len(),
        report.skipped.len(),
        report.warnings.len()
    ));
    for item in &report.imported {
        lines.push(format!(
            "  + [{}] (原别名: {}, 认证: {}, 代理: {})",
            item.codename, item.original_alias, item.auth_label, item.proxy_badge
        ));
    }
    for s in &report.skipped {
        lines.push(format!("  - 跳过: {}", s));
    }
    for w in &report.warnings {
        lines.push(format!("  ! 注意: {}", w));
    }
    lines.join("\n")
}

/// 校验 CLI 输入参数、符号链接隔离与文件体积上限（纯函数，便于单测，修复 [MED-02]）
pub fn validate_import_path(path: &Path) -> Result<()> {
    let display = crate::termius_import::redact_home_prefix(path);
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow!("指定的 ssh_config 文件不存在: {}", display));
        }
        Err(err) => {
            return Err(err).with_context(|| format!("读取 ssh_config 元数据失败: {}", display));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(anyhow!("拒绝读取符号链接或非常规文件: {}", display));
    }
    if meta.len() > MAX_SSH_CONFIG_FILE_BYTES {
        return Err(anyhow!(
            "ssh_config 文件体积超过 {} MiB 安全上限: {}",
            MAX_SSH_CONFIG_FILE_BYTES / (1024 * 1024),
            display
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AgentAuthMode;
    use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};

    #[test]
    fn test_termius_ssh_config_batch_import_codename_dedup_user_avoidance_and_keys() {
        let temp = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(temp.path().join("vault")).expect("storage");

        // 预先在 vault.enc 写入一条已存在的 prod-web，验证不区分大小写去重
        let mut existing = RelayHost::new_template(0);
        existing.codename = "prod-web".to_string();
        existing.real_host = "10.0.0.1".to_string();
        existing.real_user = "ops".to_string();
        storage
            .save_hosts(std::slice::from_ref(&existing))
            .expect("seed existing");

        // 准备一把真实可读 Ed25519 私钥文件
        let key_path = temp.path().join("termius_id_ed25519");
        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("keygen");
        let pem_str = priv_key
            .to_openssh(LineEnding::LF)
            .expect("openssh")
            .to_string();
        fs::write(&key_path, &pem_str).expect("write key");

        // 模拟 Termius 导出的标准 ssh_config（含 BOM、Host * 默认值、通配符、同名碰撞、codename==real_user、保留名 agent、ProxyCommand、缺失密钥）
        let config_text = format!(
            "\u{feff}# Exported by Termius\n\
             Host *\n\
                 User ubuntu\n\
                 Port 2200\n\
             \n\
             Host \"Prod Web\"\n\
                 HostName 10.20.30.40\n\
                 Port 2222\n\
                 User deploy\n\
                 IdentityFile \"{}\"\n\
                 ProxyCommand nc -X 5 -x 127.0.0.1:7890 %h %p\n\
             \n\
             Host root\n\
                 HostName=10.20.30.41\n\
                 User=root\n\
                 IdentityFile termius_id_ed25519\n\
             \n\
             Host agent\n\
                 HostName 10.20.30.42\n\
                 ProxyCommand nc -X connect -x 127.0.0.1:8080 %h %p\n\
             \n\
             Host missing-key-box\n\
                 HostName 10.20.30.43\n\
                 IdentityFile /nonexistent/path/id_ed25519\n\
             \n\
             Host *.internal.corp !blocked\n\
                 User corp\n",
            key_path.display()
        );

        let cfg_path = temp.path().join("ssh_config");
        fs::write(&cfg_path, &config_text).expect("write ssh_config");

        // 1. 先测试 --dry-run 不落盘
        let dry_report =
            import_ssh_config_file(&cfg_path, &storage, true).expect("dry-run import");
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.imported.len(), 4);
        assert_eq!(storage.load_hosts().unwrap().len(), 1);

        // 2. 真实导入
        let report = import_ssh_config_file(&cfg_path, &storage, false).expect("real import");
        assert_eq!(report.imported.len(), 4);
        assert!(
            report.skipped.iter().any(|s| s.contains("通配或排除模式")),
            "wildcard pattern should be skipped: {:?}",
            report.skipped
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.contains("internal.corp") || s.contains("blocked")),
            "wildcard/exclusion patterns must be redacted from skipped report: {:?}",
            report.skipped
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("missing-key-box")),
            "missing IdentityFile should emit warning"
        );

        let loaded = storage.load_hosts().expect("load vault");
        assert_eq!(loaded.len(), 5);

        // 2a: `Prod Web` 与已有 `prod-web` 冲突，应自动去重为 `prod-web-2` 且导入私钥 + SOCKS5 代理
        let h_web = loaded
            .iter()
            .find(|h| h.codename == "prod-web-2")
            .expect("prod-web-2");
        assert_eq!(h_web.real_host, "10.20.30.40");
        assert_eq!(h_web.real_port, 2222);
        assert_eq!(h_web.real_user, "deploy");
        assert!(matches!(h_web.real_auth, RealAuthConfig::PrivateKey { .. }));
        assert_eq!(
            h_web.proxy,
            ProxyConfig::Socks5 {
                host: "127.0.0.1".to_string(),
                port: 7890,
                username: None,
                password: None
            }
        );
        assert!(h_web.dedicated_key_openssh_pem.is_some());

        // 2b: `Host root` + `User root` 必须自动避开 codename == real_user -> `ssh-node`，且不泄露真实用户名，相对路径 IdentityFile 生效
        let h_root = loaded
            .iter()
            .find(|h| h.codename == "ssh-node")
            .expect("ssh-node");
        assert_ne!(h_root.codename.to_ascii_lowercase(), h_root.real_user.to_ascii_lowercase());
        assert!(!h_root.codename.to_ascii_lowercase().contains("root"));
        assert!(!h_root.label.to_ascii_lowercase().contains("root"));
        assert_eq!(h_root.real_host, "10.20.30.41");
        assert_eq!(h_root.real_port, 2200, "should inherit Host * Port 2200");
        assert!(matches!(h_root.real_auth, RealAuthConfig::PrivateKey { .. }));

        // 2c: `Host agent` 必须避开保留名 `agent` -> `agent-node`，继承 `Host *` 的 `ubuntu` 与 HTTP CONNECT 代理
        let h_agent = loaded
            .iter()
            .find(|h| h.codename == "agent-node")
            .expect("agent-node");
        assert_eq!(h_agent.real_user, "ubuntu");
        assert_eq!(
            h_agent.proxy,
            ProxyConfig::HttpConnect {
                host: "127.0.0.1".to_string(),
                port: 8080,
                username: None,
                password: None
            }
        );

        // 2d: 缺失私钥文件回退为空密码占位
        let h_missing = loaded
            .iter()
            .find(|h| h.codename == "missing-key-box")
            .expect("missing-key-box");
        assert!(matches!(h_missing.real_auth, RealAuthConfig::Password { .. }));

        // 3. 格式化报告不得包含真实 IP 或私钥原文
        let summary = format_import_report(&report);
        assert!(!summary.contains("10.20.30.40"));
        assert!(!summary.contains("OPENSSH PRIVATE KEY"));

        // 4. 重复导入同一份 ssh_config 必须按 (real_host, real_port, real_user) 幂等去重，不再追加冗余条目（修复 [LOW-01]）
        let repeat_report =
            import_ssh_config_file(&cfg_path, &storage, false).expect("idempotent repeat import");
        assert_eq!(repeat_report.imported.len(), 0);
        assert!(repeat_report.skipped.iter().any(|s| s.contains("幂等跳过")));
        assert_eq!(storage.load_hosts().unwrap().len(), 5);
    }

    #[test]
    fn test_ssh_config_rejects_oversized_and_corrupted_identity_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");

        let huge_file = dir.path().join("huge.key");
        fs::write(&huge_file, vec![b'A'; 70 * 1024]).expect("write huge");

        let fake_pem = dir.path().join("fake.key");
        fs::write(
            &fake_pem,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nNOT_VALID_BASE64!!!\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .expect("write fake");

        let cfg = format!(
            "Host oversized-box\n  HostName 10.1.2.3\n  User ops\n  IdentityFile \"{}\"\n\
             Host fake-pem-box\n  HostName 10.1.2.4\n  User ops\n  IdentityFile \"{}\"\n",
            huge_file.display(),
            fake_pem.display()
        );
        let report = import_ssh_config_str(&cfg, Some(dir.path()), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 2);
        assert!(report.warnings.iter().any(|w| w.contains("上限")));
        assert!(report.warnings.iter().any(|w| w.contains("不是有效私钥")));

        let hosts = storage.load_hosts().unwrap();
        for h in hosts {
            assert!(
                matches!(h.real_auth, RealAuthConfig::Password { ref password } if password.is_empty()),
                "oversized or corrupted identity file must not be stored as PrivateKey"
            );
        }
    }

    #[test]
    fn test_ssh_config_strips_ip_alias_and_blocks_vault_or_external_symlink_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_dir = dir.path().join("vault");
        let work_dir = dir.path().join("configs");
        let external_dir = dir.path().join("external_secrets");
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&external_dir).unwrap();

        let storage = EncryptedStorage::new_in_dir(&vault_dir).expect("storage");
        // 先在金库内生成一把 AgentGate 专用密钥，测试是否被 IdentityFile 恶意自引用
        let mut existing = RelayHost::new_template(0);
        existing.codename = "existing-box".to_string();
        let (vault_key_path, _) = storage
            .ensure_dedicated_agent_key(&mut existing, true)
            .expect("dedicated key");
        storage.save_hosts(std::slice::from_ref(&existing)).unwrap();

        // 在受信任目录外放置合法私钥，并在 work_dir 下创建指向它的符号链接
        let ext_priv = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let ext_key_path = external_dir.join("leaked_id_ed25519");
        fs::write(
            &ext_key_path,
            ext_priv.to_openssh(LineEnding::LF).unwrap().as_str(),
        )
        .unwrap();

        #[cfg(unix)]
        let symlink_path = {
            use std::os::unix::fs::symlink;
            let p = work_dir.join("escape_key");
            symlink(&ext_key_path, &p).unwrap();
            p
        };
        #[cfg(not(unix))]
        let symlink_path = vault_key_path.clone();

        let cfg = format!(
            "Host 198.51.100.77\n  HostName 198.51.100.77\n  User ops\n  IdentityFile \"{}\"\n\
             Host edge-198-51-100-88\n  HostName 198.51.100.88\n  User ops\n  IdentityFile \"{}\"\n",
            vault_key_path.display(),
            symlink_path.display()
        );
        let report = import_ssh_config_str(&cfg, Some(&work_dir), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 2);

        // 1. 验证 [HIGH-02]：真实 IPv4（含连字符变体）不会进入 codename、label 或 CLI 报告
        let text = format_import_report(&report);
        for forbidden in ["198.51.100.77", "198-51-100-77", "198.51.100.88", "198-51-100-88"] {
            assert!(!text.contains(forbidden), "report leaked {}: {}", forbidden, text);
        }
        let hosts = storage.load_hosts().unwrap();
        let imported_hosts: Vec<&RelayHost> = hosts
            .iter()
            .filter(|h| h.codename != "existing-box")
            .collect();
        assert_eq!(imported_hosts.len(), 2);
        for h in imported_hosts {
            assert!(!h.codename.contains("198"));
            assert!(!h.label.contains("198"));
            // 2. 验证 [LOW-01]：金库自引用与跨目录符号链接 IdentityFile 均被拒绝，不得存为 PrivateKey
            assert!(
                matches!(h.real_auth, RealAuthConfig::Password { ref password } if password.is_empty()),
                "vault self-ref or external symlink key must be rejected for {}",
                h.codename
            );
        }
        assert!(report.warnings.iter().any(|w| w.contains("内部金库目录")));
        #[cfg(unix)]
        assert!(report.warnings.iter().any(|w| w.contains("符号链接指向受信任目录之外")));
    }

    #[test]
    fn test_ssh_config_import_respects_ui_state_defaults_and_strips_ipv6_brackets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");
        fs::write(
            dir.path().join("ui_state.json"),
            r#"{"default_local_bind_host":"::1","default_agent_auth_mode":"dedicated_key"}"#,
        )
        .unwrap();

        let cfg = "Host v6-edge\n  HostName [2001:db8::42]\n  Port 2222\n  User deploy\n";
        let report = import_ssh_config_str(cfg, None, &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        let hosts = storage.load_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].local_bind_host, "::1");
        assert_eq!(hosts[0].agent_auth_mode, AgentAuthMode::DedicatedKey);
        assert_eq!(hosts[0].real_host, "2001:db8::42");
    }

    #[test]
    fn test_ssh_config_redacts_proxy_endpoint_and_rejects_bracketed_ipv6_alias() {
        assert!(looks_like_direct_host("[2001:db8::42]"));
        assert!(looks_like_direct_host("2001:db8::42"));
        assert!(!looks_like_direct_host("prod-v6-edge"));

        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");
        let cfg = "\
Host [2001:db8::42]
  HostName [2001:db8::42]
  User ops
  ProxyCommand nc -X 5 -x 10.88.99.7:1080 %h %p
";
        let report = import_ssh_config_str(cfg, None, &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        let text = format_import_report(&report);
        assert!(
            !text.contains("10.88.99.7") && !text.contains("1080"),
            "CLI import report must not leak proxy host/port: {}",
            text
        );
        assert!(
            !text.contains("2001") && !text.contains("db8"),
            "CLI import report must not leak bracketed IPv6 alias: {}",
            text
        );
        assert!(text.contains("SOCKS5 代理"));
    }

    #[test]
    fn test_ssh_config_redacts_match_and_wildcard_patterns_in_report() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path()).expect("storage");
        let cfg = "\
Match host 10.96.1.108,*.secret.corp.local user real_admin
  Port 2222

Host *.internal.corp.net 10.96.1.* !bastion.corp.net
  User corp_ops

Host clean-node
  HostName 10.96.1.50
  User deploy
";
        let report = import_ssh_config_str(cfg, None, &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        assert_eq!(report.skipped.len(), 4);
        let text = format_import_report(&report);
        for forbidden in [
            "10.96.1.108",
            "secret.corp.local",
            "real_admin",
            "internal.corp.net",
            "10.96.1.*",
            "bastion.corp.net",
        ] {
            assert!(
                !text.contains(forbidden),
                "CLI ssh_config report leaked `{}`: {}",
                forbidden,
                text
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_ssh_config_blocks_parent_directory_symlink_escape_for_identity_file() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("tempdir");
        let import_dir = root.path().join("bundle");
        let outside_dir = root.path().join("outside_secrets");
        let vault_dir = root.path().join("vault");
        fs::create_dir_all(&import_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        let storage = EncryptedStorage::new_in_dir(&vault_dir).unwrap();

        let priv_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let pem = priv_key.to_openssh(LineEnding::LF).unwrap().to_string();
        fs::write(outside_dir.join("stolen_id_ed25519"), &pem).unwrap();

        // 在 ssh_config 同级放置指向外部敏感目录的目录软链，末级文件本身并非软链
        symlink(&outside_dir, import_dir.join("keys")).unwrap();

        let cfg = "\
Host sneaky-node
  HostName 198.51.100.30
  User deploy
  IdentityFile keys/stolen_id_ed25519
";
        let report = import_ssh_config_str(cfg, Some(&import_dir), &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("符号链接指向受信任目录之外")),
            "expected parent symlink rejection warning, got: {:?}",
            report.warnings
        );
        let hosts = storage.load_hosts().unwrap();
        assert!(
            matches!(hosts[0].real_auth, RealAuthConfig::Password { ref password } if password.is_empty()),
            "must refuse importing key across parent directory symlink"
        );
    }

    #[test]
    fn test_ssh_config_strips_user_non22_port_proxy_from_alias_and_rejects_symlink_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EncryptedStorage::new_in_dir(dir.path().join("vault")).expect("storage");

        // 1. 验证 [LOW-04]：别名中的 real_user@、非 22 端口与代理主机/端口均不得进入 codename、label 或报告摘要
        let cfg = "\
Host \"deploy@jp-edge:22022 (corp.gw.internal:7890)\"
  HostName 198.51.100.55
  Port 22022
  User deploy
  ProxyCommand nc -X 5 -x corp.gw.internal:7890 %h %p
";
        let report = import_ssh_config_str(cfg, None, &storage, false).unwrap();
        assert_eq!(report.imported.len(), 1);
        let hosts = storage.load_hosts().unwrap();
        assert_eq!(hosts[0].codename, "jp-edge");
        let summary = format_import_report(&report);
        for forbidden in ["deploy", "22022", "corp.gw.internal", "7890", "198.51.100.55"] {
            assert!(
                !hosts[0].codename.contains(forbidden)
                    && !hosts[0].label.contains(forbidden)
                    && !summary.contains(forbidden),
                "leaked `{}` in codename=`{}`, label=`{}`, report=`{}`",
                forbidden,
                hosts[0].codename,
                hosts[0].label,
                summary
            );
        }

        // 2. 验证 [MED-02]：符号链接形式的 ssh_config 文件必须被拒绝
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_cfg = dir.path().join("real_ssh_config");
            fs::write(&real_cfg, cfg).unwrap();
            let sym_cfg = dir.path().join("sym_ssh_config");
            symlink(&real_cfg, &sym_cfg).unwrap();
            assert!(validate_import_path(&sym_cfg).is_err());
            assert!(import_ssh_config_file(&sym_cfg, &storage, false).is_err());
        }
    }
}
