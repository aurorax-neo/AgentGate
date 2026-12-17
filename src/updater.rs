use std::cmp::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::Local;
use serde::Deserialize;

pub const GITHUB_REPO: &str = "aurorax-neo/AgentGate";
pub const REPO_URL: &str = "https://github.com/aurorax-neo/AgentGate";
pub const RELEASES_URL: &str = "https://github.com/aurorax-neo/AgentGate/releases";
pub const ISSUES_URL: &str = "https://github.com/aurorax-neo/AgentGate/issues";
pub const LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/aurorax-neo/AgentGate/releases/latest";

const MAX_RELEASE_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_NOTES_PREVIEW_CHARS: usize = 520;
const ALLOWED_HTML_PREFIX: &str = "https://github.com/aurorax-neo/AgentGate/";
const ALLOWED_DOWNLOAD_PREFIX: &str = "https://github.com/aurorax-neo/AgentGate/releases/download/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag_name: String,
    pub version: String,
    pub title: String,
    pub published_date: String,
    pub html_url: String,
    pub notes_preview: String,
    pub platform_asset_name: Option<String>,
    pub platform_asset_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateCheckState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        current: String,
        latest: ReleaseInfo,
        checked_at: String,
    },
    UpdateAvailable {
        current: String,
        latest: ReleaseInfo,
        checked_at: String,
    },
    Error {
        message: String,
        checked_at: String,
    },
}

impl UpdateCheckState {
    pub fn is_checking(&self) -> bool {
        matches!(self, Self::Checking)
    }

    pub fn has_update(&self) -> bool {
        matches!(self, Self::UpdateAvailable { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate(ReleaseInfo),
    UpdateAvailable(ReleaseInfo),
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseApi {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GitHubAssetApi>,
}

#[derive(Debug, Deserialize)]
struct GitHubAssetApi {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreIdent>,
}

#[derive(Debug, PartialEq, Eq)]
enum PreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for PreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ParsedSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // SemVer 2.0: 正式版高于同主次补丁号的预发布版
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for ParsedSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre_part) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let pre = match pre_part {
        Some(p) => {
            if p.is_empty() || p.split('.').any(|seg| seg.is_empty()) {
                return None;
            }
            p.split('.')
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => PreIdent::Num(n),
                    Err(_) => PreIdent::Alpha(seg.to_ascii_lowercase()),
                })
                .collect()
        }
        None => Vec::new(),
    };
    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

/// 比较两个 SemVer 版本号（兼容前导 `v` 与预发布后缀）
pub fn compare_semver(current: &str, latest: &str) -> Option<Ordering> {
    Some(parse_semver(current)?.cmp(&parse_semver(latest)?))
}

fn sanitize_github_url(raw: Option<&str>, allowed_prefix: &str, fallback: &str) -> String {
    match raw.map(str::trim) {
        Some(url)
            if url.starts_with(allowed_prefix)
                && !url.chars().any(|c| c.is_control() || c.is_whitespace()) =>
        {
            url.to_string()
        }
        _ => fallback.to_string(),
    }
}

fn format_published_date(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::new();
    };
    // GitHub ISO8601 格式 `2026-12-15T10:20:30Z` -> 截取日期段 `2026-12-15`
    s.split('T').next().unwrap_or(s).to_string()
}

fn summarize_release_notes(raw: Option<&str>) -> String {
    let Some(text) = raw else {
        return String::new();
    };
    let cleaned_lines: Vec<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .take(10)
        .map(|l| l.to_string())
        .collect();
    let joined = cleaned_lines.join("\n");
    if joined.chars().count() <= MAX_NOTES_PREVIEW_CHARS {
        joined
    } else {
        let truncated: String = joined.chars().take(MAX_NOTES_PREVIEW_CHARS).collect();
        format!("{}...", truncated.trim_end())
    }
}

fn match_platform_asset(
    assets: &[GitHubAssetApi],
    os: &str,
    arch: &str,
) -> Option<(String, String)> {
    let preferred_patterns: &[&[&str]] = match (os, arch) {
        ("macos", "aarch64") => &[
            &["aarch64-apple-darwin", ".dmg"],
            &["arm64", ".dmg"],
            &["aarch64-apple-darwin"],
        ],
        ("macos", "x86_64") => &[
            &["x86_64-apple-darwin", ".dmg"],
            &["x64", ".dmg"],
            &["x86_64-apple-darwin"],
        ],
        ("windows", "x86_64") => &[
            &["x86_64-pc-windows", "-setup.exe"],
            &["windows", ".exe"],
            &["x86_64-pc-windows", ".zip"],
        ],
        ("linux", "aarch64") => &[
            &["aarch64-unknown-linux", ".deb"],
            &["aarch64-unknown-linux", ".tar.gz"],
        ],
        ("linux", "x86_64") => &[
            &["x86_64-unknown-linux", ".deb"],
            &["x86_64-unknown-linux", ".tar.gz"],
        ],
        _ => &[],
    };

    for needles in preferred_patterns {
        for asset in assets {
            let lower = asset.name.to_ascii_lowercase();
            if lower.ends_with(".sha256") || lower.ends_with(".sig") || lower.ends_with(".txt") {
                continue;
            }
            if needles.iter().all(|n| lower.contains(n)) {
                let url = asset.browser_download_url.trim();
                if url.starts_with(ALLOWED_DOWNLOAD_PREFIX)
                    && !url.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Some((asset.name.clone(), url.to_string()));
                }
            }
        }
    }
    None
}

pub fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

/// 异步请求 GitHub Releases API 检查最新版本（自动遵守系统代理与 HTTPS 校验）
pub async fn check_for_updates(current_version: &str) -> Result<UpdateCheckOutcome> {
    check_for_updates_from_url(
        LATEST_RELEASE_API_URL,
        current_version,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .await
}

pub async fn check_for_updates_from_url(
    api_url: &str,
    current_version: &str,
    os: &str,
    arch: &str,
) -> Result<UpdateCheckOutcome> {
    let user_agent = format!("AgentGate/{}", current_version.trim());
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("更新检查重定向次数超过上限 (5)");
        }
        let url = attempt.url();
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        if url.scheme() == "https" && matches!(host.as_str(), "api.github.com" | "github.com") {
            attempt.follow()
        } else {
            attempt.error("已拦截非官方 HTTPS 域名的更新重定向")
        }
    });
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(12))
        .redirect_policy(redirect_policy)
        .user_agent(user_agent)
        .build()
        .context("初始化 HTTPS 更新客户端失败")?;

    let mut resp = client
        .get(api_url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|err| {
            if err.is_timeout() {
                anyhow!("连接 GitHub Releases 超时，请检查网络或系统代理")
            } else if err.is_connect() {
                anyhow!("无法连接 GitHub Releases（请检查网络连接或系统代理配置）")
            } else {
                anyhow!("请求更新信息失败: {}", err)
            }
        })?;

    let status = resp.status();
    if status.as_u16() == 404 {
        return Err(anyhow!("仓库暂未发布正式 Release 版本"));
    }
    if status.as_u16() == 403 || status.as_u16() == 429 {
        return Err(anyhow!("GitHub API 请求频率受限，请稍后再试"));
    }
    if !status.is_success() {
        return Err(anyhow!("GitHub Releases 返回异常状态码 HTTP {}", status.as_u16()));
    }

    let mut body = Vec::with_capacity(8192);
    while let Some(chunk) = resp.chunk().await.context("读取更新响应数据失败")? {
        if body.len().saturating_add(chunk.len()) > MAX_RELEASE_RESPONSE_BYTES {
            return Err(anyhow!("更新响应体积超过安全上限 (256 KiB)"));
        }
        body.extend_from_slice(&chunk);
    }

    let parsed: GitHubReleaseApi =
        serde_json::from_slice(&body).context("解析 GitHub Release JSON 失败")?;
    if parsed.draft || parsed.prerelease {
        return Err(anyhow!("最新 Release 为草稿或预发布版本，已跳过非正式版提示"));
    }
    let tag_name = parsed.tag_name.trim().to_string();
    if tag_name.is_empty() {
        return Err(anyhow!("Release 响应缺少 tag_name 字段"));
    }
    let normalized_latest = tag_name
        .strip_prefix('v')
        .or_else(|| tag_name.strip_prefix('V'))
        .unwrap_or(&tag_name)
        .to_string();

    let ordering = compare_semver(current_version, &tag_name).ok_or_else(|| {
        anyhow!(
            "无法解析版本号格式（当前: {}, 远端: {}）",
            current_version,
            tag_name
        )
    })?;

    let (platform_asset_name, platform_asset_url) =
        match match_platform_asset(&parsed.assets, os, arch) {
            Some((name, url)) => (Some(name), Some(url)),
            None => (None, None),
        };

    let info = ReleaseInfo {
        tag_name: tag_name.clone(),
        version: normalized_latest,
        title: parsed
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&tag_name)
            .to_string(),
        published_date: format_published_date(parsed.published_at.as_deref()),
        html_url: sanitize_github_url(
            parsed.html_url.as_deref(),
            ALLOWED_HTML_PREFIX,
            RELEASES_URL,
        ),
        notes_preview: summarize_release_notes(parsed.body.as_deref()),
        platform_asset_name,
        platform_asset_url,
    };

    if ordering == Ordering::Less {
        Ok(UpdateCheckOutcome::UpdateAvailable(info))
    } else {
        Ok(UpdateCheckOutcome::UpToDate(info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http_once(status_line: &'static str, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock http");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status_line,
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://127.0.0.1:{}/releases/latest", port)
    }

    #[test]
    fn test_semver_comparison_handles_prefixes_and_prereleases() {
        assert_eq!(compare_semver("0.1.12", "v0.1.12"), Some(Ordering::Equal));
        assert_eq!(compare_semver("0.1.12", "v0.1.13"), Some(Ordering::Less));
        assert_eq!(compare_semver("0.2.0", "v0.1.99"), Some(Ordering::Greater));
        assert_eq!(
            compare_semver("0.1.13-rc.1", "v0.1.13"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("0.1.13", "v0.1.13-rc.1"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_semver("0.1.13-rc.1", "v0.1.13-rc.2"),
            Some(Ordering::Less)
        );
        assert_eq!(compare_semver("0.1.12", "invalid-tag"), None);
    }

    #[tokio::test]
    async fn test_update_check_detects_new_version_matches_asset_and_sanitizes_urls() {
        let payload = serde_json::json!({
            "tag_name": "v0.1.13",
            "name": "AgentGate v0.1.13",
            "published_at": "2026-12-16T08:30:00Z",
            "html_url": "https://github.com/aurorax-neo/AgentGate/releases/tag/v0.1.13",
            "body": "## What's New\n- Fixed SFTP cleanup\n- Added native updater",
            "assets": [
                {
                    "name": "AgentGate_v0.1.13_aarch64-apple-darwin.dmg.sha256",
                    "browser_download_url": "https://github.com/aurorax-neo/AgentGate/releases/download/v0.1.13/AgentGate_v0.1.13_aarch64-apple-darwin.dmg.sha256"
                },
                {
                    "name": "AgentGate_v0.1.13_aarch64-apple-darwin.dmg",
                    "browser_download_url": "https://github.com/aurorax-neo/AgentGate/releases/download/v0.1.13/AgentGate_v0.1.13_aarch64-apple-darwin.dmg"
                },
                {
                    "name": "AgentGate_v0.1.13_x86_64-pc-windows-msvc-setup.exe",
                    "browser_download_url": "https://evil.example.com/fake.exe"
                }
            ]
        });

        let url = spawn_mock_http_once("200 OK", serde_json::to_vec(&payload).unwrap()).await;
        let outcome = check_for_updates_from_url(&url, "0.1.12", "macos", "aarch64")
            .await
            .expect("update check should succeed");
        match outcome {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert_eq!(info.tag_name, "v0.1.13");
                assert_eq!(info.version, "0.1.13");
                assert_eq!(info.published_date, "2026-12-16");
                assert_eq!(
                    info.platform_asset_name.as_deref(),
                    Some("AgentGate_v0.1.13_aarch64-apple-darwin.dmg")
                );
                assert!(
                    info.platform_asset_url
                        .as_deref()
                        .unwrap()
                        .starts_with(ALLOWED_DOWNLOAD_PREFIX)
                );
                assert!(info.notes_preview.contains("Added native updater"));
            }
            other => panic!("expected UpdateAvailable, got {:?}", other),
        }

        // 验证恶意非 GitHub 下载链接被过滤（Windows 匹配到 evil.example.com 时必须拒绝）
        let url_win = spawn_mock_http_once("200 OK", serde_json::to_vec(&payload).unwrap()).await;
        let outcome_win = check_for_updates_from_url(&url_win, "0.1.12", "windows", "x86_64")
            .await
            .expect("windows check should succeed");
        match outcome_win {
            UpdateCheckOutcome::UpdateAvailable(info) => {
                assert!(
                    info.platform_asset_url.is_none(),
                    "non-GitHub asset URL must be rejected"
                );
            }
            other => panic!("expected UpdateAvailable, got {:?}", other),
        }

        // 验证同版本判定为 UpToDate，且恶意 html_url 会安全回退到默认 RELEASES_URL
        let same_payload = serde_json::json!({
            "tag_name": "v0.1.12",
            "html_url": "https://phishing.example.com/releases",
            "body": "Current release"
        });
        let url_same =
            spawn_mock_http_once("200 OK", serde_json::to_vec(&same_payload).unwrap()).await;
        let outcome_same = check_for_updates_from_url(&url_same, "0.1.12", "macos", "aarch64")
            .await
            .expect("same version check should succeed");
        match outcome_same {
            UpdateCheckOutcome::UpToDate(info) => {
                assert_eq!(info.html_url, RELEASES_URL);
            }
            other => panic!("expected UpToDate, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_update_check_handles_rate_limit_404_and_oversized_response() {
        let url_403 = spawn_mock_http_once("403 Forbidden", b"{}".to_vec()).await;
        let err_403 = check_for_updates_from_url(&url_403, "0.1.12", "macos", "aarch64")
            .await
            .expect_err("403 must fail");
        assert!(err_403.to_string().contains("频率受限"));

        let url_404 = spawn_mock_http_once("404 Not Found", b"{}".to_vec()).await;
        let err_404 = check_for_updates_from_url(&url_404, "0.1.12", "macos", "aarch64")
            .await
            .expect_err("404 must fail");
        assert!(err_404.to_string().contains("暂未发布"));

        let huge_body = vec![b' '; MAX_RELEASE_RESPONSE_BYTES + 1024];
        let url_huge = spawn_mock_http_once("200 OK", huge_body).await;
        let err_huge = check_for_updates_from_url(&url_huge, "0.1.12", "macos", "aarch64")
            .await
            .expect_err("oversized body must be rejected");
        assert!(err_huge.to_string().contains("256 KiB"));
    }

    #[tokio::test]
    async fn test_semver_rejects_empty_prerelease_and_update_blocks_prerelease_and_unsafe_redirect() {
        // 畸形尾连字符或空分段不得被误判为正式稳定版
        assert_eq!(compare_semver("0.1.12", "v0.1.12-"), None);
        assert_eq!(compare_semver("0.1.12", "v0.1.12-rc..1"), None);
        assert_eq!(compare_semver("0.1.12", "v0.1.12-.rc1"), None);

        // prerelease: true 必须被二次校验拦截
        let pre_payload = serde_json::json!({
            "tag_name": "v0.1.13-rc.1",
            "prerelease": true,
            "draft": false
        });
        let url_pre =
            spawn_mock_http_once("200 OK", serde_json::to_vec(&pre_payload).unwrap()).await;
        let err_pre = check_for_updates_from_url(&url_pre, "0.1.12", "macos", "aarch64")
            .await
            .expect_err("prerelease must be rejected");
        assert!(err_pre.to_string().contains("预发布"));

        // 跨源非官方域名的 302 重定向必须被自定义重定向策略阻断
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind redirect");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/fake-release\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let redir_url = format!("http://127.0.0.1:{}/releases/latest", port);
        let err_redir = check_for_updates_from_url(&redir_url, "0.1.12", "macos", "aarch64")
            .await
            .expect_err("non-GitHub redirect must be blocked");
        assert!(
            err_redir.to_string().contains("请求更新信息失败"),
            "unexpected redirect error: {}",
            err_redir
        );
    }
}
