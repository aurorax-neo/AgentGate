use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 桌面端静默驻留菜单栏 / 托盘启动参数
pub const AUTOSTART_MINIMIZED_ARG: &str = "--minimized";

/// 开机自启时的窗口展示方式（默认最小化驻留菜单栏 / 系统托盘）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutostartLaunchMode {
    #[default]
    MinimizedToTray,
    ShowWindow,
}

impl AutostartLaunchMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::MinimizedToTray => {
                if cfg!(target_os = "macos") {
                    "最小化到菜单栏"
                } else {
                    "最小化到托盘"
                }
            }
            Self::ShowWindow => "打开主窗口",
        }
    }
}

#[cfg(any(target_os = "macos", test))]
const MACOS_LAUNCH_AGENT_LABEL: &str = "io.agentgate.desktop";
#[cfg(any(target_os = "macos", test))]
const MACOS_PLIST_FILENAME: &str = "io.agentgate.desktop.plist";

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
const LINUX_DESKTOP_FILENAME: &str = "agent-gate.desktop";

#[cfg(target_os = "windows")]
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_VALUE: &str = "AgentGate";
#[cfg(target_os = "windows")]
const WINDOWS_CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 返回当前平台的开机自启动说明文案（展示在设置页）
pub fn platform_autostart_hint() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "登录 macOS 时通过 LaunchAgent (~/Library/LaunchAgents/io.agentgate.desktop.plist) 自动启动 AgentGate。"
    }
    #[cfg(target_os = "windows")]
    {
        "登录 Windows 时通过当前用户启动项 (HKCU\\...\\Run\\AgentGate) 自动启动 AgentGate。"
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        "登录桌面环境时通过 XDG Autostart (~/.config/autostart/agent-gate.desktop) 自动启动 AgentGate。"
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd"
    )))]
    {
        "当前平台暂不支持自动注册开机启动项。"
    }
}

/// 可选的测试隔离目录（`AGENTGATE_AUTOSTART_DIR`），避免自测触碰用户真实系统启动项
fn autostart_override_dir() -> Option<PathBuf> {
    std::env::var_os("AGENTGATE_AUTOSTART_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_launch_executable() -> Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        let appimage_path = PathBuf::from(appimage);
        if let Ok(meta) = fs::symlink_metadata(&appimage_path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            return Ok(fs::canonicalize(&appimage_path).unwrap_or(appimage_path));
        }
    }
    let exe = std::env::current_exe().context("无法获取当前 AgentGate 可执行文件路径")?;
    let canon = fs::canonicalize(&exe).unwrap_or(exe);
    Ok(crate::storage::strip_windows_verbatim_prefix(canon))
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
pub(crate) fn validate_linux_launch_executable(exe_path: &str) -> Result<()> {
    let trimmed = exe_path.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("无效的可执行文件路径"));
    }
    let volatile_prefixes = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
        "/run/user/",
    ];
    if volatile_prefixes.iter().any(|p| trimmed.starts_with(p))
        || matches!(trimmed, "/tmp" | "/var/tmp" | "/dev/shm")
    {
        return Err(anyhow!(
            "当前应用正在临时或易失挂载目录（如 /tmp 或未落盘的 AppImage）中运行，请先将 AgentGate 移至固定安装目录（如 /usr/local/bin 或 ~/.local/bin）后再开启开机自启动"
        ));
    }
    #[cfg(unix)]
    if let Some(parent) = Path::new(trimmed).parent()
        && let Ok(meta) = fs::symlink_metadata(parent)
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o002) != 0 {
            return Err(anyhow!(
                "当前应用所在目录对其他本地用户全局可写，出于多用户安全隔离策略已拒绝注册为开机自启动项"
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn validate_windows_launch_executable_with_temp(
    exe_path: &str,
    temp_dir: &Path,
) -> Result<()> {
    let norm_exe = exe_path
        .trim()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    let mut norm_temp = temp_dir
        .to_string_lossy()
        .trim()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase();
    while norm_temp.ends_with('\\') {
        norm_temp.pop();
    }
    let in_sys_temp = !norm_temp.is_empty()
        && (norm_exe == norm_temp
            || norm_exe
                .strip_prefix(&norm_temp)
                .is_some_and(|rest| rest.starts_with('\\')));
    let in_known_temp_pattern = norm_exe.contains(r"\appdata\local\temp\")
        || norm_exe.contains(r"\windows\temp\");
    if in_sys_temp || in_known_temp_pattern {
        return Err(anyhow!(
            "当前应用正在系统临时解压目录中运行，请先将 AgentGate 解压或安装至固定目录后再开启开机自启动"
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn validate_windows_launch_executable(exe_path: &str) -> Result<()> {
    validate_windows_launch_executable_with_temp(exe_path, &std::env::temp_dir())
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn build_macos_launch_agent_plist(
    exe_path: &str,
    mode: AutostartLaunchMode,
) -> String {
    let escaped_exe = xml_escape(exe_path);
    let extra_arg = match mode {
        AutostartLaunchMode::MinimizedToTray => {
            format!("\n        <string>{}</string>", AUTOSTART_MINIMIZED_ARG)
        }
        AutostartLaunchMode::ShowWindow => String::new(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>{extra_arg}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#,
        label = MACOS_LAUNCH_AGENT_LABEL,
        exe = escaped_exe,
        extra_arg = extra_arg
    )
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn escape_desktop_exec_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            // freedesktop Desktop Entry 规范：Exec 中的字面量 `%` 必须双写转义为 `%%`（修复 [LOW-03]）
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
pub(crate) fn build_linux_desktop_entry(exe_path: &str, mode: AutostartLaunchMode) -> String {
    let escaped_exec = escape_desktop_exec_arg(exe_path);
    let exec_line = match mode {
        AutostartLaunchMode::MinimizedToTray => {
            format!("{} {}", escaped_exec, AUTOSTART_MINIMIZED_ARG)
        }
        AutostartLaunchMode::ShowWindow => escaped_exec,
    };
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=AgentGate\n\
         Comment=Zero-leak SSH isolation workbench\n\
         Exec={exec}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        exec = exec_line
    )
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "freebsd", test))]
const MAX_AUTOSTART_FILE_BYTES: u64 = 64 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "windows",
    test
))]
fn write_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(anyhow!(
            "拒绝覆盖符号链接或目录启动项: {}",
            crate::termius_import::redact_home_prefix(target)
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("无效的启动项路径: {}", target.display()))?;
    fs::create_dir_all(parent)
        .with_context(|| format!("创建开机启动项目录失败: {}", parent.display()))?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("autostart"),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);
    fs::write(&tmp_path, content)
        .with_context(|| format!("写入临时启动项文件失败: {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644));
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("更新启动项文件失败: {}", target.display()));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn is_macos_plist_enabled_in_dir(dir: &Path) -> bool {
    let path = dir.join(MACOS_PLIST_FILENAME);
    let Ok(content) = crate::storage::read_bounded_regular_file_to_string(
        &path,
        MAX_AUTOSTART_FILE_BYTES,
        "LaunchAgent 启动项",
    ) else {
        return false;
    };
    let Some(idx) = content.find("<key>RunAtLoad</key>") else {
        return false;
    };
    let after = content[idx + "<key>RunAtLoad</key>".len()..].trim_start();
    after.starts_with("<true/>")
}

#[cfg(any(target_os = "macos", test))]
fn validate_macos_launch_executable(exe_path: &str) -> Result<()> {
    if exe_path.starts_with("/Volumes/") || exe_path.contains("/AppTranslocation/") {
        return Err(anyhow!(
            "当前应用正在 DMG 挂载卷或 macOS 临时随机路径中运行，请先将 AgentGate.app 拖入「应用程序」目录后再开启开机自启动"
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn detect_macos_plist_mode_in_dir(dir: &Path) -> Option<AutostartLaunchMode> {
    if !is_macos_plist_enabled_in_dir(dir) {
        return None;
    }
    let content = crate::storage::read_bounded_regular_file_to_string(
        &dir.join(MACOS_PLIST_FILENAME),
        MAX_AUTOSTART_FILE_BYTES,
        "LaunchAgent 启动项",
    )
    .ok()?;
    if content.contains(&format!("<string>{}</string>", AUTOSTART_MINIMIZED_ARG)) {
        Some(AutostartLaunchMode::MinimizedToTray)
    } else {
        Some(AutostartLaunchMode::ShowWindow)
    }
}

#[cfg(any(target_os = "macos", test))]
fn set_macos_plist_enabled_in_dir(
    dir: &Path,
    exe_path: &str,
    enabled: bool,
    mode: AutostartLaunchMode,
) -> Result<()> {
    let path = dir.join(MACOS_PLIST_FILENAME);
    if enabled {
        validate_macos_launch_executable(exe_path)?;
        let plist = build_macos_launch_agent_plist(exe_path, mode);
        write_file_atomic(&path, plist.as_bytes())
    } else {
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => {
                Err(err).with_context(|| format!("删除 LaunchAgent 配置失败: {}", path.display()))
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn is_linux_desktop_enabled_in_dir(dir: &Path) -> bool {
    let path = dir.join(LINUX_DESKTOP_FILENAME);
    let Ok(content) = crate::storage::read_bounded_regular_file_to_string(
        &path,
        MAX_AUTOSTART_FILE_BYTES,
        "XDG Autostart 启动项",
    ) else {
        return false;
    };
    !content
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case("Hidden=true"))
        && !content.lines().any(|line| {
            line.trim()
                .eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
        })
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn detect_linux_desktop_mode_in_dir(dir: &Path) -> Option<AutostartLaunchMode> {
    if !is_linux_desktop_enabled_in_dir(dir) {
        return None;
    }
    let content = crate::storage::read_bounded_regular_file_to_string(
        &dir.join(LINUX_DESKTOP_FILENAME),
        MAX_AUTOSTART_FILE_BYTES,
        "XDG Autostart 启动项",
    )
    .ok()?;
    let has_min = content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("Exec=") && trimmed.contains(AUTOSTART_MINIMIZED_ARG)
    });
    if has_min {
        Some(AutostartLaunchMode::MinimizedToTray)
    } else {
        Some(AutostartLaunchMode::ShowWindow)
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
fn set_linux_desktop_enabled_in_dir(
    dir: &Path,
    exe_path: &str,
    enabled: bool,
    mode: AutostartLaunchMode,
) -> Result<()> {
    let path = dir.join(LINUX_DESKTOP_FILENAME);
    if enabled {
        validate_linux_launch_executable(exe_path)?;
        let entry = build_linux_desktop_entry(exe_path, mode);
        write_file_atomic(&path, entry.as_bytes())
    } else {
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err)
                .with_context(|| format!("删除 XDG Autostart 配置失败: {}", path.display())),
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_launch_agents_dir() -> Result<PathBuf> {
    if let Some(dir) = autostart_override_dir() {
        return Ok(dir);
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("无法确定当前用户主目录 (HOME)"))?;
    Ok(home.join("Library").join("LaunchAgents"))
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn linux_autostart_dir() -> Result<PathBuf> {
    if let Some(dir) = autostart_override_dir() {
        return Ok(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("autostart"));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("无法确定当前用户主目录 (HOME)"))?;
    Ok(home.join(".config").join("autostart"))
}

/// 查询当前是否已开启开机自启动
pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_launch_agents_dir()
            .map(|dir| is_macos_plist_enabled_in_dir(&dir))
            .unwrap_or(false)
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        linux_autostart_dir()
            .map(|dir| is_linux_desktop_enabled_in_dir(&dir))
            .unwrap_or(false)
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = autostart_override_dir() {
            return dir.join("AgentGate.autostart").exists();
        }
        use std::os::windows::process::CommandExt;
        std::process::Command::new(crate::storage::windows_system32_exe("reg.exe"))
            .args(["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE])
            .creation_flags(WINDOWS_CREATE_NO_WINDOW)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd"
    )))]
    {
        false
    }
}

/// 查询当前系统已注册启动项的启动模式（若未开启自启则返回 `None`）
pub fn detected_autostart_mode() -> Option<AutostartLaunchMode> {
    #[cfg(target_os = "macos")]
    {
        macos_launch_agents_dir()
            .ok()
            .and_then(|dir| detect_macos_plist_mode_in_dir(&dir))
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        linux_autostart_dir()
            .ok()
            .and_then(|dir| detect_linux_desktop_mode_in_dir(&dir))
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = autostart_override_dir() {
            let content = fs::read_to_string(dir.join("AgentGate.autostart")).ok()?;
            return if content.contains(AUTOSTART_MINIMIZED_ARG) {
                Some(AutostartLaunchMode::MinimizedToTray)
            } else {
                Some(AutostartLaunchMode::ShowWindow)
            };
        }
        use std::os::windows::process::CommandExt;
        let out = std::process::Command::new(crate::storage::windows_system32_exe("reg.exe"))
            .args(["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE])
            .creation_flags(WINDOWS_CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains(AUTOSTART_MINIMIZED_ARG) {
            Some(AutostartLaunchMode::MinimizedToTray)
        } else {
            Some(AutostartLaunchMode::ShowWindow)
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd"
    )))]
    {
        None
    }
}

/// 开启或关闭开机自启动（默认采用 `AutostartLaunchMode::MinimizedToTray` 静默驻留菜单栏/托盘）
pub fn set_autostart_enabled(enabled: bool) -> Result<()> {
    set_autostart_enabled_with_mode(enabled, AutostartLaunchMode::default())
}

/// 按指定窗口启动模式开启或关闭开机自启动
pub fn set_autostart_enabled_with_mode(enabled: bool, mode: AutostartLaunchMode) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let dir = macos_launch_agents_dir()?;
        let exe = resolve_launch_executable()?;
        let exe_str = exe.to_string_lossy();
        set_macos_plist_enabled_in_dir(&dir, &exe_str, enabled, mode)
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    {
        let dir = linux_autostart_dir()?;
        let exe = resolve_launch_executable()?;
        let exe_str = exe.to_string_lossy();
        set_linux_desktop_enabled_in_dir(&dir, &exe_str, enabled, mode)
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = autostart_override_dir() {
            let marker = dir.join("AgentGate.autostart");
            return if enabled {
                let exe = resolve_launch_executable()?;
                let exe_str = exe.to_string_lossy();
                validate_windows_launch_executable(&exe_str)?;
                let cmd = match mode {
                    AutostartLaunchMode::MinimizedToTray => {
                        format!("\"{}\" {}", exe_str, AUTOSTART_MINIMIZED_ARG)
                    }
                    AutostartLaunchMode::ShowWindow => format!("\"{}\"", exe_str),
                };
                write_file_atomic(&marker, cmd.as_bytes())
            } else {
                match fs::remove_file(&marker) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err.into()),
                }
            };
        }
        use std::os::windows::process::CommandExt;
        if enabled {
            let exe = resolve_launch_executable()?;
            let exe_str = exe.to_string_lossy();
            validate_windows_launch_executable(&exe_str)?;
            let quoted = match mode {
                AutostartLaunchMode::MinimizedToTray => {
                    format!("\"{}\" {}", exe_str, AUTOSTART_MINIMIZED_ARG)
                }
                AutostartLaunchMode::ShowWindow => format!("\"{}\"", exe_str),
            };
            let out = std::process::Command::new(crate::storage::windows_system32_exe("reg.exe"))
                .args([
                    "add",
                    WINDOWS_RUN_KEY,
                    "/v",
                    WINDOWS_RUN_VALUE,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &quoted,
                    "/f",
                ])
                .creation_flags(WINDOWS_CREATE_NO_WINDOW)
                .output()
                .context("调用 reg.exe 写入 Windows 开机启动项失败")?;
            if !out.status.success() {
                return Err(anyhow!(
                    "写入 Windows 开机启动项失败 (exit={:?})",
                    out.status.code()
                ));
            }
            Ok(())
        } else {
            let out = std::process::Command::new(crate::storage::windows_system32_exe("reg.exe"))
                .args(["delete", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE, "/f"])
                .creation_flags(WINDOWS_CREATE_NO_WINDOW)
                .output()
                .context("调用 reg.exe 移除 Windows 开机启动项失败")?;
            if !out.status.success() && is_autostart_enabled() {
                return Err(anyhow!(
                    "移除 Windows 开机启动项失败 (exit={:?})",
                    out.status.code()
                ));
            }
            Ok(())
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd"
    )))]
    {
        let _ = (enabled, mode);
        Err(anyhow!("当前操作系统暂不支持自动设置开机自启动"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_macos_plist_xml_escaping_and_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = "/Applications/Agent & <Gate>'s \"App\"/Contents/MacOS/agent-gate";
        assert!(!is_macos_plist_enabled_in_dir(dir.path()));

        // 默认最小化到菜单栏模式：应包含 --minimized 参数
        set_macos_plist_enabled_in_dir(dir.path(), exe, true, AutostartLaunchMode::MinimizedToTray)
            .expect("enable macos autostart minimized");
        assert!(is_macos_plist_enabled_in_dir(dir.path()));
        assert_eq!(
            detect_macos_plist_mode_in_dir(dir.path()),
            Some(AutostartLaunchMode::MinimizedToTray)
        );

        let content =
            fs::read_to_string(dir.path().join(MACOS_PLIST_FILENAME)).expect("read plist");
        assert!(content.contains("<string>io.agentgate.desktop</string>"));
        assert!(content.contains(
            "/Applications/Agent &amp; &lt;Gate&gt;&apos;s &quot;App&quot;/Contents/MacOS/agent-gate"
        ));
        assert!(content.contains("<string>--minimized</string>"));
        assert!(content.contains("<key>RunAtLoad</key>"));
        assert!(content.contains("<true/>"));

        // 切换为打开主窗口模式：不应含 --minimized
        set_macos_plist_enabled_in_dir(dir.path(), exe, true, AutostartLaunchMode::ShowWindow)
            .expect("enable macos autostart windowed");
        assert_eq!(
            detect_macos_plist_mode_in_dir(dir.path()),
            Some(AutostartLaunchMode::ShowWindow)
        );
        let content_win =
            fs::read_to_string(dir.path().join(MACOS_PLIST_FILENAME)).expect("read plist win");
        assert!(!content_win.contains("--minimized"));

        set_macos_plist_enabled_in_dir(dir.path(), exe, false, AutostartLaunchMode::default())
            .expect("disable macos autostart");
        assert!(!is_macos_plist_enabled_in_dir(dir.path()));
        assert_eq!(detect_macos_plist_mode_in_dir(dir.path()), None);
        // 幂等重复关闭
        set_macos_plist_enabled_in_dir(dir.path(), exe, false, AutostartLaunchMode::default())
            .expect("idempotent disable");

        // RunAtLoad 为 <false/> 且存在其他 <true/> 键时必须准确判定为未开启
        fs::write(
            dir.path().join(MACOS_PLIST_FILENAME),
            "<plist><dict><key>RunAtLoad</key>\n<false/>\n<key>KeepAlive</key>\n<true/></dict></plist>",
        )
        .unwrap();
        assert!(!is_macos_plist_enabled_in_dir(dir.path()));

        // 从 /Volumes DMG 或 AppTranslocation 临时路径开启自启必须被拒绝
        assert!(
            set_macos_plist_enabled_in_dir(
                dir.path(),
                "/Volumes/AgentGate/AgentGate.app/Contents/MacOS/agent-gate",
                true,
                AutostartLaunchMode::MinimizedToTray,
            )
            .is_err()
        );
        assert!(
            set_macos_plist_enabled_in_dir(
                dir.path(),
                "/private/var/folders/xx/T/AppTranslocation/ABC/d/AgentGate.app/Contents/MacOS/agent-gate",
                true,
                AutostartLaunchMode::MinimizedToTray,
            )
            .is_err()
        );
    }

    #[test]
    fn test_linux_desktop_entry_escaping_and_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = "/opt/Agent \"Gate\"/$bin/100%/agent-gate";
        assert!(!is_linux_desktop_enabled_in_dir(dir.path()));

        set_linux_desktop_enabled_in_dir(
            dir.path(),
            exe,
            true,
            AutostartLaunchMode::MinimizedToTray,
        )
        .expect("enable linux autostart minimized");
        assert!(is_linux_desktop_enabled_in_dir(dir.path()));
        assert_eq!(
            detect_linux_desktop_mode_in_dir(dir.path()),
            Some(AutostartLaunchMode::MinimizedToTray)
        );

        let content =
            fs::read_to_string(dir.path().join(LINUX_DESKTOP_FILENAME)).expect("read desktop");
        assert!(content.contains("Name=AgentGate"));
        assert!(content.contains(r#"Exec="/opt/Agent \"Gate\"/\$bin/100%%/agent-gate" --minimized"#));
        assert!(content.contains("X-GNOME-Autostart-enabled=true"));

        set_linux_desktop_enabled_in_dir(dir.path(), exe, true, AutostartLaunchMode::ShowWindow)
            .expect("enable linux autostart windowed");
        assert_eq!(
            detect_linux_desktop_mode_in_dir(dir.path()),
            Some(AutostartLaunchMode::ShowWindow)
        );
        let content_win =
            fs::read_to_string(dir.path().join(LINUX_DESKTOP_FILENAME)).expect("read desktop win");
        assert!(!content_win.contains("--minimized"));

        set_linux_desktop_enabled_in_dir(dir.path(), exe, false, AutostartLaunchMode::default())
            .expect("disable linux autostart");
        assert!(!is_linux_desktop_enabled_in_dir(dir.path()));

        // 验证 [MED-04]：Linux /tmp、AppImage FUSE 临时挂载点、/var/tmp、全局可写父目录，以及 Windows %TEMP% 均必须被拒绝
        for bad_linux_exe in [
            "/tmp/agent-gate",
            "/tmp/.mount_AgentG123456/usr/bin/agent-gate",
            "/var/tmp/agent-gate",
            "/dev/shm/agent-gate",
            "/run/user/1000/agent-gate",
        ] {
            assert!(
                set_linux_desktop_enabled_in_dir(
                    dir.path(),
                    bad_linux_exe,
                    true,
                    AutostartLaunchMode::MinimizedToTray,
                )
                .is_err(),
                "volatile linux path must be rejected: {}",
                bad_linux_exe
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let world_writable_dir = dir.path().join("shared_world_writable");
            fs::create_dir_all(&world_writable_dir).unwrap();
            fs::set_permissions(&world_writable_dir, fs::Permissions::from_mode(0o777)).unwrap();
            let shared_exe = world_writable_dir.join("agent-gate");
            assert!(
                validate_linux_launch_executable(&shared_exe.to_string_lossy()).is_err(),
                "executable in world-writable parent directory must be rejected"
            );
        }

        let win_temp = Path::new(r"C:\Users\Alice\AppData\Local\Temp");
        assert!(
            validate_windows_launch_executable_with_temp(
                r"C:\Users\Alice\AppData\Local\Temp\Temp1_AgentGate.zip\AgentGate.exe",
                win_temp,
            )
            .is_err()
        );
        assert!(
            validate_windows_launch_executable_with_temp(
                r"\\?\C:\Windows\Temp\AgentGate.exe",
                win_temp,
            )
            .is_err()
        );
        assert!(
            validate_windows_launch_executable_with_temp(
                r"C:\Program Files\AgentGate\AgentGate.exe",
                win_temp,
            )
            .is_ok()
        );
    }
}
