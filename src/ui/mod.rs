pub mod icons;
pub mod text_input;
pub mod theme;
pub mod views;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui::{
    App, ClipboardItem, Context, CursorStyle, DragMoveEvent, ElementId, Entity, FocusHandle,
    Focusable, KeyBinding, MouseButton, PathBuilder, PathPromptOptions, SharedString, Stateful,
    Window, actions, canvas, div, hsla, point, prelude::*, px, rgb,
};
use russh::keys::ssh_key::PrivateKey;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::autostart::AutostartLaunchMode;
use crate::models::{
    AgentAuthMode, CopyFormat, PendingAction, ProxyConfig, RealAuthConfig, RelayAuditLog,
    RelayHost, RelayRuntimeState, RelayStatus, next_audit_log_seq,
};
use crate::prompt_tpl::{McpConfigFormat, render_agent_snippet, render_mcp_config};
use crate::ssh_config::import_ssh_config_file;
use crate::ssh_relay::{
    LiveCredentials, RelayEvent, RunningRelayControl, UpstreamRetryProfile,
    decode_upstream_private_key, global_tokio_runtime, normalize_private_key_pem,
    set_runtime_retry_profile, start_host_relay_with_id_and_seed, test_upstream_connection,
};
use crate::storage::EncryptedStorage;
use crate::tray::{
    TrayCommand, cleanup_platform_tray, is_window_visible, platform_set_window_visible,
    poll_tray_command, restore_normal_window_level,
};
use crate::ui::icons::{chevron_icon, copy_icon, folder_icon, host_avatar_badge};
use crate::ui::text_input::{TextField, bind_text_input_keys};
use crate::ui::theme::WorkbenchTheme;

static CLOSE_TO_TRAY_ENABLED: AtomicBool = AtomicBool::new(true);

pub fn should_close_to_tray() -> bool {
    CLOSE_TO_TRAY_ENABLED.load(Ordering::Relaxed)
}

pub(crate) fn set_close_to_tray(enabled: bool) {
    CLOSE_TO_TRAY_ENABLED.store(enabled, Ordering::Relaxed);
}

actions!(
    agentgate_workbench,
    [
        ConfirmModalAction,
        SubmitHostModalAction,
        CancelModalAction,
        NextFieldTab,
        PrevFieldTab,
        FocusSearchAction,
        NewHostAction,
        CopySelectedCodenameAction,
        SelectPrevHostAction,
        SelectNextHostAction,
        HideToTrayAction,
        QuitApp
    ]
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogScope {
    #[default]
    SelectedHost,
    AllHosts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NavSection {
    #[default]
    Hosts,
    Mcp,
    Logs,
    Settings,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostFilterMode {
    #[default]
    All,
    Running,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    General,
    Security,
    Network,
    McpAndImport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormRealAuthKind {
    Password,
    PrivateKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormProxyKind {
    None,
    Socks5,
    HttpConnect,
}

#[derive(Debug, Clone)]
pub(super) struct GroupTreeNode {
    pub full_path: String,
    pub name: String,
    pub depth: usize,
    pub total_count: usize,
    pub has_children: bool,
    pub is_expanded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostDropTarget {
    target_id: Uuid,
    place_after: bool,
}

#[derive(Debug, Clone)]
struct DraggedHost {
    id: Uuid,
    codename: String,
    endpoint: String,
    is_running: bool,
    is_dark: bool,
}

struct DraggedHostPreview(DraggedHost);

impl Render for DraggedHostPreview {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let theme = if self.0.is_dark {
            WorkbenchTheme::dark()
        } else {
            WorkbenchTheme::light()
        };
        let accent_edge = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };
        div()
            .w(px(286.))
            .px_3p5()
            .py_2p5()
            .rounded(px(8.))
            .border_1()
            .border_color(accent_edge)
            .bg(theme.bg_elevated)
            .shadow_lg()
            .opacity(0.95)
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .min_w_0()
                    .child(drag_grip_icon(theme))
                    .child(
                        div()
                            .flex_shrink_0()
                            .size(px(7.))
                            .rounded(px(3.5))
                            .bg(if self.0.is_running {
                                theme.success
                            } else {
                                theme.text_muted
                            }),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(accent_edge)
                            .child(format!("[{}]", self.0.codename)),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_size(px(11.5))
                    .text_color(theme.text_secondary)
                    .child(self.0.endpoint.clone()),
            )
    }
}

fn default_true() -> bool {
    true
}

fn default_bind_host_pref() -> String {
    RelayHost::default_local_bind_host()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedUiPrefs {
    pub is_dark: bool,
    #[serde(default)]
    pub log_scope: LogScope,
    pub selected_host_id: Option<Uuid>,
    #[serde(default)]
    pub running_host_ids: Option<Vec<Uuid>>,
    #[serde(default = "default_true")]
    pub auto_restore_relays: bool,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub require_confirm_non_destructive: bool,
    #[serde(default)]
    pub default_show_local_pwd: bool,
    #[serde(default = "default_bind_host_pref")]
    pub default_local_bind_host: String,
    #[serde(default)]
    pub default_agent_auth_mode: AgentAuthMode,
    #[serde(default)]
    pub upstream_retry_profile: UpstreamRetryProfile,
    #[serde(default)]
    pub autostart_launch_mode: AutostartLaunchMode,
    #[serde(default = "default_true")]
    pub grouped_list_view: bool,
    #[serde(default)]
    pub collapsed_sidebar_groups: Vec<String>,
    #[serde(default)]
    pub collapsed_list_groups: Vec<String>,
}

impl Default for PersistedUiPrefs {
    fn default() -> Self {
        Self {
            is_dark: true,
            log_scope: LogScope::SelectedHost,
            selected_host_id: None,
            running_host_ids: None,
            auto_restore_relays: true,
            close_to_tray: true,
            require_confirm_non_destructive: true,
            default_show_local_pwd: false,
            default_local_bind_host: RelayHost::default_local_bind_host(),
            default_agent_auth_mode: AgentAuthMode::EphemeralPassword,
            upstream_retry_profile: UpstreamRetryProfile::Standard,
            autostart_launch_mode: AutostartLaunchMode::MinimizedToTray,
            grouped_list_view: true,
            collapsed_sidebar_groups: Vec::new(),
            collapsed_list_groups: Vec::new(),
        }
    }
}

pub fn register_workbench_keys(cx: &mut App) {
    bind_text_input_keys(cx);
    cx.bind_keys([
        KeyBinding::new("enter", ConfirmModalAction, None),
        KeyBinding::new("cmd-enter", SubmitHostModalAction, None),
        KeyBinding::new("ctrl-enter", SubmitHostModalAction, None),
        KeyBinding::new("escape", CancelModalAction, None),
        KeyBinding::new("tab", NextFieldTab, None),
        KeyBinding::new("shift-tab", PrevFieldTab, None),
        KeyBinding::new("cmd-f", FocusSearchAction, None),
        KeyBinding::new("ctrl-f", FocusSearchAction, None),
        KeyBinding::new("cmd-n", NewHostAction, None),
        KeyBinding::new("ctrl-n", NewHostAction, None),
        KeyBinding::new("cmd-shift-c", CopySelectedCodenameAction, None),
        KeyBinding::new("ctrl-shift-c", CopySelectedCodenameAction, None),
        KeyBinding::new("up", SelectPrevHostAction, None),
        KeyBinding::new("down", SelectNextHostAction, None),
        KeyBinding::new("cmd-w", HideToTrayAction, None),
        KeyBinding::new("ctrl-w", HideToTrayAction, None),
        KeyBinding::new("cmd-q", QuitApp, None),
        KeyBinding::new("ctrl-q", QuitApp, None),
        KeyBinding::new("alt-f4", QuitApp, None),
    ]);
}

pub struct AgentGateWorkbench {
    focus_handle: FocusHandle,
    storage: EncryptedStorage,
    hosts: Vec<RelayHost>,
    runtimes: HashMap<Uuid, RelayRuntimeState>,
    mcp_audit_logs: Vec<RelayAuditLog>,
    #[cfg(unix)]
    mcp_audit_meta: Option<(Option<std::time::SystemTime>, u64, u64, u64)>,
    #[cfg(not(unix))]
    mcp_audit_meta: Option<(Option<std::time::SystemTime>, u64)>,
    mcp_audit_file_id: Option<crate::mcp::McpAuditFileIdentity>,
    mcp_audit_read_offset: u64,
    mcp_audit_cleared_offset: u64,
    detected_termius_dir: Option<std::path::PathBuf>,
    controls: HashMap<Uuid, RunningRelayControl>,
    desired_relay_instance: HashMap<Uuid, Uuid>,
    event_tx: mpsc::UnboundedSender<RelayEvent>,

    is_dark: bool,
    show_local_pwd: bool,
    log_scope: LogScope,
    nav_section: NavSection,
    host_filter_mode: HostFilterMode,
    selected_group: Option<String>,
    collapsed_sidebar_groups: HashSet<String>,
    collapsed_list_groups: HashSet<String>,
    grouped_list_view: bool,
    settings_tab: SettingsTab,
    logs_only_errors: bool,
    auto_restore_relays: bool,
    close_to_tray: bool,
    launch_at_login: bool,
    autostart_launch_mode: AutostartLaunchMode,
    batch_mode: bool,
    batch_selected_ids: HashSet<Uuid>,
    importing_termius: bool,
    importing_ssh_config: bool,
    update_state: crate::updater::UpdateCheckState,
    require_confirm_non_destructive: bool,
    default_show_local_pwd: bool,
    default_local_bind_host: String,
    default_agent_auth_mode: AgentAuthMode,
    upstream_retry_profile: UpstreamRetryProfile,
    selected_host_id: Option<Uuid>,
    show_host_modal: bool,
    form_error: Option<String>,
    form_test_ok: Option<String>,
    form_testing: bool,
    form_session_seq: u64,
    form_verified_host_key: Option<(String, u16, String)>,
    testing_host_ids: HashSet<Uuid>,
    pending_confirm: Option<PendingAction>,
    vault_load_error: Option<String>,
    status_banner: Option<(String, bool)>,
    status_banner_seq: u64,
    drag_drop_target: Option<HostDropTarget>,

    // 搜索输入框与批量分组输入框
    search_input: Entity<TextField>,
    batch_group_input: Entity<TextField>,

    // 主机与代理弹窗表单状态
    editing_host_id: Option<Uuid>,
    form_codename: Entity<TextField>,
    form_group: Entity<TextField>,
    form_label: Entity<TextField>,
    form_local_host: Entity<TextField>,
    form_local_port: Entity<TextField>,
    form_agent_password: Entity<TextField>,
    form_real_host: Entity<TextField>,
    form_real_port: Entity<TextField>,
    form_real_user: Entity<TextField>,
    form_real_auth_kind: FormRealAuthKind,
    form_real_secret: Entity<TextField>,
    form_real_passphrase: Entity<TextField>,
    form_real_fallback_password: Entity<TextField>,
    form_proxy_kind: FormProxyKind,
    form_proxy_host: Entity<TextField>,
    form_proxy_port: Entity<TextField>,
    form_proxy_user: Entity<TextField>,
    form_proxy_pass: Entity<TextField>,
    form_agent_auth_mode: AgentAuthMode,
}

impl Focusable for AgentGateWorkbench {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl AgentGateWorkbench {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let storage =
            EncryptedStorage::new_default().expect("初始化 AgentGate 本地加密仓库目录失败");
        let prefs = Self::load_ui_prefs(&storage);
        let (hosts, runtimes, vault_load_error) = match Self::load_and_migrate_hosts(&storage) {
            Ok((h, r)) => (h, r, None),
            Err(err) => (Vec::new(), HashMap::new(), Some(err.to_string())),
        };

        let selected_host_id = prefs
            .selected_host_id
            .filter(|id| hosts.iter().any(|h| &h.id == id))
            .or_else(|| hosts.first().map(|h| h.id));

        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<RelayEvent>();

        let search_input = cx.new(|cx| TextField::new(cx, "按代号、分组或备注筛选...", false));
        let batch_group_input =
            cx.new(|cx| TextField::new(cx, "目标分组（如 Prod/Web，留空清除）", false));
        let form_codename = cx.new(|cx| TextField::new(cx, "例如: cobalt-nexus-01", false));
        let form_group = cx.new(|cx| TextField::new(cx, "分组路径（可选，如 Prod/Web）", false));
        let form_label = cx.new(|cx| TextField::new(cx, "本机可见备注（不发给 Agent）", false));
        let form_local_host = cx.new(|cx| TextField::new(cx, "127.0.0.1", false));
        let form_local_port = cx.new(|cx| TextField::new(cx, "本机固定端口 (1~65535)", false));
        let form_agent_password =
            cx.new(|cx| TextField::new(cx, "暴露给 Agent 的本地连接密码", true));
        let form_real_host =
            cx.new(|cx| TextField::new(cx, "真实远端 IP 或域名（仅存本机）", false));
        let form_real_port = cx.new(|cx| TextField::new(cx, "22", false));
        let form_real_user = cx.new(|cx| TextField::new(cx, "root / ubuntu", false));
        let form_real_secret =
            cx.new(|cx| TextField::new(cx, "真实登录密码或 OpenSSH 私钥 PEM", true));
        let form_real_passphrase =
            cx.new(|cx| TextField::new(cx, "私钥口令（无口令可留空）", true));
        let form_real_fallback_password =
            cx.new(|cx| TextField::new(cx, "公钥失败后自动回退的密码（可选）", true));
        let form_proxy_host = cx.new(|cx| TextField::new(cx, "127.0.0.1", false));
        let form_proxy_port = cx.new(|cx| TextField::new(cx, "7890", false));
        let form_proxy_user = cx.new(|cx| TextField::new(cx, "代理用户名（可选）", false));
        let form_proxy_pass = cx.new(|cx| TextField::new(cx, "代理密码（可选）", true));

        let default_local_bind_host =
            RelayHost::validate_loopback_bind_host(&prefs.default_local_bind_host)
                .unwrap_or_else(|_| RelayHost::default_local_bind_host());
        set_close_to_tray(prefs.close_to_tray);
        set_runtime_retry_profile(prefs.upstream_retry_profile);
        let launch_at_login = crate::autostart::is_autostart_enabled();
        let autostart_launch_mode = if launch_at_login {
            crate::autostart::detected_autostart_mode().unwrap_or(prefs.autostart_launch_mode)
        } else {
            prefs.autostart_launch_mode
        };

        let mut this = Self {
            focus_handle: cx.focus_handle(),
            storage,
            hosts,
            runtimes,
            mcp_audit_logs: Vec::new(),
            mcp_audit_meta: None,
            mcp_audit_file_id: None,
            mcp_audit_read_offset: 0,
            mcp_audit_cleared_offset: 0,
            detected_termius_dir: None,
            controls: HashMap::new(),
            desired_relay_instance: HashMap::new(),
            event_tx,
            is_dark: prefs.is_dark,
            show_local_pwd: prefs.default_show_local_pwd,
            log_scope: prefs.log_scope,
            nav_section: NavSection::Hosts,
            host_filter_mode: HostFilterMode::All,
            selected_group: None,
            collapsed_sidebar_groups: prefs.collapsed_sidebar_groups.into_iter().collect(),
            collapsed_list_groups: prefs.collapsed_list_groups.into_iter().collect(),
            grouped_list_view: prefs.grouped_list_view,
            settings_tab: SettingsTab::General,
            logs_only_errors: false,
            auto_restore_relays: prefs.auto_restore_relays,
            close_to_tray: prefs.close_to_tray,
            launch_at_login,
            autostart_launch_mode,
            batch_mode: false,
            batch_selected_ids: HashSet::new(),
            importing_termius: false,
            importing_ssh_config: false,
            update_state: crate::updater::UpdateCheckState::Idle,
            require_confirm_non_destructive: prefs.require_confirm_non_destructive,
            default_show_local_pwd: prefs.default_show_local_pwd,
            default_local_bind_host,
            default_agent_auth_mode: prefs.default_agent_auth_mode,
            upstream_retry_profile: prefs.upstream_retry_profile,
            selected_host_id,
            show_host_modal: false,
            form_error: None,
            form_test_ok: None,
            form_testing: false,
            form_session_seq: 0,
            form_verified_host_key: None,
            testing_host_ids: HashSet::new(),
            pending_confirm: None,
            vault_load_error,
            status_banner: None,
            status_banner_seq: 0,
            drag_drop_target: None,
            search_input,
            batch_group_input,
            editing_host_id: None,
            form_codename,
            form_group,
            form_label,
            form_local_host,
            form_local_port,
            form_agent_password,
            form_real_host,
            form_real_port,
            form_real_user,
            form_real_auth_kind: FormRealAuthKind::Password,
            form_real_secret,
            form_real_passphrase,
            form_real_fallback_password,
            form_proxy_kind: FormProxyKind::None,
            form_proxy_host,
            form_proxy_port,
            form_proxy_user,
            form_proxy_pass,
            form_agent_auth_mode: AgentAuthMode::EphemeralPassword,
        };

        window.focus(&this.focus_handle);
        this.sync_inputs_theme(cx);
        this.reset_form_for_new_host(cx);
        this.refresh_mcp_audit_logs();
        let demo_seeded = if this.vault_load_error.is_none() {
            this.apply_optional_demo_seed(cx)
        } else {
            false
        };

        // 自动恢复上次退出前处于运行中的中转主机（受设置页 `auto_restore_relays` 控制；无历史运行记录或仓库加载失败时默认不自动启动，修复 [MED-05]）
        if !demo_seeded && this.vault_load_error.is_none() {
            let resume_ids = Self::resolve_auto_restore_host_ids(
                this.auto_restore_relays,
                prefs.running_host_ids.as_deref(),
            );
            for resume_id in &resume_ids {
                if this.controls.contains_key(resume_id)
                    || this.desired_relay_instance.contains_key(resume_id)
                {
                    continue;
                }
                if let Some(host) = this.hosts.iter().find(|h| &h.id == resume_id).cloned() {
                    let rt = this.runtimes.entry(host.id).or_default();
                    rt.current_temp_password = Some(host.agent_password.clone());
                    rt.status = RelayStatus::Starting;
                    let live_creds = Self::build_live_credentials(&host, rt);
                    this.spawn_start_relay_async(host, live_creds, false, cx);
                }
            }
        }

        // 启动后延时恢复普通窗口层级，避免首次置顶后停留在 Floating 层级
        cx.spawn(async move |_, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(150))
                .await;
            let _ = cx.update(|_cx| {
                restore_normal_window_level();
            });
        })
        .detach();

        // 后台事件轮询器：将 Tokio SSH 中转事件与独立 MCP 进程审计日志同步到 GPUI 界面
        cx.spawn(async move |weak_this, cx| {
            let mut mcp_poll_ticks: u32 = 0;
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(80))
                    .await;
                mcp_poll_ticks = mcp_poll_ticks.wrapping_add(1);
                let check_mcp = mcp_poll_ticks.is_multiple_of(12);
                let mut tray_cmds = Vec::new();
                while let Some(cmd) = poll_tray_command() {
                    tray_cmds.push(cmd);
                }
                let mut batch = Vec::new();
                while let Ok(ev) = event_rx.try_recv() {
                    batch.push(ev);
                }
                if batch.is_empty() && tray_cmds.is_empty() && !check_mcp {
                    continue;
                }
                if weak_this
                    .update(cx, |this, cx| {
                    let mut changed = !batch.is_empty() || !tray_cmds.is_empty();
                    for cmd in tray_cmds {
                        match cmd {
                            TrayCommand::ToggleWindow => {
                                let next = !is_window_visible();
                                platform_set_window_visible(next);
                                if next {
                                    Self::activate_gpui_windows(cx);
                                    cx.spawn(async move |_, cx| {
                                        cx.background_executor()
                                            .timer(Duration::from_millis(120))
                                            .await;
                                        let _ = cx.update(|_cx| {
                                            restore_normal_window_level();
                                        });
                                    })
                                    .detach();
                                }
                                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                                Self::sync_linux_gpui_window_visibility(next, cx);
                            }
                            TrayCommand::ShowWindow => {
                                platform_set_window_visible(true);
                                Self::activate_gpui_windows(cx);
                                cx.spawn(async move |_, cx| {
                                    cx.background_executor()
                                        .timer(Duration::from_millis(120))
                                        .await;
                                    let _ = cx.update(|_cx| {
                                        restore_normal_window_level();
                                    });
                                })
                                .detach();
                                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                                Self::sync_linux_gpui_window_visibility(true, cx);
                            }
                            TrayCommand::HideWindow => {
                                platform_set_window_visible(false);
                                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                                Self::sync_linux_gpui_window_visibility(false, cx);
                            }
                            TrayCommand::ActivateWindowOnly => {
                                Self::activate_gpui_windows(cx);
                                cx.spawn(async move |_, cx| {
                                    cx.background_executor()
                                        .timer(Duration::from_millis(120))
                                        .await;
                                    let _ = cx.update(|_cx| {
                                        restore_normal_window_level();
                                    });
                                })
                                .detach();
                            }
                            TrayCommand::OpenSettings => {
                                this.launch_at_login = crate::autostart::is_autostart_enabled();
                                if let Some(mode) = crate::autostart::detected_autostart_mode() {
                                    this.autostart_launch_mode = mode;
                                }
                                this.nav_section = NavSection::Settings;
                                if this.settings_tab == SettingsTab::McpAndImport {
                                    this.refresh_detected_termius_dir(cx);
                                }
                                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                                {
                                    platform_set_window_visible(true);
                                    Self::sync_linux_gpui_window_visibility(true, cx);
                                }
                                Self::activate_gpui_windows(cx);
                                cx.spawn(async move |_, cx| {
                                    cx.background_executor()
                                        .timer(Duration::from_millis(120))
                                        .await;
                                    let _ = cx.update(|_cx| {
                                        restore_normal_window_level();
                                    });
                                })
                                .detach();
                            }
                            TrayCommand::OpenAbout => {
                                this.nav_section = NavSection::About;
                                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                                {
                                    platform_set_window_visible(true);
                                    Self::sync_linux_gpui_window_visibility(true, cx);
                                }
                                Self::activate_gpui_windows(cx);
                                cx.spawn(async move |_, cx| {
                                    cx.background_executor()
                                        .timer(Duration::from_millis(120))
                                        .await;
                                    let _ = cx.update(|_cx| {
                                        restore_normal_window_level();
                                    });
                                })
                                .detach();
                            }
                            TrayCommand::QuitApp => {
                                this.shutdown_all_and_quit(cx);
                            }
                        }
                    }
                    for ev in batch {
                        this.apply_relay_event(ev, cx);
                    }
                    if check_mcp && this.refresh_mcp_audit_logs() {
                        changed = true;
                    }
                    if changed {
                        cx.notify();
                    }
                })
                .is_err()
                {
                    break;
                }
            }
        })
        .detach();

        this
    }

    fn load_and_migrate_hosts(
        storage: &EncryptedStorage,
    ) -> anyhow::Result<(Vec<RelayHost>, HashMap<Uuid, RelayRuntimeState>)> {
        let mut runtimes = HashMap::new();
        let hosts = storage.transact_hosts(|hosts| {
            let mut modified_keys = false;
            for host in hosts.iter_mut() {
                match RelayHost::validate_loopback_bind_host(&host.local_bind_host) {
                    Ok(normalized) => {
                        if normalized != host.local_bind_host {
                            host.local_bind_host = normalized;
                            modified_keys = true;
                        }
                    }
                    Err(_) => {
                        host.local_bind_host = RelayHost::default_local_bind_host();
                        modified_keys = true;
                    }
                }
                if host.local_port == 0 {
                    host.local_port = std::env::var("AGENTGATE_MIGRATE_PORT")
                        .ok()
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|p| *p > 0)
                        .unwrap_or_else(|| {
                            RelayHost::allocate_free_local_port(&host.local_bind_host)
                        });
                    modified_keys = true;
                }
                if host.agent_password.trim().is_empty() {
                    host.agent_password = RelayHost::generate_ephemeral_password();
                    modified_keys = true;
                }
                if let RealAuthConfig::PrivateKey {
                    private_key_pem, ..
                } = &mut host.real_auth
                {
                    let repaired = normalize_private_key_pem(private_key_pem);
                    if repaired != *private_key_pem {
                        *private_key_pem = repaired;
                        modified_keys = true;
                    }
                }
                let mut prev_pem = host.dedicated_key_openssh_pem.clone();
                let (key_path, pubkey) = storage
                    .prepare_dedicated_agent_key_in_memory(host, false)
                    .unwrap_or_else(|_| {
                        (
                            storage.dedicated_key_path_for(&host.id, &host.codename),
                            String::new(),
                        )
                    });
                if host.dedicated_key_openssh_pem != prev_pem {
                    modified_keys = true;
                }
                if let Some(p) = prev_pem.as_mut() {
                    crate::storage::zeroize_string(p);
                }
                runtimes.insert(
                    host.id,
                    RelayRuntimeState {
                        status: RelayStatus::Stopped,
                        current_temp_password: Some(host.agent_password.clone()),
                        dedicated_key_path: Some(key_path.to_string_lossy().to_string()),
                        dedicated_pubkey_openssh: Some(pubkey),
                        total_connections: 0,
                        logs: Vec::new(),
                    },
                );
            }
            Ok((modified_keys, hosts.clone()))
        })?;
        // 仅在金库事务提交成功后同步磁盘专用密钥文件，避免提交失败时磁盘与 vault.enc 失步（修复 [MED-04]）
        for host in &hosts {
            let _ = storage.sync_dedicated_key_file(host);
        }
        Ok((hosts, runtimes))
    }

    /// 重试解锁并加载本地加密仓库（修复 [MED-02]：冷启动钥匙串未解锁或失败时允许一键重试且不丢失上次运行清单）
    fn retry_load_vault(&mut self, cx: &mut Context<Self>) {
        match Self::load_and_migrate_hosts(&self.storage) {
            Ok((hosts, runtimes)) => {
                let prefs = Self::load_ui_prefs(&self.storage);
                self.vault_load_error = None;
                self.hosts = hosts;
                self.runtimes = runtimes;
                self.selected_host_id = prefs
                    .selected_host_id
                    .filter(|id| self.hosts.iter().any(|h| &h.id == id))
                    .or_else(|| self.hosts.first().map(|h| h.id));
                let resume_ids = Self::resolve_auto_restore_host_ids(
                    self.auto_restore_relays,
                    prefs.running_host_ids.as_deref(),
                );
                for resume_id in &resume_ids {
                    if self.controls.contains_key(resume_id)
                        || self.desired_relay_instance.contains_key(resume_id)
                    {
                        continue;
                    }
                    if let Some(host) = self.hosts.iter().find(|h| &h.id == resume_id).cloned() {
                        let rt = self.runtimes.entry(host.id).or_default();
                        rt.current_temp_password = Some(host.agent_password.clone());
                        rt.status = RelayStatus::Starting;
                        let live_creds = Self::build_live_credentials(&host, rt);
                        self.spawn_start_relay_async(host, live_creds, false, cx);
                    }
                }
                self.push_toast(
                    format!("加密仓库已解锁并加载 {} 台主机", self.hosts.len()),
                    false,
                    cx,
                );
            }
            Err(err) => {
                let msg = err.to_string();
                self.vault_load_error = Some(msg.clone());
                self.push_toast(format!("重新解锁加密仓库失败: {}", msg), true, cx);
            }
        }
        cx.notify();
    }

    fn clear_form_secret_inputs(&mut self, cx: &mut Context<Self>) {
        for field in [
            &self.form_agent_password,
            &self.form_real_secret,
            &self.form_real_passphrase,
            &self.form_real_fallback_password,
            &self.form_proxy_pass,
        ] {
            field.update(cx, |f, cx| f.set_text("", cx));
        }
    }

    pub fn shutdown_all_and_quit(&mut self, cx: &mut Context<Self>) {
        // 先持久化退出前运行列表，再统一停止本地监听句柄并主动触发全部凭据零化，最后通过 cx.quit() 正常结束事件循环（修复 [LOW-04]）
        self.save_ui_prefs();
        self.desired_relay_instance.clear();
        for (_, ctrl) in self.controls.drain() {
            ctrl.stop();
        }
        for rt in self.runtimes.values_mut() {
            rt.rotate_or_clear_temp_password(None);
        }
        self.runtimes.clear();
        self.pending_confirm = None;
        self.clear_form_secret_inputs(cx);
        self.hosts.clear();
        self.storage.clear_cached_master_key();
        cleanup_platform_tray();
        cx.quit();
    }

    fn load_ui_prefs(storage: &EncryptedStorage) -> PersistedUiPrefs {
        let path = storage.base_dir().join("ui_state.json");
        crate::storage::read_bounded_regular_file_to_string(
            &path,
            crate::storage::MAX_UI_STATE_FILE_BYTES,
            "UI 状态配置",
        )
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
    }

    fn save_ui_prefs(&self) {
        // 若冷启动加载加密仓库失败，保留磁盘上原有的 running_host_ids / selected_host_id，防止覆盖自动恢复清单（修复 [MED-02]）
        let (selected_host_id, running_host_ids) = if self.vault_load_error.is_some() {
            let existing = Self::load_ui_prefs(&self.storage);
            (existing.selected_host_id, existing.running_host_ids)
        } else {
            let mut ids: Vec<Uuid> = self.controls.keys().copied().collect();
            for (id, rt) in &self.runtimes {
                if (rt.status.is_running() || matches!(rt.status, RelayStatus::Starting))
                    && !ids.contains(id)
                {
                    ids.push(*id);
                }
            }
            (self.selected_host_id, Some(ids))
        };
        let mut collapsed_sidebar_groups: Vec<String> =
            self.collapsed_sidebar_groups.iter().cloned().collect();
        collapsed_sidebar_groups.sort();
        let mut collapsed_list_groups: Vec<String> =
            self.collapsed_list_groups.iter().cloned().collect();
        collapsed_list_groups.sort();
        let prefs = PersistedUiPrefs {
            is_dark: self.is_dark,
            log_scope: self.log_scope,
            selected_host_id,
            running_host_ids,
            auto_restore_relays: self.auto_restore_relays,
            close_to_tray: self.close_to_tray,
            require_confirm_non_destructive: self.require_confirm_non_destructive,
            default_show_local_pwd: self.default_show_local_pwd,
            default_local_bind_host: self.default_local_bind_host.clone(),
            default_agent_auth_mode: self.default_agent_auth_mode,
            upstream_retry_profile: self.upstream_retry_profile,
            autostart_launch_mode: self.autostart_launch_mode,
            grouped_list_view: self.grouped_list_view,
            collapsed_sidebar_groups,
            collapsed_list_groups,
        };
        if let Ok(json) = serde_json::to_string_pretty(&prefs) {
            let _ = crate::storage::write_secret_file_0600(
                &self.storage.base_dir().join("ui_state.json"),
                json.as_bytes(),
            );
        }
    }

    fn activate_gpui_windows(cx: &mut App) {
        cx.activate(true);
        for handle in cx.windows() {
            let _ = handle.update(cx, |_, window, _| {
                window.activate_window();
            });
        }
    }

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    fn sync_linux_gpui_window_visibility(visible: bool, cx: &mut App) {
        for handle in cx.windows() {
            let _ = handle.update(cx, |_, window, _| {
                if visible {
                    window.activate_window();
                } else {
                    window.minimize_window();
                }
            });
        }
    }

    fn apply_optional_demo_seed(&mut self, cx: &mut Context<Self>) -> bool {
        if !cfg!(debug_assertions) {
            return false;
        }
        if std::env::var("AGENTGATE_DEMO_SEED").as_deref() != Ok("1") {
            return false;
        }
        if self.hosts.is_empty() {
            let now = RelayHost::now_str();
            let mut h1 = RelayHost {
                id: Uuid::new_v4(),
                codename: "cobalt-nexus-01".to_string(),
                label: "内网测试机 108 (容器集群)".to_string(),
                group: "Prod/Cluster".to_string(),
                termius_host_id: None,
                local_bind_host: "127.0.0.1".to_string(),
                local_port: RelayHost::allocate_free_local_port("127.0.0.1"),
                agent_password: RelayHost::generate_ephemeral_password(),
                real_host: "10.96.1.108".to_string(),
                real_port: 22,
                real_user: "root".to_string(),
                real_auth: RealAuthConfig::Password {
                    password: "DemoRealSecretPassword#108".to_string(),
                },
                proxy: ProxyConfig::Socks5 {
                    host: "127.0.0.1".to_string(),
                    port: 7890,
                    username: None,
                    password: None,
                },
                agent_auth_mode: AgentAuthMode::EphemeralPassword,
                dedicated_key_openssh_pem: None,
                pinned_host_key_openssh: None,
                created_at: now.clone(),
                updated_at: now.clone(),
            };
            let mut h2 = RelayHost {
                id: Uuid::new_v4(),
                codename: "jade-sentry-02".to_string(),
                label: "训练推理节点 (GPU-A100)".to_string(),
                group: "AI/GPU".to_string(),
                termius_host_id: None,
                local_bind_host: "127.0.0.1".to_string(),
                local_port: RelayHost::allocate_free_local_port("127.0.0.1"),
                agent_password: RelayHost::generate_ephemeral_password(),
                real_host: "172.20.14.66".to_string(),
                real_port: 22022,
                real_user: "ubuntu".to_string(),
                real_auth: RealAuthConfig::Password {
                    password: "DemoRealSecretPassword#GPU".to_string(),
                },
                proxy: ProxyConfig::HttpConnect {
                    host: "127.0.0.1".to_string(),
                    port: 8080,
                    username: Some("corp_proxy".to_string()),
                    password: Some("proxy_pass".to_string()),
                },
                agent_auth_mode: AgentAuthMode::DedicatedKey,
                dedicated_key_openssh_pem: None,
                pinned_host_key_openssh: None,
                created_at: now.clone(),
                updated_at: now.clone(),
            };
            let h3 = RelayHost {
                id: Uuid::new_v4(),
                codename: "amber-citadel-03".to_string(),
                label: "只读预发节点 (直连)".to_string(),
                group: "Staging".to_string(),
                termius_host_id: None,
                local_bind_host: "127.0.0.1".to_string(),
                local_port: RelayHost::allocate_free_local_port("127.0.0.1"),
                agent_password: RelayHost::generate_ephemeral_password(),
                real_host: "192.168.31.205".to_string(),
                real_port: 22,
                real_user: "deploy".to_string(),
                real_auth: RealAuthConfig::Password {
                    password: "DemoRealSecretPassword#Stage".to_string(),
                },
                proxy: ProxyConfig::None,
                agent_auth_mode: AgentAuthMode::EphemeralPassword,
                dedicated_key_openssh_pem: None,
                pinned_host_key_openssh: None,
                created_at: now.clone(),
                updated_at: now,
            };

            for mut h in [h1.clone(), h2.clone(), h3] {
                let (key_path, pubkey) = self
                    .storage
                    .prepare_dedicated_agent_key_in_memory(&mut h, false)
                    .unwrap_or_else(|_| {
                        (
                            self.storage.dedicated_key_path_for(&h.id, &h.codename),
                            String::new(),
                        )
                    });
                let mut rt = RelayRuntimeState {
                    status: RelayStatus::Stopped,
                    current_temp_password: Some(h.agent_password.clone()),
                    dedicated_key_path: Some(key_path.to_string_lossy().to_string()),
                    dedicated_pubkey_openssh: Some(pubkey),
                    total_connections: 0,
                    logs: Vec::new(),
                };
                rt.push_log(
                    &h.codename,
                    "初始化就绪",
                    format!(
                        "代理: {} | 暴露模式: {}",
                        h.proxy.redacted_badge_text(),
                        h.agent_auth_mode.label()
                    ),
                    false,
                );
                self.runtimes.insert(h.id, rt);
                self.hosts.push(h);
            }
            let seeded_hosts = self.hosts.clone();
            if self
                .commit_hosts_transaction(|disk_hosts| {
                    if disk_hosts.is_empty() {
                        *disk_hosts = seeded_hosts;
                        Ok((true, ()))
                    } else {
                        Ok((false, ()))
                    }
                })
                .is_ok()
            {
                for h in &self.hosts {
                    let _ = self.storage.sync_dedicated_key_file(h);
                }
            }
            h1 = self.hosts[0].clone();
            h2 = self.hosts[1].clone();

            // 默认启动第一条主机展示运行态与随机端口
            self.execute_confirmed_action(
                PendingAction::StartRelay {
                    id: h1.id,
                    codename: h1.codename.clone(),
                },
                cx,
            );
            if let Some(rt) = self.runtimes.get_mut(&h1.id) {
                rt.total_connections = 3;
                rt.push_log(
                    &h1.codename,
                    "Agent 密码认证通过",
                    "本地用户 `cobalt-nexus-01` 自 127.0.0.1:59412 通过恒定时间本地密码验证",
                    false,
                );
                rt.push_log(
                    &h1.codename,
                    "上游隧道已就绪",
                    "已通过 SOCKS5 127.0.0.1:7890 建立加密中转会话（真实地址已隐藏）",
                    false,
                );
                rt.push_log(
                    &h1.codename,
                    "执行命令",
                    "exec: docker ps --format 'table {{.Names}}\\t{{.Status}}'",
                    false,
                );
            }
            self.selected_host_id = Some(h1.id);

            if let Ok(view_mode) = std::env::var("AGENTGATE_DEMO_VIEW") {
                match view_mode.as_str() {
                    "confirm_copy" => {
                        self.pending_confirm = Some(PendingAction::CopyAgentConfig {
                            id: h1.id,
                            codename: h1.codename.clone(),
                            format: CopyFormat::AgentPromptCard,
                        });
                    }
                    "confirm_start_key" => {
                        self.selected_host_id = Some(h2.id);
                        self.pending_confirm = Some(PendingAction::StartRelay {
                            id: h2.id,
                            codename: h2.codename.clone(),
                        });
                    }
                    "host_form" | "host_modal" => {
                        self.populate_form_from_host(&h1, cx);
                        self.show_host_modal = true;
                    }
                    "audit_logs" => {
                        self.log_scope = LogScope::AllHosts;
                    }
                    "light_overview" => {
                        self.is_dark = false;
                        self.sync_inputs_theme(cx);
                        self.selected_host_id = Some(h2.id);
                    }
                    _ => {}
                }
            }
            return true;
        }
        false
    }

    fn sync_inputs_theme(&mut self, cx: &mut Context<Self>) {
        let is_dark = self.is_dark;
        for field in [
            &self.search_input,
            &self.batch_group_input,
            &self.form_codename,
            &self.form_group,
            &self.form_label,
            &self.form_local_host,
            &self.form_local_port,
            &self.form_agent_password,
            &self.form_real_host,
            &self.form_real_port,
            &self.form_real_user,
            &self.form_real_secret,
            &self.form_real_passphrase,
            &self.form_real_fallback_password,
            &self.form_proxy_host,
            &self.form_proxy_port,
            &self.form_proxy_user,
            &self.form_proxy_pass,
        ] {
            field.update(cx, |f, cx| f.set_dark(is_dark, cx));
        }
    }

    fn push_toast(&mut self, msg: impl Into<String>, is_err: bool, cx: &mut Context<Self>) {
        self.status_banner_seq = self.status_banner_seq.wrapping_add(1);
        let seq = self.status_banner_seq;
        self.status_banner = Some((msg.into(), is_err));
        let ttl = if is_err {
            Duration::from_millis(6000)
        } else {
            Duration::from_millis(3200)
        };
        cx.spawn(async move |weak_this, cx| {
            cx.background_executor().timer(ttl).await;
            let _ = weak_this.update(cx, |this, cx| {
                if this.status_banner_seq == seq {
                    this.status_banner = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn dismiss_toast(&mut self) {
        self.status_banner = None;
        self.status_banner_seq = self.status_banner_seq.wrapping_add(1);
    }

    pub(crate) fn reorder_hosts_vec(
        hosts: &mut Vec<RelayHost>,
        dragged_id: Uuid,
        target_id: Uuid,
        place_after: bool,
    ) -> bool {
        if dragged_id == target_id {
            return false;
        }
        let Some(from_idx) = hosts.iter().position(|h| h.id == dragged_id) else {
            return false;
        };
        if !hosts.iter().any(|h| h.id == target_id) {
            return false;
        }
        let item = hosts.remove(from_idx);
        let Some(target_idx) = hosts.iter().position(|h| h.id == target_id) else {
            hosts.insert(from_idx, item);
            return false;
        };
        let insert_idx = if place_after {
            target_idx + 1
        } else {
            target_idx
        };
        if insert_idx == from_idx {
            hosts.insert(from_idx, item);
            return false;
        }
        hosts.insert(insert_idx, item);
        true
    }

    /// 同步磁盘最新主机列表到内存：
    /// 1. 停止并清理已被外部进程/CLI 移除的主机中转句柄（杜绝僵尸监听端口）；
    /// 2. 保留已有运行态/日志并向运行中中转热推送磁盘最新主机与凭据配置；
    /// 3. 修复悬空 `selected_host_id` 与过期分组筛选（修复 [MED-03]）。
    fn reconcile_hosts_from_disk(&mut self, refreshed: Vec<RelayHost>) {
        let new_ids: HashSet<Uuid> = refreshed.iter().map(|h| h.id).collect();
        let stale_ids: Vec<Uuid> = self
            .controls
            .keys()
            .chain(self.desired_relay_instance.keys())
            .chain(self.runtimes.keys())
            .copied()
            .filter(|id| !new_ids.contains(id))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for old_id in stale_ids {
            self.desired_relay_instance.remove(&old_id);
            if let Some(ctrl) = self.controls.remove(&old_id) {
                ctrl.stop();
            }
            self.runtimes.remove(&old_id);
            self.batch_selected_ids.remove(&old_id);
        }

        self.hosts = refreshed;
        for h in &self.hosts {
            let key_path = self.storage.dedicated_key_path_for(&h.id, &h.codename);
            let pubkey = h
                .dedicated_key_openssh_pem
                .as_deref()
                .and_then(|pem| PrivateKey::from_openssh(pem).ok())
                .and_then(|k| k.public_key().to_openssh().ok());
            let rt = self
                .runtimes
                .entry(h.id)
                .or_insert_with(|| RelayRuntimeState {
                    status: RelayStatus::Stopped,
                    current_temp_password: Some(h.agent_password.clone()),
                    dedicated_key_path: key_path
                        .exists()
                        .then(|| key_path.to_string_lossy().to_string()),
                    dedicated_pubkey_openssh: pubkey.clone(),
                    total_connections: 0,
                    logs: Vec::new(),
                });
            if rt.current_temp_password.as_deref() != Some(h.agent_password.as_str()) {
                rt.rotate_or_clear_temp_password(Some(h.agent_password.clone()));
            }
            if key_path.exists() {
                rt.dedicated_key_path = Some(key_path.to_string_lossy().to_string());
            }
            if pubkey.is_some() {
                rt.dedicated_pubkey_openssh = pubkey;
            }
            if let Some(ctrl) = self.controls.get(&h.id) {
                ctrl.update_host(h.clone());
                ctrl.update_credentials(Self::build_live_credentials(h, rt));
            }
        }
        self.batch_selected_ids.retain(|id| new_ids.contains(id));
        if self
            .selected_host_id
            .is_some_and(|sid| !new_ids.contains(&sid))
        {
            self.selected_host_id = self.hosts.first().map(|h| h.id);
        }
        self.prune_stale_selected_group();
    }

    /// 计算启动时自动恢复的中转主机列表：仅当开启自动恢复且存在显式历史 `running_host_ids` 记录时才恢复，
    /// 避免 CLI 首次批量导入后首次启动桌面端误全量绑定所有主机监听端口（修复 [MED-05]）。
    pub(crate) fn resolve_auto_restore_host_ids(
        auto_restore: bool,
        running_host_ids: Option<&[Uuid]>,
    ) -> Vec<Uuid> {
        if !auto_restore {
            return Vec::new();
        }
        running_host_ids.map(|ids| ids.to_vec()).unwrap_or_default()
    }

    /// 在 `vault.lock` 锁内对磁盘最新主机列表执行 `SaveHost` 唯一性复核与合并写入（修复 [MED-02]）：
    /// 拦截与并发 CLI 导入或冷启动恢复前磁盘已有主机的代号/本地端口冲突，并在编辑同目标时保留磁盘最新 TOFU 指纹。
    pub(crate) fn apply_save_host_in_transaction(
        disk_hosts: &mut Vec<RelayHost>,
        host_to_save: &mut RelayHost,
        is_new: bool,
    ) -> anyhow::Result<()> {
        let id = host_to_save.id;
        if disk_hosts
            .iter()
            .any(|h| h.id != id && h.codename.eq_ignore_ascii_case(&host_to_save.codename))
        {
            anyhow::bail!(
                "代号 [{}] 已被磁盘上的其它主机占用，请更换唯一代号",
                host_to_save.codename
            );
        }
        if disk_hosts.iter().any(|h| {
            h.id != id
                && h.local_bind_host == host_to_save.local_bind_host
                && h.local_port == host_to_save.local_port
        }) {
            anyhow::bail!(
                "本机监听地址 {}:{} 已被磁盘上的其它主机占用，请更换端口",
                host_to_save.local_bind_host,
                host_to_save.local_port
            );
        }
        if is_new {
            disk_hosts.push(host_to_save.clone());
        } else if let Some(slot) = disk_hosts.iter_mut().find(|h| h.id == id) {
            if host_to_save.pinned_host_key_openssh.is_none()
                && crate::termius_import::canonicalize_endpoint_host(&slot.real_host)
                    == crate::termius_import::canonicalize_endpoint_host(&host_to_save.real_host)
                && slot.real_port == host_to_save.real_port
                && slot.pinned_host_key_openssh.is_some()
            {
                host_to_save.pinned_host_key_openssh = slot.pinned_host_key_openssh.clone();
            }
            *slot = host_to_save.clone();
        } else {
            disk_hosts.push(host_to_save.clone());
        }
        Ok(())
    }

    /// 跨进程原子事务更新 `vault.enc`（修复 [HIGH-03] / [MED-02]）：
    /// 持 `vault.lock` 读取磁盘最新列表执行增量变更并原子落盘，成功后同步内存并清除冷启动遗留的 `vault_load_error`。
    fn commit_hosts_transaction<F, R>(&mut self, mutate: F) -> anyhow::Result<R>
    where
        F: FnOnce(&mut Vec<RelayHost>) -> anyhow::Result<(bool, R)>,
    {
        let (res, refreshed) = self.storage.transact_hosts(|disk_hosts| {
            let (changed, out) = mutate(disk_hosts)?;
            Ok((changed, (out, disk_hosts.clone())))
        })?;
        self.vault_load_error = None;
        self.reconcile_hosts_from_disk(refreshed);
        Ok(res)
    }

    fn reorder_host(
        &mut self,
        dragged_id: Uuid,
        target_id: Uuid,
        place_after: bool,
        cx: &mut Context<Self>,
    ) {
        self.drag_drop_target = None;
        if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
            let moved = Self::reorder_hosts_vec(disk_hosts, dragged_id, target_id, place_after);
            Ok((moved, moved))
        }) {
            self.push_toast(format!("保存主机排序失败: {}", err), true, cx);
        }
        cx.notify();
    }

    fn apply_relay_event(&mut self, event: RelayEvent, cx: &mut Context<Self>) {
        match event {
            RelayEvent::Started {
                host_id,
                instance_id,
                codename,
                local_port,
            } => {
                if self.desired_relay_instance.get(&host_id).copied() != Some(instance_id)
                    || !self.hosts.iter().any(|h| h.id == host_id)
                {
                    return;
                }
                let rt = self.runtimes.entry(host_id).or_default();
                let prev_sessions = rt.status.active_sessions();
                rt.status = RelayStatus::Running {
                    local_port,
                    active_sessions: prev_sessions,
                };
                let bind_host = self
                    .hosts
                    .iter()
                    .find(|h| h.id == host_id)
                    .map(|h| h.local_bind_host.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(RelayHost::default_local_bind_host);
                let listen_display = crate::models::format_host_port(&bind_host, local_port);
                self.push_toast(
                    format!("代号 [{}] 已启动本地 SSH 中转：{}", codename, listen_display),
                    false,
                    cx,
                );
            }
            RelayEvent::Stopped {
                host_id,
                instance_id,
                codename,
                local_port: _,
            } => {
                if self.desired_relay_instance.get(&host_id).copied() != Some(instance_id) {
                    return;
                }
                self.desired_relay_instance.remove(&host_id);
                self.controls.remove(&host_id);
                if let Some(rt) = self.runtimes.get_mut(&host_id) {
                    rt.status = RelayStatus::Stopped;
                }
                self.save_ui_prefs();
                self.push_toast(format!("代号 [{}] 本地监听已停止", codename), false, cx);
            }
            RelayEvent::SessionsChanged {
                host_id,
                active_sessions,
                total_connections,
            } => {
                let Some(rt) = self.runtimes.get_mut(&host_id) else {
                    return;
                };
                if let RelayStatus::Running { local_port, .. } = rt.status {
                    rt.status = RelayStatus::Running {
                        local_port,
                        active_sessions,
                    };
                }
                rt.total_connections = total_connections;
            }
            RelayEvent::HostKeyPinned {
                host_id,
                codename: _,
                pubkey_openssh,
            } => {
                let expected_ep = self
                    .hosts
                    .iter()
                    .find(|h| h.id == host_id)
                    .map(|h| (h.real_host.clone(), h.real_port));
                if let Some((exp_host, exp_port)) = expected_ep
                    && let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                        let exp_host_canon =
                            crate::termius_import::canonicalize_endpoint_host(&exp_host);
                        let mut changed = false;
                        if let Some(h) = disk_hosts.iter_mut().find(|h| h.id == host_id)
                            && crate::termius_import::canonicalize_endpoint_host(&h.real_host)
                                == exp_host_canon
                            && h.real_port == exp_port
                            && h.pinned_host_key_openssh.as_deref()
                                != Some(pubkey_openssh.as_str())
                        {
                            h.pinned_host_key_openssh = Some(pubkey_openssh);
                            h.updated_at = RelayHost::now_str();
                            changed = true;
                        }
                        Ok((changed, ()))
                    })
                {
                    self.push_toast(format!("保存 TOFU 主机指纹失败: {}", err), true, cx);
                }
            }
            RelayEvent::AuditLog {
                host_id,
                codename,
                event,
                detail,
                is_error,
            } => {
                if let Some(rt) = self.runtimes.get_mut(&host_id) {
                    rt.push_log(&codename, event, detail, is_error);
                }
            }
            RelayEvent::Error {
                host_id,
                instance_id,
                codename,
                local_port: _,
                message,
            } => {
                if self.desired_relay_instance.get(&host_id).copied() != Some(instance_id) {
                    return;
                }
                self.desired_relay_instance.remove(&host_id);
                self.controls.remove(&host_id);
                if let Some(rt) = self.runtimes.get_mut(&host_id) {
                    rt.status = RelayStatus::Error(message.clone());
                    rt.push_log(&codename, "服务异常", message.clone(), true);
                }
                self.save_ui_prefs();
                self.push_toast(format!("代号 [{}] 异常: {}", codename, message), true, cx);
            }
        }
    }

    fn close_host_modal(&mut self, cx: &mut Context<Self>) {
        self.show_host_modal = false;
        self.form_error = None;
        self.form_test_ok = None;
        self.form_testing = false;
        self.form_verified_host_key = None;
        self.form_session_seq = self.form_session_seq.wrapping_add(1);
        // 关闭弹窗即刻擦除表单中残留的明文密码/私钥（修复 [MED-03]）
        self.clear_form_secret_inputs(cx);
    }

    fn reset_form_for_new_host(&mut self, cx: &mut Context<Self>) {
        self.editing_host_id = None;
        self.form_error = None;
        self.form_test_ok = None;
        self.form_testing = false;
        self.form_verified_host_key = None;
        self.form_session_seq = self.form_session_seq.wrapping_add(1);
        let next_codename = RelayHost::generate_codename(self.hosts.len());
        let default_bind = RelayHost::validate_loopback_bind_host(&self.default_local_bind_host)
            .unwrap_or_else(|_| RelayHost::default_local_bind_host());
        let free_port = RelayHost::allocate_free_local_port(&default_bind);
        let init_pwd = RelayHost::generate_ephemeral_password();
        let init_group = self
            .selected_group
            .as_deref()
            .filter(|g| !g.is_empty())
            .unwrap_or("")
            .to_string();
        self.form_codename
            .update(cx, |f, cx| f.set_text(next_codename, cx));
        self.form_group
            .update(cx, |f, cx| f.set_text(init_group, cx));
        self.form_label.update(cx, |f, cx| f.set_text("", cx));
        self.form_local_host
            .update(cx, |f, cx| f.set_text(default_bind, cx));
        self.form_local_port
            .update(cx, |f, cx| f.set_text(free_port.to_string(), cx));
        self.form_agent_password
            .update(cx, |f, cx| f.set_text(init_pwd, cx));
        self.form_real_host.update(cx, |f, cx| f.set_text("", cx));
        self.form_real_port.update(cx, |f, cx| f.set_text("22", cx));
        self.form_real_user
            .update(cx, |f, cx| f.set_text("root", cx));
        self.form_real_auth_kind = FormRealAuthKind::Password;
        self.form_real_secret.update(cx, |f, cx| {
            f.set_allow_newlines(false);
            f.set_masked(true, cx);
            f.set_text("", cx);
        });
        self.form_real_passphrase
            .update(cx, |f, cx| f.set_text("", cx));
        self.form_real_fallback_password
            .update(cx, |f, cx| f.set_text("", cx));
        self.form_proxy_kind = FormProxyKind::None;
        self.form_proxy_host
            .update(cx, |f, cx| f.set_text("127.0.0.1", cx));
        self.form_proxy_port
            .update(cx, |f, cx| f.set_text("7890", cx));
        self.form_proxy_user.update(cx, |f, cx| f.set_text("", cx));
        self.form_proxy_pass.update(cx, |f, cx| f.set_text("", cx));
        self.form_agent_auth_mode = self.default_agent_auth_mode;
    }

    fn populate_form_from_host(&mut self, host: &RelayHost, cx: &mut Context<Self>) {
        self.editing_host_id = Some(host.id);
        self.form_error = None;
        self.form_test_ok = None;
        self.form_testing = false;
        self.form_verified_host_key = host
            .pinned_host_key_openssh
            .clone()
            .map(|pk| (host.real_host.clone(), host.real_port, pk));
        self.form_session_seq = self.form_session_seq.wrapping_add(1);
        self.form_codename
            .update(cx, |f, cx| f.set_text(host.codename.clone(), cx));
        self.form_group
            .update(cx, |f, cx| f.set_text(host.group.clone(), cx));
        self.form_label
            .update(cx, |f, cx| f.set_text(host.label.clone(), cx));
        self.form_local_host.update(cx, |f, cx| {
            f.set_text(
                if host.local_bind_host.trim().is_empty() {
                    RelayHost::default_local_bind_host()
                } else {
                    host.local_bind_host.clone()
                },
                cx,
            )
        });
        self.form_local_port
            .update(cx, |f, cx| f.set_text(host.local_port.to_string(), cx));
        self.form_agent_password
            .update(cx, |f, cx| f.set_text(host.agent_password.clone(), cx));
        self.form_real_host
            .update(cx, |f, cx| f.set_text(host.real_host.clone(), cx));
        self.form_real_port
            .update(cx, |f, cx| f.set_text(host.real_port.to_string(), cx));
        self.form_real_user
            .update(cx, |f, cx| f.set_text(host.real_user.clone(), cx));
        match &host.real_auth {
            RealAuthConfig::Password { password } => {
                self.form_real_auth_kind = FormRealAuthKind::Password;
                self.form_real_secret.update(cx, |f, cx| {
                    f.set_allow_newlines(false);
                    f.set_masked(true, cx);
                    f.set_text(password.clone(), cx);
                });
                self.form_real_passphrase
                    .update(cx, |f, cx| f.set_text("", cx));
                self.form_real_fallback_password
                    .update(cx, |f, cx| f.set_text("", cx));
            }
            RealAuthConfig::PrivateKey {
                private_key_pem,
                passphrase,
                fallback_password,
            } => {
                self.form_real_auth_kind = FormRealAuthKind::PrivateKey;
                let normalized_pem = normalize_private_key_pem(private_key_pem);
                self.form_real_secret.update(cx, |f, cx| {
                    f.set_allow_newlines(true);
                    f.set_masked(false, cx);
                    f.set_text(normalized_pem, cx);
                });
                self.form_real_passphrase.update(cx, |f, cx| {
                    f.set_text(passphrase.clone().unwrap_or_default(), cx)
                });
                self.form_real_fallback_password.update(cx, |f, cx| {
                    f.set_text(fallback_password.clone().unwrap_or_default(), cx)
                });
            }
        }
        match &host.proxy {
            ProxyConfig::None => {
                self.form_proxy_kind = FormProxyKind::None;
                self.form_proxy_host
                    .update(cx, |f, cx| f.set_text("127.0.0.1", cx));
                self.form_proxy_port
                    .update(cx, |f, cx| f.set_text("7890", cx));
                self.form_proxy_user.update(cx, |f, cx| f.set_text("", cx));
                self.form_proxy_pass.update(cx, |f, cx| f.set_text("", cx));
            }
            ProxyConfig::Socks5 {
                host: ph,
                port: pp,
                username,
                password,
            } => {
                self.form_proxy_kind = FormProxyKind::Socks5;
                self.form_proxy_host
                    .update(cx, |f, cx| f.set_text(ph.clone(), cx));
                self.form_proxy_port
                    .update(cx, |f, cx| f.set_text(pp.to_string(), cx));
                self.form_proxy_user.update(cx, |f, cx| {
                    f.set_text(username.clone().unwrap_or_default(), cx)
                });
                self.form_proxy_pass.update(cx, |f, cx| {
                    f.set_text(password.clone().unwrap_or_default(), cx)
                });
            }
            ProxyConfig::HttpConnect {
                host: ph,
                port: pp,
                username,
                password,
            } => {
                self.form_proxy_kind = FormProxyKind::HttpConnect;
                self.form_proxy_host
                    .update(cx, |f, cx| f.set_text(ph.clone(), cx));
                self.form_proxy_port
                    .update(cx, |f, cx| f.set_text(pp.to_string(), cx));
                self.form_proxy_user.update(cx, |f, cx| {
                    f.set_text(username.clone().unwrap_or_default(), cx)
                });
                self.form_proxy_pass.update(cx, |f, cx| {
                    f.set_text(password.clone().unwrap_or_default(), cx)
                });
            }
        }
        self.form_agent_auth_mode = host.agent_auth_mode;
    }

    fn validate_and_build_host(&self, cx: &App) -> Result<(RelayHost, bool), String> {
        let codename = self.form_codename.read(cx).text().trim().to_string();
        if codename.is_empty() {
            return Err("机器代号 (Codename) 不能为空".to_string());
        }
        if !codename
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("机器代号仅允许包含字母、数字、连字符(-)或下划线(_)".to_string());
        }
        if codename.eq_ignore_ascii_case("agent") {
            return Err(
                "不允许使用通用保留名 `agent` 作为代号，请使用可区分的唯一代号".to_string(),
            );
        }
        let is_new = self.editing_host_id.is_none();
        let id = self.editing_host_id.unwrap_or_else(Uuid::new_v4);
        if self
            .hosts
            .iter()
            .any(|h| h.id != id && h.codename.eq_ignore_ascii_case(&codename))
        {
            return Err(format!(
                "代号 [{}] 已存在，请使用唯一代号以便 AI 区分",
                codename
            ));
        }

        let raw_bind_host = self.form_local_host.read(cx).text().trim().to_string();
        if raw_bind_host.is_empty() {
            return Err("本机监听地址不能为空（推荐填写 127.0.0.1）".to_string());
        }
        let local_bind_host = RelayHost::validate_loopback_bind_host(&raw_bind_host)?;
        let local_port: u16 = self
            .form_local_port
            .read(cx)
            .text()
            .trim()
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| "本机监听端口必须是 1~65535 之间的整数".to_string())?;
        if self.hosts.iter().any(|h| {
            h.id != id && h.local_bind_host == local_bind_host && h.local_port == local_port
        }) {
            return Err(format!(
                "本机监听地址 {}:{} 已被其它机器条目占用，请更换端口",
                local_bind_host, local_port
            ));
        }
        let agent_password = self.form_agent_password.read(cx).text().trim().to_string();
        if agent_password.is_empty() {
            return Err("本地连接密码不能为空".to_string());
        }

        let raw_real_host = self.form_real_host.read(cx).text().trim().to_string();
        if raw_real_host.is_empty() {
            return Err("真实远端主机地址不能为空".to_string());
        }
        let real_host = match raw_real_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|inner| inner.parse::<std::net::IpAddr>().ok())
        {
            Some(ip) => ip.to_string(),
            None => raw_real_host,
        };
        let real_port: u16 = self
            .form_real_port
            .read(cx)
            .text()
            .trim()
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| "真实远端 SSH 端口必须是 1~65535 之间的整数".to_string())?;

        let real_user = self.form_real_user.read(cx).text().trim().to_string();
        if real_user.is_empty() {
            return Err("真实远端登录用户名不能为空".to_string());
        }
        if codename.eq_ignore_ascii_case(&real_user) {
            return Err("为保障身份隔离，机器代号 (Codename) 不能与真实远端用户名相同".to_string());
        }

        let mut secret = self.form_real_secret.read(cx).text();
        if secret.trim().is_empty() {
            crate::storage::zeroize_string(&mut secret);
            return Err("真实远端认证密码或私钥内容不能为空".to_string());
        }

        let real_auth = match self.form_real_auth_kind {
            FormRealAuthKind::Password => {
                if secret.contains("-----BEGIN ") && secret.contains("PRIVATE KEY-----") {
                    crate::storage::zeroize_string(&mut secret);
                    return Err(
                        "检测到粘贴内容为 SSH 私钥 PEM，请先将右上角认证方式切换为「私钥」"
                            .to_string(),
                    );
                }
                RealAuthConfig::Password { password: secret }
            }
            FormRealAuthKind::PrivateKey => {
                let mut normalized_pem = normalize_private_key_pem(&secret);
                crate::storage::zeroize_string(&mut secret);
                let mut pass_raw = self.form_real_passphrase.read(cx).text();
                let mut pass_clean = pass_raw.trim_matches(['\r', '\n']).to_string();
                crate::storage::zeroize_string(&mut pass_raw);
                let mut passphrase = (!pass_clean.is_empty()).then_some(std::mem::take(&mut pass_clean));
                let mut fb_raw = self.form_real_fallback_password.read(cx).text();
                let mut fb_clean = fb_raw.trim_matches(['\r', '\n']).to_string();
                crate::storage::zeroize_string(&mut fb_raw);
                let mut fallback_password =
                    (!fb_clean.is_empty()).then_some(std::mem::take(&mut fb_clean));
                if let Err(e) = decode_upstream_private_key(&normalized_pem, passphrase.as_deref())
                {
                    crate::storage::zeroize_string(&mut normalized_pem);
                    if let Some(p) = passphrase.as_mut() {
                        crate::storage::zeroize_string(p);
                    }
                    if let Some(fb) = fallback_password.as_mut() {
                        crate::storage::zeroize_string(fb);
                    }
                    return Err(format!("[阶段: 本地私钥解析] {}", e));
                }
                RealAuthConfig::PrivateKey {
                    private_key_pem: normalized_pem,
                    passphrase,
                    fallback_password,
                }
            }
        };

        let proxy = match self.form_proxy_kind {
            FormProxyKind::None => ProxyConfig::None,
            FormProxyKind::Socks5 | FormProxyKind::HttpConnect => {
                let raw_ph = self.form_proxy_host.read(cx).text().trim().to_string();
                if raw_ph.is_empty() {
                    return Err("启用代理时，代理服务器地址不能为空".to_string());
                }
                let ph = match raw_ph
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|inner| inner.parse::<std::net::IpAddr>().ok())
                {
                    Some(ip) => ip.to_string(),
                    None => raw_ph,
                };
                let pp: u16 = self
                    .form_proxy_port
                    .read(cx)
                    .text()
                    .trim()
                    .parse()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| "代理端口必须是 1~65535 之间的整数".to_string())?;
                let pu = self.form_proxy_user.read(cx).text().trim().to_string();
                let pw = self.form_proxy_pass.read(cx).text();
                if self.form_proxy_kind == FormProxyKind::HttpConnect && pu.contains(':') {
                    return Err(
                        "HTTP CONNECT 代理用户名不能包含冒号 ':'（RFC 7617 Basic 认证规范）"
                            .to_string(),
                    );
                }
                let username = (!pu.is_empty()).then_some(pu);
                let password = (!pw.is_empty()).then_some(pw);
                if self.form_proxy_kind == FormProxyKind::Socks5 {
                    ProxyConfig::Socks5 {
                        host: ph,
                        port: pp,
                        username,
                        password,
                    }
                } else {
                    ProxyConfig::HttpConnect {
                        host: ph,
                        port: pp,
                        username,
                        password,
                    }
                }
            }
        };

        let existing = self.hosts.iter().find(|h| h.id == id);
        let real_host_canon = crate::termius_import::canonicalize_endpoint_host(&real_host);
        let pinned_host_key_openssh = existing
            .and_then(|h| {
                if crate::termius_import::canonicalize_endpoint_host(&h.real_host)
                    == real_host_canon
                    && h.real_port == real_port
                {
                    h.pinned_host_key_openssh.clone()
                } else {
                    None
                }
            })
            .or_else(|| {
                self.form_verified_host_key
                    .as_ref()
                    .and_then(|(vh, vp, pk)| {
                        (crate::termius_import::canonicalize_endpoint_host(vh) == real_host_canon
                            && *vp == real_port)
                            .then(|| pk.clone())
                    })
            });
        let now = RelayHost::now_str();
        let host = RelayHost {
            id,
            codename,
            label: self.form_label.read(cx).text().trim().to_string(),
            group: RelayHost::normalize_group(&self.form_group.read(cx).text()),
            termius_host_id: existing.and_then(|h| h.termius_host_id.clone()),
            local_bind_host,
            local_port,
            agent_password,
            real_host,
            real_port,
            real_user,
            real_auth,
            proxy,
            agent_auth_mode: self.form_agent_auth_mode,
            dedicated_key_openssh_pem: existing.and_then(|h| h.dedicated_key_openssh_pem.clone()),
            pinned_host_key_openssh,
            created_at: existing
                .map(|h| h.created_at.clone())
                .unwrap_or_else(|| now.clone()),
            updated_at: now,
        };
        Ok((host, is_new))
    }

    fn build_live_credentials(host: &RelayHost, rt: &RelayRuntimeState) -> LiveCredentials {
        // 按当前 AgentAuthMode 严格仅填充启用模式的本地认证凭证（纵深防御）
        match host.agent_auth_mode {
            AgentAuthMode::EphemeralPassword => {
                let pwd = if !host.agent_password.trim().is_empty() {
                    Some(host.agent_password.clone())
                } else {
                    rt.current_temp_password.clone()
                };
                LiveCredentials {
                    mode: AgentAuthMode::EphemeralPassword,
                    temp_password: pwd,
                    dedicated_pubkey: None,
                }
            }
            AgentAuthMode::DedicatedKey => {
                let dedicated_pubkey = host
                    .dedicated_key_openssh_pem
                    .as_deref()
                    .and_then(|pem| PrivateKey::from_openssh(pem).ok())
                    .map(|k| k.public_key().clone());
                LiveCredentials {
                    mode: AgentAuthMode::DedicatedKey,
                    temp_password: None,
                    dedicated_pubkey,
                }
            }
        }
    }

    /// 异步非阻塞启动单条 SSH 中转监听，避免在 GPUI 主线程调用 `block_on` 造成界面卡顿（修复 [MED-02] 及固定端口重启竞态）
    fn spawn_start_relay_async(
        &mut self,
        host: RelayHost,
        live_creds: LiveCredentials,
        update_banner_on_ok: bool,
        cx: &mut Context<Self>,
    ) {
        let id = host.id;
        let instance_id = Uuid::new_v4();
        self.desired_relay_instance.insert(id, instance_id);
        let codename = host.codename.clone();
        let bind_host = host.local_bind_host.clone();
        let host_key_seed = self.storage.derive_local_host_key_seed(&id).ok();
        let tx = self.event_tx.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        global_tokio_runtime().spawn(async move {
            let res = start_host_relay_with_id_and_seed(
                host,
                live_creds,
                instance_id,
                host_key_seed,
                tx,
            )
            .await;
            let _ = done_tx.send(res);
        });

        cx.spawn(async move |weak_this, cx| {
            if let Ok(handle_res) = done_rx.await {
                let updated = weak_this.update(cx, |this, cx| {
                    // 若在异步启动期间用户已停止、删除或发起了更新一轮的重启，立即终止当前过期监听句柄
                    if this.desired_relay_instance.get(&id).copied() != Some(instance_id)
                        || !this.hosts.iter().any(|h| h.id == id)
                    {
                        if let Ok(stale_ctrl) = handle_res {
                            stale_ctrl.stop();
                        }
                        return;
                    }
                    match handle_res {
                        Ok(ctrl) => {
                            let port = ctrl.local_port;
                            if this.hosts.iter().any(|h| h.id == id && h.local_port != port)
                                && let Err(err) = this.commit_hosts_transaction(|disk_hosts| {
                                    let mut changed = false;
                                    if let Some(h) = disk_hosts.iter_mut().find(|h| h.id == id)
                                        && h.local_port != port
                                    {
                                        h.local_port = port;
                                        changed = true;
                                    }
                                    Ok((changed, ()))
                                })
                            {
                                this.push_toast(format!("保存监听端口更新失败: {}", err), true, cx);
                            }
                            if let Some(prev_ctrl) = this.controls.insert(id, ctrl) {
                                prev_ctrl.stop();
                            }
                            if let Some(rt) = this.runtimes.get_mut(&id) {
                                let prev_sessions = rt.status.active_sessions();
                                rt.status = RelayStatus::Running {
                                    local_port: port,
                                    active_sessions: prev_sessions,
                                };
                            }
                            this.save_ui_prefs();
                            if update_banner_on_ok {
                                this.push_toast(
                                    format!(
                                        "已启动代号 [{}] 本地监听 {}",
                                        codename,
                                        crate::models::format_host_port(&bind_host, port)
                                    ),
                                    false,
                                    cx,
                                );
                            }
                        }
                        Err(err) => {
                            this.desired_relay_instance.remove(&id);
                            if let Some(rt) = this.runtimes.get_mut(&id) {
                                rt.status = RelayStatus::Error(err.to_string());
                            }
                            this.save_ui_prefs();
                            this.push_toast(
                                format!("启动代号 [{}] 失败: {}", codename, err),
                                true,
                                cx,
                            );
                        }
                    }
                    cx.notify();
                });
                let _ = updated;
            }
        })
        .detach();
    }

    /// 异步测试上游真实 SSH 主机连通性、代理握手与身份认证（支持在主界面与新建/编辑弹窗中直接调用）
    fn spawn_test_upstream(&mut self, host: RelayHost, from_modal: bool, cx: &mut Context<Self>) {
        self.spawn_test_upstream_inner(host, from_modal, !from_modal, cx);
    }

    fn spawn_test_upstream_inner(
        &mut self,
        host: RelayHost,
        from_modal: bool,
        emit_start_toast: bool,
        cx: &mut Context<Self>,
    ) {
        let id = host.id;
        let codename = host.codename.clone();
        let target_real_host = host.real_host.clone();
        let target_real_port = host.real_port;
        self.testing_host_ids.insert(id);
        let modal_req_seq = if from_modal {
            self.form_session_seq = self.form_session_seq.wrapping_add(1);
            self.form_testing = true;
            self.form_error = None;
            self.form_test_ok = None;
            Some(self.form_session_seq)
        } else {
            None
        };
        if let Some(rt) = self.runtimes.get_mut(&id) {
            rt.push_log(
                &codename,
                "发起上游测试",
                format!(
                    "正在测试上游连接 (代理: {}, 认证: {})",
                    host.proxy.redacted_badge_text(),
                    host.real_auth.label()
                ),
                false,
            );
        }
        if emit_start_toast {
            self.push_toast(
                format!("正在测试代号 [{}] 的上游 SSH 连接与凭据...", codename),
                false,
                cx,
            );
        }
        cx.notify();

        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        global_tokio_runtime().spawn(async move {
            let res = test_upstream_connection(host).await;
            let _ = done_tx.send(res);
        });

        cx.spawn(async move |weak_this, cx| {
            if let Ok(test_res) = done_rx.await {
                let _ = weak_this.update(cx, |this, cx| {
                    this.testing_host_ids.remove(&id);
                    let modal_still_matches = modal_req_seq
                        .is_some_and(|seq| this.show_host_modal && this.form_session_seq == seq);
                    if modal_still_matches {
                        this.form_testing = false;
                    }
                    match test_res {
                        Ok((elapsed_ms, pinned_key)) => {
                            if let Some(pk) = pinned_key {
                                if modal_still_matches {
                                    this.form_verified_host_key = Some((
                                        target_real_host.clone(),
                                        target_real_port,
                                        pk.clone(),
                                    ));
                                }
                                let target_host_canon =
                                    crate::termius_import::canonicalize_endpoint_host(
                                        &target_real_host,
                                    );
                                if this.hosts.iter().any(|h| {
                                    h.id == id
                                        && crate::termius_import::canonicalize_endpoint_host(
                                            &h.real_host,
                                        ) == target_host_canon
                                        && h.real_port == target_real_port
                                        && h.pinned_host_key_openssh.as_deref()
                                            != Some(pk.as_str())
                                }) && let Err(err) = this.commit_hosts_transaction(|disk_hosts| {
                                    let mut changed = false;
                                    if let Some(h) = disk_hosts.iter_mut().find(|h| h.id == id)
                                        && crate::termius_import::canonicalize_endpoint_host(
                                            &h.real_host,
                                        ) == target_host_canon
                                        && h.real_port == target_real_port
                                        && h.pinned_host_key_openssh.as_deref()
                                            != Some(pk.as_str())
                                    {
                                        h.pinned_host_key_openssh = Some(pk);
                                        h.updated_at = RelayHost::now_str();
                                        changed = true;
                                    }
                                    Ok((changed, ()))
                                }) {
                                    this.push_toast(
                                        format!("保存 TOFU 主机指纹失败: {}", err),
                                        true,
                                        cx,
                                    );
                                }
                            }
                            let detail = format!("连接与认证通过 (耗时: {}ms)", elapsed_ms);
                            if let Some(rt) = this.runtimes.get_mut(&id) {
                                rt.push_log(&codename, "上游测试成功", detail.clone(), false);
                            }
                            if !from_modal {
                                this.push_toast(
                                    format!("代号 [{}] 上游测试成功 — {}", codename, detail),
                                    false,
                                    cx,
                                );
                            }
                            if modal_still_matches {
                                this.form_test_ok = Some(format!("上游测试成功：{}", detail));
                            }
                        }
                        Err(err) => {
                            let err_str = err.to_string();
                            if let Some(rt) = this.runtimes.get_mut(&id) {
                                rt.push_log(&codename, "上游测试失败", err_str.clone(), true);
                            }
                            if !from_modal {
                                this.push_toast(
                                    format!("代号 [{}] 上游测试失败 — {}", codename, err_str),
                                    true,
                                    cx,
                                );
                            }
                            if modal_still_matches {
                                this.form_error = Some(format!("上游测试失败 — {}", err_str));
                            }
                        }
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn group_matches_selection(host_group: &str, selected: &str) -> bool {
        let hg = host_group.trim();
        if selected.is_empty() {
            return hg.is_empty();
        }
        hg == selected
            || hg
                .strip_prefix(selected)
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// 校验当前选中的分组是否仍有至少一台主机匹配（兼容父分组前缀匹配），无匹配时自动复位为「全部主机」
    fn prune_stale_selected_group(&mut self) {
        if let Some(sel_g) = &self.selected_group
            && !self
                .hosts
                .iter()
                .any(|h| Self::group_matches_selection(&h.group, sel_g))
        {
            self.selected_group = None;
        }
    }

    /// 构建供左侧边栏展示的层级分组树（自动聚合父分组总计并支持按节点折叠/展开）
    pub(super) fn group_tree_nodes(&self) -> Vec<GroupTreeNode> {
        Self::build_group_tree_nodes(&self.hosts, &self.collapsed_sidebar_groups)
    }

    pub(crate) fn build_group_tree_nodes(
        hosts: &[RelayHost],
        collapsed: &HashSet<String>,
    ) -> Vec<GroupTreeNode> {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut children: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        let mut roots: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        for h in hosts {
            let g = h.group.trim();
            if g.is_empty() {
                continue;
            }
            let segs: Vec<&str> = g.split('/').filter(|s| !s.is_empty()).collect();
            if segs.is_empty() {
                continue;
            }
            let mut prefix = String::new();
            for (idx, seg) in segs.iter().enumerate() {
                let parent = prefix.clone();
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                *counts.entry(prefix.clone()).or_insert(0) += 1;
                if idx == 0 {
                    roots.insert(prefix.clone());
                } else {
                    children.entry(parent).or_default().insert(prefix.clone());
                }
            }
        }

        fn push_subtree(
            path: &str,
            depth: usize,
            counts: &std::collections::BTreeMap<String, usize>,
            children: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
            collapsed: &HashSet<String>,
            out: &mut Vec<GroupTreeNode>,
        ) {
            let child_set = children.get(path);
            let has_children = child_set.is_some_and(|s| !s.is_empty());
            let is_expanded = !collapsed.contains(path);
            let name = path.rsplit('/').next().unwrap_or(path).to_string();
            out.push(GroupTreeNode {
                full_path: path.to_string(),
                name,
                depth,
                total_count: counts.get(path).copied().unwrap_or(0),
                has_children,
                is_expanded,
            });
            if has_children
                && is_expanded
                && let Some(sub) = child_set
            {
                for child_path in sub {
                    push_subtree(child_path, depth + 1, counts, children, collapsed, out);
                }
            }
        }

        let mut out = Vec::new();
        for root in &roots {
            push_subtree(root, 0, &counts, &children, collapsed, &mut out);
        }
        out
    }

    pub(super) fn group_counts(&self) -> (Vec<(String, usize)>, usize) {
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut ungrouped = 0usize;
        for h in &self.hosts {
            let g = h.group.trim();
            if g.is_empty() {
                ungrouped += 1;
            } else {
                *counts.entry(g.to_string()).or_insert(0) += 1;
            }
        }
        (counts.into_iter().collect(), ungrouped)
    }

    pub(super) fn host_matches_filters(&self, h: &RelayHost, filter_lower: &str) -> bool {
        if let Some(sel_group) = &self.selected_group
            && !Self::group_matches_selection(&h.group, sel_group)
        {
            return false;
        }
        let text_match = filter_lower.is_empty()
            || h.codename.to_lowercase().contains(filter_lower)
            || h.label.to_lowercase().contains(filter_lower)
            || h.group.to_lowercase().contains(filter_lower);
        if !text_match {
            return false;
        }
        let is_running = self.runtimes.get(&h.id).is_some_and(|r| {
            r.status.is_running() || matches!(r.status, RelayStatus::Starting)
        });
        match self.host_filter_mode {
            HostFilterMode::All => true,
            HostFilterMode::Running => is_running,
            HostFilterMode::Stopped => !is_running,
        }
    }

    pub(super) fn filtered_host_ids(&self, cx: &App) -> Vec<Uuid> {
        let filter = self.search_input.read(cx).text().trim().to_lowercase();
        self.hosts
            .iter()
            .filter(|h| self.host_matches_filters(h, &filter))
            .map(|h| h.id)
            .collect()
    }

    pub(super) fn batch_selected_hosts(&self) -> Vec<RelayHost> {
        self.hosts
            .iter()
            .filter(|h| self.batch_selected_ids.contains(&h.id))
            .cloned()
            .collect()
    }

    pub(super) fn toggle_batch_mode(&mut self, cx: &mut Context<Self>) {
        self.batch_mode = !self.batch_mode;
        self.drag_drop_target = None;
        if self.batch_mode {
            let valid_ids: HashSet<Uuid> = self.hosts.iter().map(|h| h.id).collect();
            self.batch_selected_ids.retain(|id| valid_ids.contains(id));
        } else {
            self.batch_selected_ids.clear();
        }
        cx.notify();
    }

    pub(super) fn batch_test_selected(&mut self, cx: &mut Context<Self>) {
        let targets: Vec<RelayHost> = self
            .batch_selected_hosts()
            .into_iter()
            .filter(|h| !self.testing_host_ids.contains(&h.id))
            .collect();
        if targets.is_empty() {
            self.push_toast("没有可测试的新增选中主机（未勾选或已在测试中）", false, cx);
            cx.notify();
            return;
        }
        let count = targets.len();
        for host in targets {
            self.spawn_test_upstream_inner(host, false, false, cx);
        }
        self.push_toast(
            format!("正在并发测试所选 {} 台主机的上游 SSH 连通性与凭据...", count),
            false,
            cx,
        );
        cx.notify();
    }

    fn request_confirmation(&mut self, action: PendingAction, cx: &mut Context<Self>) {
        if !action.is_destructive() && !self.require_confirm_non_destructive {
            self.execute_confirmed_action(action, cx);
            return;
        }
        self.pending_confirm = Some(action);
        cx.notify();
    }

    fn modal_visible_focus_handles(&self, cx: &App) -> Vec<FocusHandle> {
        let mut handles = vec![
            self.form_codename.read(cx).focus_handle(cx),
            self.form_label.read(cx).focus_handle(cx),
            self.form_group.read(cx).focus_handle(cx),
            self.form_local_host.read(cx).focus_handle(cx),
            self.form_local_port.read(cx).focus_handle(cx),
            self.form_agent_password.read(cx).focus_handle(cx),
            self.form_real_host.read(cx).focus_handle(cx),
            self.form_real_port.read(cx).focus_handle(cx),
            self.form_real_user.read(cx).focus_handle(cx),
            self.form_real_secret.read(cx).focus_handle(cx),
        ];
        if self.form_real_auth_kind == FormRealAuthKind::PrivateKey {
            handles.push(self.form_real_passphrase.read(cx).focus_handle(cx));
            handles.push(self.form_real_fallback_password.read(cx).focus_handle(cx));
        }
        if self.form_proxy_kind != FormProxyKind::None {
            handles.push(self.form_proxy_host.read(cx).focus_handle(cx));
            handles.push(self.form_proxy_port.read(cx).focus_handle(cx));
            handles.push(self.form_proxy_user.read(cx).focus_handle(cx));
            handles.push(self.form_proxy_pass.read(cx).focus_handle(cx));
        }
        handles
    }

    fn step_host_modal_focus(&mut self, forward: bool, window: &mut Window, cx: &mut Context<Self>) {
        let handles = self.modal_visible_focus_handles(cx);
        if handles.is_empty() {
            return;
        }
        let next_idx = match handles.iter().position(|h| h.is_focused(window)) {
            Some(idx) if forward => (idx + 1) % handles.len(),
            Some(idx) => (idx + handles.len() - 1) % handles.len(),
            None if forward => 0,
            None => handles.len() - 1,
        };
        window.focus(&handles[next_idx]);
        cx.notify();
    }

    fn try_submit_host_modal(&mut self, cx: &mut Context<Self>) {
        match self.validate_and_build_host(cx) {
            Ok((host, is_new)) => {
                self.form_error = None;
                self.request_confirmation(
                    PendingAction::SaveHost {
                        host: Box::new(host),
                        is_new,
                    },
                    cx,
                );
            }
            Err(err_msg) => {
                self.form_error = Some(err_msg);
                cx.notify();
            }
        }
    }

    fn visible_display_host_ids(&self, cx: &App) -> Vec<Uuid> {
        let filter = self.search_input.read(cx).text().trim().to_lowercase();
        let filtered: Vec<&RelayHost> = self
            .hosts
            .iter()
            .filter(|h| self.host_matches_filters(h, &filter))
            .collect();
        if filtered.is_empty() {
            return Vec::new();
        }
        let mut named_sections: std::collections::BTreeMap<String, Vec<Uuid>> =
            std::collections::BTreeMap::new();
        let mut ungrouped: Vec<Uuid> = Vec::new();
        for h in &filtered {
            let g = h.group.trim();
            if g.is_empty() {
                ungrouped.push(h.id);
            } else {
                named_sections.entry(g.to_string()).or_default().push(h.id);
            }
        }
        let section_count = named_sections.len() + usize::from(!ungrouped.is_empty());
        let use_grouped = self.grouped_list_view && section_count > 1;
        if !use_grouped {
            return filtered.into_iter().map(|h| h.id).collect();
        }
        let search_active = !filter.is_empty();
        let mut ordered = Vec::with_capacity(filtered.len());
        for (group_key, ids) in named_sections {
            if search_active || !self.collapsed_list_groups.contains(&group_key) {
                ordered.extend(ids);
            }
        }
        if !ungrouped.is_empty() && (search_active || !self.collapsed_list_groups.contains("")) {
            ordered.extend(ungrouped);
        }
        ordered
    }

    fn select_adjacent_host(&mut self, forward: bool, cx: &mut Context<Self>) {
        if self.nav_section != NavSection::Hosts
            || self.show_host_modal
            || self.pending_confirm.is_some()
            || self.batch_mode
        {
            return;
        }
        let ids = self.visible_display_host_ids(cx);
        if ids.is_empty() {
            return;
        }
        let next_id = match self
            .selected_host_id
            .and_then(|sel| ids.iter().position(|id| *id == sel))
        {
            Some(idx) if forward => ids[(idx + 1) % ids.len()],
            Some(idx) => ids[(idx + ids.len() - 1) % ids.len()],
            None if forward => ids[0],
            None => ids[ids.len() - 1],
        };
        if self.selected_host_id != Some(next_id) {
            self.selected_host_id = Some(next_id);
            self.save_ui_prefs();
            cx.notify();
        }
    }

    fn on_confirm_modal_action(
        &mut self,
        _: &ConfirmModalAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(action) = self.pending_confirm.take() {
            self.execute_confirmed_action(action, cx);
        } else if self.show_host_modal {
            let in_pem_field = self.form_real_auth_kind == FormRealAuthKind::PrivateKey
                && self
                    .form_real_secret
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window);
            if !in_pem_field {
                self.try_submit_host_modal(cx);
            }
        }
    }

    fn on_submit_host_modal_action(
        &mut self,
        _: &SubmitHostModalAction,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_confirm.is_none() && self.show_host_modal {
            self.try_submit_host_modal(cx);
        }
    }

    fn on_focus_search_action(
        &mut self,
        _: &FocusSearchAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_confirm.is_some() || self.show_host_modal {
            return;
        }
        if self.nav_section != NavSection::Hosts {
            self.nav_section = NavSection::Hosts;
        }
        let fh = self.search_input.read(cx).focus_handle(cx);
        window.focus(&fh);
        cx.notify();
    }

    fn on_new_host_action(
        &mut self,
        _: &NewHostAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_confirm.is_some() || self.show_host_modal {
            return;
        }
        self.nav_section = NavSection::Hosts;
        self.batch_mode = false;
        self.batch_selected_ids.clear();
        self.reset_form_for_new_host(cx);
        self.show_host_modal = true;
        let fh = self.form_codename.read(cx).focus_handle(cx);
        window.focus(&fh);
        cx.notify();
    }

    fn on_cancel_modal_action(
        &mut self,
        _: &CancelModalAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_confirm.is_some() {
            self.pending_confirm = None;
            self.push_toast("已取消该操作", false, cx);
            cx.notify();
        } else if self.show_host_modal {
            self.close_host_modal(cx);
            cx.notify();
        } else if self.batch_mode {
            self.batch_mode = false;
            self.batch_selected_ids.clear();
            cx.notify();
        } else if !self.search_input.read(cx).text().is_empty() {
            self.search_input.update(cx, |f, cx| f.set_text("", cx));
            window.focus(&self.focus_handle);
            cx.notify();
        }
    }

    fn execute_confirmed_action(&mut self, action: PendingAction, cx: &mut Context<Self>) {
        match action {
            PendingAction::StartRelay { id, codename } => {
                self.desired_relay_instance.remove(&id);
                if let Some(existing_ctrl) = self.controls.remove(&id) {
                    existing_ctrl.stop();
                }
                let Some(host) = self.hosts.iter().find(|h| h.id == id).cloned() else {
                    return;
                };
                let rt = self.runtimes.entry(id).or_default();
                rt.current_temp_password = Some(host.agent_password.clone());
                rt.status = RelayStatus::Starting;
                let live_creds = Self::build_live_credentials(&host, rt);
                self.push_toast(format!("正在启动代号 [{}] 本地监听...", codename), false, cx);
                self.spawn_start_relay_async(host, live_creds, true, cx);
            }
            PendingAction::StopRelay {
                id,
                codename,
                local_port,
            } => {
                self.desired_relay_instance.remove(&id);
                if let Some(ctrl) = self.controls.remove(&id) {
                    ctrl.stop();
                }
                if let Some(rt) = self.runtimes.get_mut(&id) {
                    rt.status = RelayStatus::Stopped;
                }
                self.save_ui_prefs();
                self.push_toast(
                    format!(
                        "已停止代号 [{}] 在端口 {} 的中转服务（端口与密码保持不变）",
                        codename, local_port
                    ),
                    false,
                    cx,
                );
            }
            PendingAction::StopAllRelays { running_count } => {
                self.desired_relay_instance.clear();
                for (_, ctrl) in self.controls.drain() {
                    ctrl.stop();
                }
                for rt in self.runtimes.values_mut() {
                    if rt.status.is_running() || matches!(rt.status, RelayStatus::Starting) {
                        rt.status = RelayStatus::Stopped;
                    }
                }
                self.save_ui_prefs();
                self.push_toast(
                    format!("已停止全部 {} 条本地 SSH 中转服务", running_count),
                    false,
                    cx,
                );
            }
            PendingAction::SaveHost { mut host, is_new } => {
                let prev_snapshot = if !is_new {
                    self.hosts
                        .iter()
                        .find(|h| h.id == host.id)
                        .map(|h| (h.codename.clone(), h.local_bind_host.clone(), h.local_port))
                } else {
                    None
                };

                // 事务提交前仅在内存准备专用密钥，严禁提前覆写磁盘文件（修复 [MED-04]）
                let (key_path, pubkey) =
                    match self.storage.prepare_dedicated_agent_key_in_memory(&mut host, false) {
                        Ok(v) => v,
                        Err(err) => {
                            self.push_toast(format!("生成专用密钥失败: {}", err), true, cx);
                            cx.notify();
                            return;
                        }
                    };

                let id = host.id;
                let codename = host.codename.clone();
                let mut host_to_save = (*host).clone();
                if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                    Self::apply_save_host_in_transaction(disk_hosts, &mut host_to_save, is_new)?;
                    Ok((true, ()))
                }) {
                    self.push_toast(format!("加密保存仓库失败: {}", err), true, cx);
                    cx.notify();
                    return;
                }

                if let Err(err) = self.storage.sync_dedicated_key_file(&host_to_save) {
                    self.push_toast(format!("同步本地专用密钥文件失败: {}", err), true, cx);
                }
                if let Some((prev_name, _, _)) = &prev_snapshot
                    && prev_name != &host_to_save.codename
                {
                    self.storage
                        .remove_dedicated_key_file(&host_to_save.id, prev_name);
                }
                *host = host_to_save;

                let rt = self
                    .runtimes
                    .entry(id)
                    .or_insert_with(|| RelayRuntimeState {
                        status: RelayStatus::Stopped,
                        current_temp_password: Some(host.agent_password.clone()),
                        dedicated_key_path: None,
                        dedicated_pubkey_openssh: None,
                        total_connections: 0,
                        logs: Vec::new(),
                    });
                rt.rotate_or_clear_temp_password(Some(host.agent_password.clone()));
                rt.dedicated_key_path = Some(key_path.to_string_lossy().to_string());
                rt.dedicated_pubkey_openssh = Some(pubkey);
                rt.push_log(
                    &codename,
                    if is_new {
                        "新建主机"
                    } else {
                        "更新主机"
                    },
                    format!(
                        "本机监听: {} | 代理: {} | Agent 认证: {}",
                        crate::models::format_host_port(&host.local_bind_host, host.local_port),
                        host.proxy.redacted_badge_text(),
                        host.agent_auth_mode.label()
                    ),
                    false,
                );

                let bind_changed = prev_snapshot
                    .as_ref()
                    .is_some_and(|(_, old_bind, old_port)| {
                        old_bind != &host.local_bind_host || *old_port != host.local_port
                    });
                let was_active =
                    self.controls.contains_key(&id) || self.desired_relay_instance.contains_key(&id);
                if bind_changed && was_active {
                    self.desired_relay_instance.remove(&id);
                    if let Some(old_ctrl) = self.controls.remove(&id) {
                        old_ctrl.stop();
                    }
                    let live_creds = Self::build_live_credentials(&host, rt);
                    rt.status = RelayStatus::Starting;
                    self.spawn_start_relay_async((*host).clone(), live_creds, false, cx);
                } else if let Some(ctrl) = self.controls.get(&id) {
                    let creds = Self::build_live_credentials(&host, rt);
                    ctrl.update_host((*host).clone());
                    ctrl.update_credentials(creds);
                }

                self.selected_host_id = Some(id);
                self.close_host_modal(cx);
                self.save_ui_prefs();
                self.push_toast(
                    format!("代号 [{}] 已通过 AES-256-GCM 加密写入本机仓库", codename),
                    false,
                    cx,
                );
            }
            PendingAction::DeleteHost { id, codename } => {
                if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                    let before = disk_hosts.len();
                    disk_hosts.retain(|h| h.id != id);
                    Ok((disk_hosts.len() != before, ()))
                }) {
                    self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    cx.notify();
                    return;
                }
                self.desired_relay_instance.remove(&id);
                if let Some(ctrl) = self.controls.remove(&id) {
                    ctrl.stop();
                }
                self.storage.remove_dedicated_key_file(&id, &codename);
                self.runtimes.remove(&id);
                self.batch_selected_ids.remove(&id);
                if self.selected_host_id == Some(id) {
                    self.selected_host_id = self.hosts.first().map(|h| h.id);
                }
                self.prune_stale_selected_group();
                self.save_ui_prefs();
                self.push_toast(format!("已删除代号 [{}] 及其专用密钥", codename), false, cx);
            }
            PendingAction::RotateCredentials { id, codename, mode } => {
                let Some(host_snapshot) = self.hosts.iter().find(|h| h.id == id).cloned() else {
                    return;
                };
                match mode {
                    AgentAuthMode::EphemeralPassword => {
                        let new_pwd = RelayHost::generate_ephemeral_password();
                        let now = RelayHost::now_str();
                        if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                            if let Some(h) = disk_hosts.iter_mut().find(|h| h.id == id) {
                                h.agent_password = new_pwd.clone();
                                h.updated_at = now;
                                Ok((true, ()))
                            } else {
                                Ok((false, ()))
                            }
                        }) {
                            self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                            cx.notify();
                            return;
                        }
                        if let Some(rt) = self.runtimes.get_mut(&id) {
                            rt.rotate_or_clear_temp_password(Some(new_pwd));
                            rt.push_log(
                                &codename,
                                "重置本地密码",
                                "已生成新 24 位本地固定密码，旧密码已失效",
                                false,
                            );
                        }
                    }
                    AgentAuthMode::DedicatedKey => {
                        let mut temp_host = host_snapshot;
                        match self
                            .storage
                            .prepare_dedicated_agent_key_in_memory(&mut temp_host, true)
                        {
                            Ok((key_path, pubkey)) => {
                                let new_pem = temp_host.dedicated_key_openssh_pem.clone();
                                let now = RelayHost::now_str();
                                if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                                    if let Some(h) = disk_hosts.iter_mut().find(|h| h.id == id) {
                                        h.dedicated_key_openssh_pem = new_pem;
                                        h.updated_at = now;
                                        Ok((true, ()))
                                    } else {
                                        Ok((false, ()))
                                    }
                                }) {
                                    self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                                    cx.notify();
                                    return;
                                }
                                // 仅在 vault.enc 事务提交成功后才覆写磁盘 .key 文件，避免失败回滚时磁盘与仓库失步（修复 [MED-04]）
                                if let Err(err) = self.storage.sync_dedicated_key_file(&temp_host) {
                                    self.push_toast(
                                        format!("同步新专用密钥文件失败: {}", err),
                                        true,
                                        cx,
                                    );
                                }
                                if let Some(rt) = self.runtimes.get_mut(&id) {
                                    rt.dedicated_key_path =
                                        Some(key_path.to_string_lossy().to_string());
                                    rt.dedicated_pubkey_openssh = Some(pubkey);
                                    rt.push_log(
                                        &codename,
                                        "重置专用密钥",
                                        "已重新生成本机 Ed25519 密钥对",
                                        false,
                                    );
                                }
                            }
                            Err(err) => {
                                self.push_toast(format!("重置专用密钥失败: {}", err), true, cx);
                                cx.notify();
                                return;
                            }
                        }
                    }
                }
                if let (Some(host), Some(ctrl), Some(rt)) = (
                    self.hosts.iter().find(|h| h.id == id),
                    self.controls.get(&id),
                    self.runtimes.get(&id),
                ) {
                    ctrl.update_credentials(Self::build_live_credentials(host, rt));
                }
                self.push_toast(
                    format!(
                        "代号 [{}] 的「{}」已完成重置并实时生效",
                        codename,
                        mode.label()
                    ),
                    false,
                    cx,
                );
            }
            PendingAction::ToggleAgentAuthMode {
                id,
                codename,
                target_mode,
            } => {
                let now = RelayHost::now_str();
                if let Err(err) = self.commit_hosts_transaction(|disk_hosts| {
                    if let Some(host) = disk_hosts.iter_mut().find(|h| h.id == id) {
                        host.agent_auth_mode = target_mode;
                        host.updated_at = now;
                        Ok((true, ()))
                    } else {
                        Ok((false, ()))
                    }
                }) {
                    self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    cx.notify();
                    return;
                }
                if let (Some(host), Some(rt)) = (
                    self.hosts.iter().find(|h| h.id == id),
                    self.runtimes.get_mut(&id),
                ) {
                    rt.push_log(
                        &codename,
                        "切换认证模式",
                        format!("当前对 Agent 暴露模式: {}", target_mode.label()),
                        false,
                    );
                    if let Some(ctrl) = self.controls.get(&id) {
                        ctrl.update_credentials(Self::build_live_credentials(host, rt));
                    }
                }
                self.push_toast(
                    format!("代号 [{}] 已切换为「{}」", codename, target_mode.label()),
                    false,
                    cx,
                );
            }
            PendingAction::CopyAgentConfig {
                id,
                codename,
                format,
            } => {
                let Some(host) = self.hosts.iter().find(|h| h.id == id) else {
                    return;
                };
                let Some(rt) = self.runtimes.get_mut(&id) else {
                    return;
                };
                match render_agent_snippet(host, rt, format) {
                    Ok(snippet) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(snippet));
                        rt.push_log(
                            &codename,
                            "复制 Agent 配置",
                            format!("已复制「{}」到剪贴板（零真实地址泄露）", format.label()),
                            false,
                        );
                        self.push_toast(
                            format!(
                                "已复制代号 [{}] 的「{}」到剪贴板，可直接粘贴发给 Agent",
                                codename,
                                format.label()
                            ),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(err.to_string(), true, cx);
                    }
                }
            }
            PendingAction::CopyMcpConfig => {
                let all_cfg = render_mcp_config(McpConfigFormat::All, None);
                cx.write_to_clipboard(ClipboardItem::new_string(all_cfg));
                self.push_toast(
                    "已复制零端口 stdio MCP 全部客户端指引（Antigravity / Claude Code / Codex）",
                    false,
                    cx,
                );
            }
            PendingAction::ClearAllTofuKeys { pinned_count } => {
                let now = RelayHost::now_str();
                match self.commit_hosts_transaction(|disk_hosts| {
                    let mut cleared_ids = Vec::new();
                    for host in disk_hosts.iter_mut() {
                        if host.pinned_host_key_openssh.take().is_some() {
                            host.updated_at = now.clone();
                            cleared_ids.push((host.id, host.codename.clone()));
                        }
                    }
                    Ok((!cleared_ids.is_empty(), cleared_ids))
                }) {
                    Ok(cleared_ids) => {
                        let cleared_total = cleared_ids.len().max(pinned_count);
                        for (hid, cname) in cleared_ids {
                            if let Some(host) = self.hosts.iter().find(|h| h.id == hid)
                                && let Some(ctrl) = self.controls.get(&hid)
                            {
                                ctrl.update_host(host.clone());
                            }
                            if let Some(rt) = self.runtimes.get_mut(&hid) {
                                rt.push_log(
                                    &cname,
                                    "重置 TOFU 指纹",
                                    "已清除已绑定的远端主机公钥，下次连接将重新执行 TOFU 绑定",
                                    false,
                                );
                            }
                        }
                        self.push_toast(
                            format!("已清除全部 {} 台主机的 TOFU 主机公钥指纹", cleared_total),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::BatchStartRelays { ids, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let target_hosts: Vec<RelayHost> = self
                    .hosts
                    .iter()
                    .filter(|h| id_set.contains(&h.id))
                    .cloned()
                    .collect();
                let mut started = 0usize;
                let mut skipped = 0usize;
                for host in target_hosts {
                    let is_active = self.controls.contains_key(&host.id)
                        || self.desired_relay_instance.contains_key(&host.id)
                        || self.runtimes.get(&host.id).is_some_and(|r| {
                            r.status.is_running() || matches!(r.status, RelayStatus::Starting)
                        });
                    if is_active {
                        skipped += 1;
                        continue;
                    }
                    let rt = self.runtimes.entry(host.id).or_default();
                    rt.current_temp_password = Some(host.agent_password.clone());
                    rt.status = RelayStatus::Starting;
                    let live_creds = Self::build_live_credentials(&host, rt);
                    self.spawn_start_relay_async(host, live_creds, false, cx);
                    started += 1;
                }
                if started == 0 {
                    self.push_toast("所选主机均已处于运行或启动中状态", false, cx);
                } else if skipped > 0 {
                    self.push_toast(
                        format!("正在批量启动 {} 台主机中转（跳过 {} 台运行中）", started, skipped),
                        false,
                        cx,
                    );
                } else {
                    self.push_toast(format!("正在批量启动 {} 台主机中转...", started), false, cx);
                }
            }
            PendingAction::BatchStopRelays { ids, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let mut stopped = 0usize;
                for id in &id_set {
                    let had_desired = self.desired_relay_instance.remove(id).is_some();
                    let had_ctrl = if let Some(ctrl) = self.controls.remove(id) {
                        ctrl.stop();
                        true
                    } else {
                        false
                    };
                    let mut was_active = had_desired || had_ctrl;
                    if let Some(rt) = self.runtimes.get_mut(id)
                        && (rt.status.is_running()
                            || matches!(rt.status, RelayStatus::Starting)
                            || was_active)
                    {
                        rt.status = RelayStatus::Stopped;
                        was_active = true;
                    }
                    if was_active {
                        stopped += 1;
                    }
                }
                self.save_ui_prefs();
                self.push_toast(
                    format!("已批量停止 {} 台本地 SSH 中转服务", stopped),
                    false,
                    cx,
                );
            }
            PendingAction::BatchDeleteHosts { ids, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                match self.commit_hosts_transaction(|disk_hosts| {
                    let removed: Vec<(Uuid, String)> = disk_hosts
                        .iter()
                        .filter(|h| id_set.contains(&h.id))
                        .map(|h| (h.id, h.codename.clone()))
                        .collect();
                    disk_hosts.retain(|h| !id_set.contains(&h.id));
                    Ok((!removed.is_empty(), removed))
                }) {
                    Ok(removed_entries) => {
                        for (id, codename) in &removed_entries {
                            self.desired_relay_instance.remove(id);
                            if let Some(ctrl) = self.controls.remove(id) {
                                ctrl.stop();
                            }
                            self.storage.remove_dedicated_key_file(id, codename);
                            self.runtimes.remove(id);
                            self.batch_selected_ids.remove(id);
                        }
                        if self
                            .selected_host_id
                            .is_some_and(|sid| id_set.contains(&sid))
                        {
                            self.selected_host_id = self.hosts.first().map(|h| h.id);
                        }
                        if self.hosts.is_empty() {
                            self.batch_mode = false;
                        }
                        self.prune_stale_selected_group();
                        self.save_ui_prefs();
                        self.push_toast(
                            format!("已批量删除 {} 台主机及其专用密钥", removed_entries.len()),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::BatchSetAuthMode {
                ids, target_mode, ..
            } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let now = RelayHost::now_str();
                let storage_ref = self.storage.clone();
                match self.commit_hosts_transaction(|disk_hosts| {
                    type BatchAuthUpdate = (Uuid, String, Option<(String, String)>);
                    let mut updates: Vec<BatchAuthUpdate> = Vec::new();
                    for host in disk_hosts.iter_mut() {
                        if !id_set.contains(&host.id) {
                            continue;
                        }
                        host.agent_auth_mode = target_mode;
                        host.updated_at = now.clone();
                        let key_info = if target_mode == AgentAuthMode::DedicatedKey {
                            storage_ref
                                .prepare_dedicated_agent_key_in_memory(host, false)
                                .ok()
                                .map(|(kp, pk)| (kp.to_string_lossy().to_string(), pk))
                        } else {
                            None
                        };
                        updates.push((host.id, host.codename.clone(), key_info));
                    }
                    Ok((!updates.is_empty(), updates))
                }) {
                    Ok(updates) => {
                        let updated_count = updates.len();
                        for (hid, cname, key_info) in updates {
                            if target_mode == AgentAuthMode::DedicatedKey
                                && let Some(host) = self.hosts.iter().find(|h| h.id == hid)
                            {
                                let _ = self.storage.sync_dedicated_key_file(host);
                            }
                            if let Some(rt) = self.runtimes.get_mut(&hid) {
                                if let Some((kp, pk)) = key_info {
                                    rt.dedicated_key_path = Some(kp);
                                    rt.dedicated_pubkey_openssh = Some(pk);
                                }
                                rt.push_log(
                                    &cname,
                                    "批量切换认证模式",
                                    format!("当前对 Agent 暴露模式: {}", target_mode.label()),
                                    false,
                                );
                                if let (Some(host), Some(ctrl)) = (
                                    self.hosts.iter().find(|h| h.id == hid),
                                    self.controls.get(&hid),
                                ) {
                                    ctrl.update_credentials(Self::build_live_credentials(host, rt));
                                }
                            }
                        }
                        self.push_toast(
                            format!(
                                "已将 {} 台主机的认证模式统一切换为「{}」",
                                updated_count,
                                target_mode.label()
                            ),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::BatchRotatePasswords { ids, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let now = RelayHost::now_str();
                match self.commit_hosts_transaction(|disk_hosts| {
                    let mut rotated: Vec<(Uuid, String, String)> = Vec::new();
                    for host in disk_hosts.iter_mut() {
                        if !id_set.contains(&host.id) {
                            continue;
                        }
                        let new_pwd = RelayHost::generate_ephemeral_password();
                        host.agent_password = new_pwd.clone();
                        host.updated_at = now.clone();
                        rotated.push((host.id, host.codename.clone(), new_pwd));
                    }
                    Ok((!rotated.is_empty(), rotated))
                }) {
                    Ok(rotated) => {
                        let rotated_count = rotated.len();
                        for (hid, cname, new_pwd) in rotated {
                            if let Some(rt) = self.runtimes.get_mut(&hid) {
                                rt.rotate_or_clear_temp_password(Some(new_pwd));
                                rt.push_log(
                                    &cname,
                                    "批量重置本地密码",
                                    "已重新生成 24 位本地固定密码并实时生效",
                                    false,
                                );
                                if let (Some(host), Some(ctrl)) = (
                                    self.hosts.iter().find(|h| h.id == hid),
                                    self.controls.get(&hid),
                                ) {
                                    ctrl.update_credentials(Self::build_live_credentials(host, rt));
                                }
                            }
                        }
                        self.push_toast(
                            format!("已为 {} 台主机批量重置 24 位本地固定密码", rotated_count),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::BatchClearTofuKeys { ids, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let now = RelayHost::now_str();
                match self.commit_hosts_transaction(|disk_hosts| {
                    let mut cleared: Vec<(Uuid, String)> = Vec::new();
                    for host in disk_hosts.iter_mut() {
                        if !id_set.contains(&host.id) {
                            continue;
                        }
                        if host.pinned_host_key_openssh.take().is_some() {
                            host.updated_at = now.clone();
                            cleared.push((host.id, host.codename.clone()));
                        }
                    }
                    Ok((!cleared.is_empty(), cleared))
                }) {
                    Ok(cleared) => {
                        let cleared_count = cleared.len();
                        for (hid, cname) in cleared {
                            if let (Some(host), Some(ctrl)) = (
                                self.hosts.iter().find(|h| h.id == hid),
                                self.controls.get(&hid),
                            ) {
                                ctrl.update_host(host.clone());
                            }
                            if let Some(rt) = self.runtimes.get_mut(&hid) {
                                rt.push_log(
                                    &cname,
                                    "批量重置 TOFU 指纹",
                                    "已清除已绑定的远端主机公钥，下次连接将重新执行 TOFU 绑定",
                                    false,
                                );
                            }
                        }
                        self.push_toast(
                            format!("已批量清除 {} 台主机的 TOFU 主机公钥指纹", cleared_count),
                            false,
                            cx,
                        );
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::BatchSetGroup { ids, group, .. } => {
                let id_set: HashSet<Uuid> = ids.into_iter().collect();
                let normalized = RelayHost::normalize_group(&group);
                let now = RelayHost::now_str();
                match self.commit_hosts_transaction(|disk_hosts| {
                    let mut updated: Vec<(Uuid, String)> = Vec::new();
                    for host in disk_hosts.iter_mut() {
                        if !id_set.contains(&host.id) {
                            continue;
                        }
                        host.group = normalized.clone();
                        host.updated_at = now.clone();
                        updated.push((host.id, host.codename.clone()));
                    }
                    Ok((!updated.is_empty(), updated))
                }) {
                    Ok(updated) => {
                        let updated_count = updated.len();
                        for (hid, cname) in updated {
                            if let (Some(host), Some(ctrl)) = (
                                self.hosts.iter().find(|h| h.id == hid),
                                self.controls.get(&hid),
                            ) {
                                ctrl.update_host(host.clone());
                            }
                            if let Some(rt) = self.runtimes.get_mut(&hid) {
                                let target_desc = if normalized.is_empty() {
                                    "未分组".to_string()
                                } else {
                                    normalized.clone()
                                };
                                rt.push_log(
                                    &cname,
                                    "批量设置分组",
                                    format!("已移动到分组: {}", target_desc),
                                    false,
                                );
                            }
                        }
                        self.prune_stale_selected_group();
                        if normalized.is_empty() {
                            self.push_toast(
                                format!("已清除 {} 台主机的分组（移入未分组）", updated_count),
                                false,
                                cx,
                            );
                        } else {
                            self.push_toast(
                                format!(
                                    "已将 {} 台主机批量移入分组「{}」",
                                    updated_count, normalized
                                ),
                                false,
                                cx,
                            );
                        }
                    }
                    Err(err) => {
                        self.push_toast(format!("保存仓库失败: {}", err), true, cx);
                    }
                }
            }
            PendingAction::ClearAuditLogs { .. } => {
                for rt in self.runtimes.values_mut() {
                    rt.logs.clear();
                }
                self.mcp_audit_logs.clear();
                self.mcp_audit_cleared_offset = self.mcp_audit_read_offset;
                self.push_toast("已清空审计日志视图", false, cx);
            }
        }
        cx.notify();
    }

    fn sync_hosts_after_external_import(&mut self) {
        if let Ok(reloaded) = self.storage.load_hosts() {
            let existing_ids: HashSet<Uuid> = self.hosts.iter().map(|h| h.id).collect();
            let first_new_id = reloaded
                .iter()
                .find(|h| !existing_ids.contains(&h.id))
                .map(|h| h.id);
            self.vault_load_error = None;
            self.reconcile_hosts_from_disk(reloaded);
            if let Some(new_id) = first_new_id {
                self.selected_host_id = Some(new_id);
            }
            self.save_ui_prefs();
        }
    }

    pub(super) fn spawn_import_termius_local(
        &mut self,
        data_dir: Option<std::path::PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if self.importing_termius {
            self.push_toast("正在执行 Termius 导入，请稍候...", false, cx);
            cx.notify();
            return;
        }
        self.importing_termius = true;
        self.push_toast(
            if cfg!(target_os = "macos") {
                "正在离线读取 Termius 本地库（如弹出钥匙串授权请点击「允许」）..."
            } else {
                "正在离线读取并解密 Termius 本地库..."
            },
            false,
            cx,
        );
        cx.notify();

        let storage = self.storage.clone();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let res = crate::termius_import::import_termius_local(
                data_dir.as_deref(),
                None,
                &storage,
                false,
            );
            let _ = done_tx.send(res);
        });

        cx.spawn(async move |weak_this, cx| {
            let import_res = done_rx.await;
            let _ = weak_this.update(cx, |this, cx| {
                this.importing_termius = false;
                match import_res {
                    Ok(Ok(report)) => {
                        this.sync_hosts_after_external_import();
                        let changed = !report.imported.is_empty()
                            || !report.updated.is_empty()
                            || report.deduped_removed > 0
                            || report.pruned_removed > 0;
                        if changed {
                            this.nav_section = NavSection::Hosts;
                            this.batch_mode = false;
                        }
                        this.push_toast(
                            format!(
                                "Termius 同步完成（共 {} 台）：新增 {} · 覆盖更新 {} · 去重清理 {} · 删除同步 {}（解密 {} 字段，跳过 {} 项）",
                                report.deduped_hosts,
                                report.imported.len(),
                                report.updated.len(),
                                report.deduped_removed,
                                report.pruned_removed,
                                report.decrypted_fields,
                                report.skipped.len()
                            ),
                            false,
                            cx,
                        );
                    }
                    Ok(Err(err)) => {
                        this.push_toast(format!("Termius 导入失败: {}", err), true, cx);
                    }
                    Err(_) => {
                        this.push_toast("Termius 离线导入后台任务意外中断", true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn spawn_import_termius_dir_dialog(&mut self, cx: &mut Context<Self>) {
        if self.importing_termius {
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("选择 Termius 数据目录或离线备份目录".into()),
        });
        cx.spawn(async move |weak_this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let _ = weak_this.update(cx, |this, cx| {
                this.spawn_import_termius_local(Some(path), cx);
            });
        })
        .detach();
    }

    fn spawn_import_ssh_config_dialog(&mut self, cx: &mut Context<Self>) {
        if self.importing_ssh_config {
            self.push_toast("正在执行 ssh_config 导入，请稍候...", false, cx);
            cx.notify();
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 OpenSSH / Termius ssh_config 文件".into()),
        });
        cx.spawn(async move |weak_this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let storage_opt = weak_this
                .update(cx, |this, cx| {
                    if this.importing_ssh_config {
                        return None;
                    }
                    this.importing_ssh_config = true;
                    this.push_toast("正在后台解析并导入 ssh_config...", false, cx);
                    cx.notify();
                    Some(this.storage.clone())
                })
                .ok()
                .flatten();
            let Some(storage) = storage_opt else {
                return;
            };

            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let res = import_ssh_config_file(&path, &storage, false);
                let _ = done_tx.send(res);
            });

            let import_res = done_rx.await;
            let _ = weak_this.update(cx, |this, cx| {
                this.importing_ssh_config = false;
                match import_res {
                    Ok(Ok(report)) => {
                        this.sync_hosts_after_external_import();
                        if report.imported.is_empty() {
                            this.push_toast(
                                format!(
                                    "未导入新主机（跳过 {} 项，提示 {} 条）",
                                    report.skipped.len(),
                                    report.warnings.len()
                                ),
                                true,
                                cx,
                            );
                        } else {
                            this.push_toast(
                                format!(
                                    "已从 ssh_config 导入 {} 台主机（跳过 {} 项，提示 {} 条）",
                                    report.imported.len(),
                                    report.skipped.len(),
                                    report.warnings.len()
                                ),
                                false,
                                cx,
                            );
                        }
                    }
                    Ok(Err(err)) => {
                        this.push_toast(format!("导入 ssh_config 失败: {}", err), true, cx);
                    }
                    Err(_) => {
                        this.push_toast("导入 ssh_config 后台任务意外中断", true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn spawn_check_for_updates(&mut self, cx: &mut Context<Self>) {
        if self.update_state.is_checking() {
            return;
        }
        self.update_state = crate::updater::UpdateCheckState::Checking;
        cx.notify();

        let current_ver = env!("CARGO_PKG_VERSION").to_string();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        global_tokio_runtime().spawn(async move {
            let res = crate::updater::check_for_updates(&current_ver).await;
            let _ = done_tx.send(res);
        });

        cx.spawn(async move |weak_this, cx| {
            let check_res = done_rx.await;
            let checked_at = crate::updater::now_hms();
            let current = env!("CARGO_PKG_VERSION").to_string();
            let _ = weak_this.update(cx, |this, cx| {
                match check_res {
                    Ok(Ok(crate::updater::UpdateCheckOutcome::UpToDate(latest))) => {
                        let tag = latest.tag_name.clone();
                        this.update_state = crate::updater::UpdateCheckState::UpToDate {
                            current: current.clone(),
                            latest,
                            checked_at,
                        };
                        this.push_toast(
                            format!("当前已是最新版本 v{}（远端最新 {}）", current, tag),
                            false,
                            cx,
                        );
                    }
                    Ok(Ok(crate::updater::UpdateCheckOutcome::UpdateAvailable(latest))) => {
                        let tag = latest.tag_name.clone();
                        this.update_state = crate::updater::UpdateCheckState::UpdateAvailable {
                            current: current.clone(),
                            latest,
                            checked_at,
                        };
                        this.push_toast(
                            format!("发现新版本 {}（当前 v{}）", tag, current),
                            false,
                            cx,
                        );
                    }
                    Ok(Err(err)) => {
                        let msg = err.to_string();
                        this.update_state = crate::updater::UpdateCheckState::Error {
                            message: msg.clone(),
                            checked_at,
                        };
                        this.push_toast(format!("检查更新失败: {}", msg), true, cx);
                    }
                    Err(_) => {
                        let msg = "检查更新后台任务意外中断".to_string();
                        this.update_state = crate::updater::UpdateCheckState::Error {
                            message: msg.clone(),
                            checked_at,
                        };
                        this.push_toast(msg, true, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn render_floating_toast(
        &self,
        banner_msg: String,
        banner_is_err: bool,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let dot_color = if banner_is_err {
            theme.danger
        } else {
            theme.success
        };
        let card_bg = if banner_is_err {
            if theme.is_dark {
                gpui::Hsla::from(rgb(0x2a1215))
            } else {
                gpui::Hsla::from(rgb(0xfef2f2))
            }
        } else {
            gpui::Hsla::from(theme.bg_elevated)
        };

        div()
            .absolute()
            .top(px(64.))
            .left_0()
            .right_0()
            .px(px(28.))
            .flex()
            .justify_center()
            .child(
                div()
                    .id("floating-toast-card")
                    .occlude()
                    .max_w(px(620.))
                    .px_3p5()
                    .py_2p5()
                    .rounded(px(9.))
                    .bg(card_bg)
                    .border_1()
                    .border_color(if banner_is_err {
                        theme.danger
                    } else {
                        theme.border_focus
                    })
                    .shadow_lg()
                    .flex()
                    .items_start()
                    .gap_2p5()
                    .child(
                        div()
                            .mt(px(5.))
                            .size(px(7.))
                            .flex_shrink_0()
                            .rounded(px(3.5))
                            .bg(dot_color),
                    )
                    .child(
                        div()
                            .max_w(px(540.))
                            .min_w_0()
                            .whitespace_normal()
                            .line_clamp(3)
                            .text_size(px(12.5))
                            .text_color(if banner_is_err {
                                theme.danger_hover
                            } else {
                                theme.text_primary
                            })
                            .child(banner_msg),
                    )
                    .child(
                        div()
                            .id("toast-close-btn")
                            .flex_shrink_0()
                            .size(px(18.))
                            .rounded(px(4.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .text_size(px(12.))
                            .text_color(theme.text_muted)
                            .hover(move |s| s.bg(theme.bg_subtle).text_color(theme.text_primary))
                            .child("×")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.dismiss_toast();
                                cx.notify();
                            })),
                    ),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_host_list_card(
        &self,
        host: RelayHost,
        vis_target: usize,
        section_visible_ids: &[Uuid],
        can_reorder: bool,
        show_group_badge: bool,
        batch_mode: bool,
        has_active_drag: bool,
        current_drop_target: Option<HostDropTarget>,
        accent_fg: gpui::Rgba,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> gpui::AnyElement {
        let id = host.id;
        let codename = host.codename.clone();
        let vis_ids_move = section_visible_ids.to_vec();
        let vis_ids_drop = section_visible_ids.to_vec();
        let is_checked = self.batch_selected_ids.contains(&id);
        let is_selected = if batch_mode {
            is_checked
        } else {
            self.selected_host_id == Some(id)
        };
        let rt = self.runtimes.get(&id).cloned().unwrap_or_default();
        let is_running = rt.status.is_running();
        let is_starting = matches!(rt.status, RelayStatus::Starting);
        let is_error = matches!(rt.status, RelayStatus::Error(_));
        let active_port = rt.status.local_port().unwrap_or(host.local_port);
        let bind_host = if host.local_bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            host.local_bind_host.trim()
        };
        let endpoint_str = crate::models::format_host_port(bind_host, active_port);

        let selected_bg = if theme.is_dark {
            hsla(0.48, 0.78, 0.42, 0.24)
        } else {
            hsla(0.48, 0.85, 0.34, 0.15)
        };
        let selected_hover_bg = if theme.is_dark {
            hsla(0.48, 0.78, 0.45, 0.28)
        } else {
            hsla(0.48, 0.85, 0.34, 0.19)
        };
        let accent_edge = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };

        let drop_before = current_drop_target.is_some_and(|t| t.target_id == id && !t.place_after);
        let drop_after = current_drop_target.is_some_and(|t| t.target_id == id && t.place_after);

        let row_key = SharedString::from(format!("host-row-{}", id));
        let copy_key = SharedString::from(format!("row-copy-code-{}", id));
        let test_key = SharedString::from(format!("row-test-{}", id));
        let toggle_key = SharedString::from(format!("row-toggle-{}", id));

        let row_base = div()
            .id(row_key)
            .w_full()
            .relative()
            .px_3()
            .py_2p5()
            .rounded(px(8.))
            .border_1();
        let row_styled = if is_selected {
            row_base
                .bg(selected_bg)
                .border_color(accent_edge)
                .hover(move |s| s.bg(selected_hover_bg))
        } else {
            row_base
                .bg(theme.bg_elevated)
                .border_color(theme.border)
                .hover(move |s| s.bg(theme.bg_subtle))
        };

        let drag_payload = DraggedHost {
            id,
            codename: codename.clone(),
            endpoint: endpoint_str.clone(),
            is_running,
            is_dark: self.is_dark,
        };

        row_styled
            .cursor_pointer()
            .when(can_reorder, |el| {
                el.on_drag(drag_payload, |dragged, _offset, _window, cx| {
                    cx.new(|_| DraggedHostPreview(dragged.clone()))
                })
                .on_drag_move::<DraggedHost>(cx.listener(
                    move |this, ev: &DragMoveEvent<DraggedHost>, _window, cx| {
                        if !ev.bounds.contains(&ev.event.position) {
                            return;
                        }
                        let dragged_id = ev.drag(cx).id;
                        let vis_from = vis_ids_move.iter().position(|&x| x == dragged_id);
                        let next = if dragged_id == id || vis_from.is_none() {
                            None
                        } else {
                            let mut place_after = ev.event.position.y >= ev.bounds.center().y;
                            if let Some(vf) = vis_from {
                                if vf + 1 == vis_target && !place_after {
                                    place_after = true;
                                } else if vis_target + 1 == vf && place_after {
                                    place_after = false;
                                }
                            }
                            Some(HostDropTarget {
                                target_id: id,
                                place_after,
                            })
                        };
                        if this.drag_drop_target != next {
                            this.drag_drop_target = next;
                            cx.notify();
                        }
                    },
                ))
                .on_drop(cx.listener(move |this, dragged: &DraggedHost, _window, cx| {
                    let vis_from = vis_ids_drop.iter().position(|&x| x == dragged.id);
                    if dragged.id == id || vis_from.is_none() {
                        this.drag_drop_target = None;
                        cx.notify();
                        return;
                    }
                    let place_after = this
                        .drag_drop_target
                        .filter(|t| t.target_id == id)
                        .map(|t| t.place_after)
                        .unwrap_or_else(|| vis_from.map(|vf| vf < vis_target).unwrap_or(true));
                    this.reorder_host(dragged.id, id, place_after, cx);
                }))
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                if this.batch_mode {
                    if !this.batch_selected_ids.remove(&id) {
                        this.batch_selected_ids.insert(id);
                    }
                    cx.notify();
                } else {
                    this.selected_host_id = Some(id);
                    this.save_ui_prefs();
                    cx.notify();
                }
            }))
            .flex()
            .flex_col()
            .gap_1p5()
            .when(drop_before, |el| {
                el.child(
                    div()
                        .absolute()
                        .top(px(-4.))
                        .left(px(6.))
                        .right(px(6.))
                        .h(px(2.))
                        .rounded(px(1.))
                        .bg(accent_edge),
                )
            })
            .when(drop_after, |el| {
                el.child(
                    div()
                        .absolute()
                        .bottom(px(-4.))
                        .left(px(6.))
                        .right(px(6.))
                        .h(px(2.))
                        .rounded(px(1.))
                        .bg(accent_edge),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .when(batch_mode, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .size(px(18.))
                                        .rounded(px(5.))
                                        .border_1()
                                        .border_color(if is_checked {
                                            accent_edge
                                        } else {
                                            theme.border
                                        })
                                        .bg(if is_checked {
                                            theme.accent
                                        } else {
                                            theme.bg_surface
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(rgb(0xffffff))
                                        .child(if is_checked { "✓" } else { "" }),
                                )
                            })
                            .when(!batch_mode && can_reorder, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .cursor(CursorStyle::OpenHand)
                                        .child(drag_grip_icon(theme)),
                                )
                            })
                            .child(host_avatar_badge(
                                &host.codename,
                                is_running,
                                is_starting,
                                is_error,
                                28.0,
                                theme,
                            ))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(13.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(if is_selected {
                                        accent_edge
                                    } else {
                                        theme.text_primary
                                    })
                                    .child(format!("[{}]", host.codename)),
                            )
                            .when(!batch_mode && is_selected, |el| {
                                el.child(
                                    div()
                                        .flex_shrink_0()
                                        .px_1p5()
                                        .h(px(16.))
                                        .rounded(px(3.))
                                        .bg(accent_edge)
                                        .text_color(rgb(0xffffff))
                                        .text_size(px(9.5))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .flex()
                                        .items_center()
                                        .child("当前"),
                                )
                            }),
                    )
                    .child(if batch_mode {
                        let is_testing = self.testing_host_ids.contains(&id);
                        let (badge_text, badge_bg, badge_fg) = if is_testing {
                            ("测试中", theme.brand_blue_soft, theme.brand_blue)
                        } else if is_running {
                            ("运行中", theme.success_soft, theme.success)
                        } else if is_starting {
                            ("启动中", theme.warning_soft, theme.warning)
                        } else if is_error {
                            ("异常", theme.danger_soft, theme.danger_hover)
                        } else {
                            (
                                "已停止",
                                gpui::Hsla::from(theme.bg_subtle),
                                theme.text_muted,
                            )
                        };
                        div()
                            .flex_shrink_0()
                            .px_2()
                            .py_0p5()
                            .rounded(px(4.))
                            .bg(badge_bg)
                            .text_size(px(10.5))
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(badge_fg)
                            .child(badge_text)
                            .into_any_element()
                    } else {
                        div()
                            .when(!has_active_drag, |d| d.occlude())
                            .flex()
                            .flex_shrink_0()
                            .items_center()
                            .child({
                                let codename_copy = codename.clone();
                                div()
                                    .id(copy_key)
                                    .size(px(22.))
                                    .flex_shrink_0()
                                    .rounded(px(6.))
                                    .border_1()
                                    .border_color(theme.border)
                                    .bg(theme.bg_elevated)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(move |s| {
                                        s.bg(theme.accent_soft).border_color(theme.accent)
                                    })
                                    .child(copy_icon(theme.text_secondary, 12.0))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        this.copy_codename_to_clipboard(&codename_copy, cx);
                                    }))
                            })
                            .into_any_element()
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .text_size(px(11.5))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .text_color(if is_running {
                                theme.success
                            } else {
                                theme.text_secondary
                            })
                            .child(endpoint_str),
                    )
                    .child(if batch_mode {
                        div()
                            .flex_shrink_0()
                            .text_color(theme.text_muted)
                            .child(format!(
                                "{} · {}",
                                host.proxy.badge_text(),
                                match host.agent_auth_mode {
                                    AgentAuthMode::EphemeralPassword => "密码",
                                    AgentAuthMode::DedicatedKey => "密钥",
                                }
                            ))
                            .into_any_element()
                    } else {
                        div()
                            .when(!has_active_drag, |d| d.occlude())
                            .flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap_1()
                            .child({
                                let host_test = host.clone();
                                let is_testing = self.testing_host_ids.contains(&id);
                                action_button(
                                    test_key,
                                    if is_testing { "测试中" } else { "测试" },
                                    theme,
                                    !is_testing,
                                    false,
                                )
                                .h(px(22.))
                                .px_2()
                                .flex_shrink_0()
                                .text_size(px(11.))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    this.selected_host_id = Some(id);
                                    if !this.testing_host_ids.contains(&id) {
                                        this.spawn_test_upstream(host_test.clone(), false, cx);
                                    }
                                }))
                            })
                            .child({
                                let codename_toggle = codename.clone();
                                let stop_port = rt.status.local_port();
                                action_button(
                                    toggle_key,
                                    if is_running {
                                        "停止"
                                    } else if is_starting {
                                        "启动中"
                                    } else {
                                        "启动"
                                    },
                                    theme,
                                    !is_starting,
                                    is_running,
                                )
                                .h(px(22.))
                                .px_2()
                                .flex_shrink_0()
                                .text_size(px(11.))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    if is_starting {
                                        return;
                                    }
                                    this.selected_host_id = Some(id);
                                    if let Some(p) = stop_port {
                                        this.request_confirmation(
                                            PendingAction::StopRelay {
                                                id,
                                                codename: codename_toggle.clone(),
                                                local_port: p,
                                            },
                                            cx,
                                        );
                                    } else {
                                        this.request_confirmation(
                                            PendingAction::StartRelay {
                                                id,
                                                codename: codename_toggle.clone(),
                                            },
                                            cx,
                                        );
                                    }
                                }))
                            })
                            .into_any_element()
                    }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .min_w_0()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .when(show_group_badge && !host.group.is_empty(), |row| {
                                row.child(
                                    div()
                                        .flex_shrink_0()
                                        .max_w(px(116.))
                                        .truncate()
                                        .px_1p5()
                                        .py(px(1.))
                                        .rounded(px(3.))
                                        .bg(theme.accent_soft)
                                        .text_size(px(10.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(accent_fg)
                                        .child(host.group.replace('/', " / ")),
                                )
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(11.))
                                    .text_color(theme.text_muted)
                                    .child(if Self::should_show_host_label(
                                        &host.label,
                                        &host.codename,
                                        &host.group,
                                    ) {
                                        host.label.clone()
                                    } else {
                                        host.masked_real_endpoint()
                                    }),
                            ),
                    )
                    .when(!batch_mode, |row| {
                        row.child(
                            div()
                                .flex_shrink_0()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(format!(
                                    "{} · {}",
                                    host.proxy.badge_text(),
                                    match host.agent_auth_mode {
                                        AgentAuthMode::EphemeralPassword => "密码",
                                        AgentAuthMode::DedicatedKey => "密钥",
                                    }
                                )),
                        )
                    }),
            )
            .into_any_element()
    }

    fn render_left_host_list(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let filter = self.search_input.read(cx).text().trim().to_lowercase();
        let filtered_hosts: Vec<RelayHost> = self
            .hosts
            .iter()
            .filter(|h| self.host_matches_filters(h, &filter))
            .cloned()
            .collect();
        let visible_ids: Vec<Uuid> = filtered_hosts.iter().map(|h| h.id).collect();
        let batch_mode = self.batch_mode;
        let has_active_drag = cx.has_active_drag();
        let current_drop_target = self.drag_drop_target;
        let visible_selected_count = visible_ids
            .iter()
            .filter(|id| self.batch_selected_ids.contains(id))
            .count();
        let total_selected_count = self.batch_selected_ids.len();
        let hidden_selected_count = total_selected_count.saturating_sub(visible_selected_count);
        let vis_ids_select_all = visible_ids.clone();
        let vis_ids_invert = visible_ids.clone();
        let vis_ids_keep_only: HashSet<Uuid> = visible_ids.iter().copied().collect();
        let has_any_hosts = !self.hosts.is_empty();
        let accent_fg = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };

        // 按分组聚合当前过滤后的主机（命名分组按字母序排列，未分组置于末尾，每组内保持用户自定义排序）
        let mut named_sections: std::collections::BTreeMap<String, Vec<RelayHost>> =
            std::collections::BTreeMap::new();
        let mut ungrouped_section: Vec<RelayHost> = Vec::new();
        for h in &filtered_hosts {
            let g = h.group.trim();
            if g.is_empty() {
                ungrouped_section.push(h.clone());
            } else {
                named_sections
                    .entry(g.to_string())
                    .or_default()
                    .push(h.clone());
            }
        }
        let mut sections: Vec<(String, Vec<RelayHost>)> = named_sections.into_iter().collect();
        if !ungrouped_section.is_empty() {
            sections.push((String::new(), ungrouped_section));
        }
        let has_multiple_sections = sections.len() > 1;
        let use_grouped_sections = self.grouped_list_view && has_multiple_sections;
        let all_section_keys: Vec<String> = sections.iter().map(|(k, _)| k.clone()).collect();
        let all_sections_collapsed = use_grouped_sections
            && !all_section_keys.is_empty()
            && all_section_keys
                .iter()
                .all(|k| self.collapsed_list_groups.contains(k));
        let show_card_group_badge = !use_grouped_sections && has_multiple_sections;
        let flat_can_reorder = !batch_mode && visible_ids.len() > 1;
        let selected_group_active = self.selected_group.clone();
        let search_active = !filter.is_empty();

        div()
            .w(px(330.))
            .flex_shrink_0()
            .h_full()
            .min_h_0()
            .flex()
            .flex_col()
            .rounded(px(12.))
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .overflow_hidden()
            .child(
                div()
                    .h(px(42.))
                    .flex_shrink_0()
                    .px_3p5()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .text_size(px(12.))
                    .text_color(theme.text_secondary)
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(div().flex_shrink_0().child("机器代号列表"))
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .px_1p5()
                                    .py(px(1.))
                                    .rounded(px(4.))
                                    .bg(theme.bg_subtle)
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!("{} 台", filtered_hosts.len())),
                            )
                            .when(batch_mode, |d| {
                                d.child(
                                    div()
                                        .flex_shrink_0()
                                        .text_size(px(10.5))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(accent_fg)
                                        .child("· 批量"),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .when(use_grouped_sections && !search_active, |row| {
                                let keys_for_toggle = all_section_keys.clone();
                                row.child(
                                    div()
                                        .id("btn-toggle-all-list-groups")
                                        .h(px(24.))
                                        .px_2()
                                        .rounded(px(6.))
                                        .border_1()
                                        .border_color(theme.border)
                                        .bg(theme.bg_elevated)
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.text_secondary)
                                        .hover(move |s| s.bg(theme.bg_subtle))
                                        .child(if all_sections_collapsed {
                                            "展开"
                                        } else {
                                            "折叠"
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if all_sections_collapsed {
                                                for k in &keys_for_toggle {
                                                    this.collapsed_list_groups.remove(k);
                                                }
                                            } else {
                                                for k in &keys_for_toggle {
                                                    this.collapsed_list_groups.insert(k.clone());
                                                }
                                            }
                                            this.save_ui_prefs();
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(!batch_mode && has_multiple_sections, |row| {
                                let is_grouped = self.grouped_list_view;
                                row.child(
                                    div()
                                        .id("btn-toggle-grouped-view")
                                        .h(px(24.))
                                        .px_2()
                                        .rounded(px(6.))
                                        .border_1()
                                        .border_color(if is_grouped {
                                            theme.accent
                                        } else {
                                            theme.border
                                        })
                                        .bg(if is_grouped {
                                            theme.accent_soft
                                        } else {
                                            gpui::Hsla::from(theme.bg_elevated)
                                        })
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(if is_grouped {
                                            accent_fg
                                        } else {
                                            theme.text_secondary
                                        })
                                        .hover(move |s| s.bg(theme.bg_subtle))
                                        .child(if is_grouped { "分组" } else { "平铺" })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.grouped_list_view = !this.grouped_list_view;
                                            this.drag_drop_target = None;
                                            this.save_ui_prefs();
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(
                                action_button(
                                    "btn-batch-mode",
                                    if batch_mode { "完成" } else { "批量管理" },
                                    theme,
                                    batch_mode || !self.hosts.is_empty(),
                                    false,
                                )
                                .h(px(24.))
                                .px_2()
                                .text_size(px(11.))
                                .when(batch_mode, |b| {
                                    b.bg(theme.accent)
                                        .border_color(theme.accent)
                                        .text_color(rgb(0xffffff))
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if this.batch_mode || !this.hosts.is_empty() {
                                        this.toggle_batch_mode(cx);
                                    }
                                })),
                            ),
                    ),
            )
            // 选中单个分组时的单行面包屑提示条（替代原多行挤占裁切的胶囊栏）
            .when_some(selected_group_active, |panel, sel_group| {
                let display_path = if sel_group.is_empty() {
                    "未分组".to_string()
                } else {
                    sel_group.replace('/', " / ")
                };
                panel.child(
                    div()
                        .id("host-group-active-bar")
                        .h(px(34.))
                        .flex_shrink_0()
                        .px_3p5()
                        .bg(theme.bg_app)
                        .border_b_1()
                        .border_color(theme.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(folder_icon(accent_fg, 12.5))
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child(display_path),
                                ),
                        )
                        .child(
                            div()
                                .id("host-group-clear-btn")
                                .flex_shrink_0()
                                .px_2()
                                .py(px(2.))
                                .rounded(px(4.))
                                .bg(theme.bg_subtle)
                                .text_size(px(10.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.text_secondary)
                                .cursor_pointer()
                                .hover(move |s| s.bg(theme.accent_soft).text_color(accent_fg))
                                .child("全部 ×")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.selected_group = None;
                                    cx.notify();
                                })),
                        ),
                )
            })
            .when(batch_mode, |panel| {
                let keep_only_set = vis_ids_keep_only.clone();
                panel
                    .child(
                        div()
                            .h(px(36.))
                            .flex_shrink_0()
                            .px_3p5()
                            .bg(theme.bg_elevated)
                            .border_b_1()
                            .border_color(theme.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(11.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(if hidden_selected_count > 0 {
                                        theme.warning
                                    } else if self.batch_selected_ids.is_empty() {
                                        theme.text_muted
                                    } else {
                                        accent_fg
                                    })
                                    .child(if hidden_selected_count > 0 {
                                        format!(
                                            "已选 {} 台（{} 台在筛选外）",
                                            total_selected_count, hidden_selected_count
                                        )
                                    } else {
                                        format!(
                                            "已选 {} / {} 台",
                                            visible_selected_count,
                                            visible_ids.len()
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        action_button(
                                            "batch-list-select-all",
                                            "全选",
                                            theme,
                                            !visible_ids.is_empty(),
                                            false,
                                        )
                                        .h(px(22.))
                                        .px_2()
                                        .text_size(px(10.5))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            for id in &vis_ids_select_all {
                                                this.batch_selected_ids.insert(*id);
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-list-invert",
                                            "反选",
                                            theme,
                                            !visible_ids.is_empty(),
                                            false,
                                        )
                                        .h(px(22.))
                                        .px_2()
                                        .text_size(px(10.5))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            for id in &vis_ids_invert {
                                                if !this.batch_selected_ids.remove(id) {
                                                    this.batch_selected_ids.insert(*id);
                                                }
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-list-clear",
                                            "清空",
                                            theme,
                                            !self.batch_selected_ids.is_empty(),
                                            false,
                                        )
                                        .h(px(22.))
                                        .px_2()
                                        .text_size(px(10.5))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_selected_ids.clear();
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    .when(hidden_selected_count > 0, |p| {
                        p.child(
                            div()
                                .id("batch-hidden-sel-banner")
                                .h(px(30.))
                                .flex_shrink_0()
                                .px_3p5()
                                .bg(theme.warning_soft)
                                .border_b_1()
                                .border_color(theme.border)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .text_size(px(10.5))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.warning)
                                        .child(format!(
                                            "筛选外已勾选 {} 台将同步受批量操作影响",
                                            hidden_selected_count
                                        )),
                                )
                                .child(
                                    div()
                                        .id("batch-list-keep-visible")
                                        .flex_shrink_0()
                                        .px_2()
                                        .py(px(1.5))
                                        .rounded(px(4.))
                                        .bg(theme.bg_surface)
                                        .border_1()
                                        .border_color(theme.warning)
                                        .text_size(px(10.))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.warning)
                                        .cursor_pointer()
                                        .hover(move |s| s.opacity(0.85))
                                        .child("仅留可见")
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.batch_selected_ids
                                                .retain(|id| keep_only_set.contains(id));
                                            cx.notify();
                                        })),
                                ),
                        )
                    })
            })
            .child(
                div()
                    .id("host-list-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(10.))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .when(!batch_mode && filtered_hosts.len() > 1, |el| {
                        el.on_drop(cx.listener(
                            move |this, dragged: &DraggedHost, _window, cx| {
                                if let Some(target) = this.drag_drop_target.take() {
                                    this.reorder_host(
                                        dragged.id,
                                        target.target_id,
                                        target.place_after,
                                        cx,
                                    );
                                } else {
                                    cx.notify();
                                }
                            },
                        ))
                    })
                    .when(filtered_hosts.is_empty(), |this| {
                        this.child(
                            div()
                                .p_5()
                                .flex()
                                .flex_col()
                                .gap_2p5()
                                .text_size(px(12.5))
                                .text_color(theme.text_muted)
                                .child(if has_any_hosts {
                                    "当前筛选条件下无匹配主机"
                                } else {
                                    "暂无 SSH 中转机器"
                                })
                                .child(if has_any_hosts {
                                    "请调整关键词、运行状态或左侧分组筛选条件。"
                                } else {
                                    "点击右上角「+ 新建主机」添加第一台受保护的 SSH 机器，或从 Termius / ssh_config 导入。"
                                })
                                .when(has_any_hosts, |col| {
                                    col.child(
                                        div().pt_1().child(
                                            action_button(
                                                "btn-reset-host-filters",
                                                "重置筛选",
                                                theme,
                                                true,
                                                false,
                                            )
                                            .h(px(28.))
                                            .px_3()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.search_input
                                                    .update(cx, |f, cx| f.set_text("", cx));
                                                this.selected_group = None;
                                                this.host_filter_mode = HostFilterMode::All;
                                                cx.notify();
                                            })),
                                        ),
                                    )
                                }),
                        )
                    })
                    .when(!filtered_hosts.is_empty() && use_grouped_sections, |scroll| {
                        scroll.children(sections.into_iter().enumerate().map(
                            |(sec_idx, (group_key, group_hosts))| {
                                let is_ungrouped = group_key.is_empty();
                                let is_expanded = search_active
                                    || !self.collapsed_list_groups.contains(&group_key);
                                let sec_total = group_hosts.len();
                                let sec_running = group_hosts
                                    .iter()
                                    .filter(|h| {
                                        self.runtimes
                                            .get(&h.id)
                                            .is_some_and(|r| r.status.is_running())
                                    })
                                    .count();
                                let sec_visible_ids: Vec<Uuid> =
                                    group_hosts.iter().map(|h| h.id).collect();
                                let sec_all_selected = batch_mode
                                    && !sec_visible_ids.is_empty()
                                    && sec_visible_ids
                                        .iter()
                                        .all(|id| self.batch_selected_ids.contains(id));
                                let sec_batch_ids = sec_visible_ids.clone();
                                let sec_can_reorder = !batch_mode && sec_visible_ids.len() > 1;
                                let display_label = if is_ungrouped {
                                    "未分组".to_string()
                                } else {
                                    group_key.replace('/', " / ")
                                };
                                let toggle_key = group_key.clone();

                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.))
                                    .child(
                                        div()
                                            .id(("list-group-hdr", sec_idx))
                                            .w_full()
                                            .h(px(28.))
                                            .px_2()
                                            .rounded(px(6.))
                                            .bg(theme.bg_app)
                                            .border_1()
                                            .border_color(theme.border)
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(theme.bg_subtle))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(chevron_icon(
                                                        is_expanded,
                                                        theme.text_muted,
                                                    ))
                                                    .child(folder_icon(
                                                        if is_ungrouped {
                                                            theme.text_muted
                                                        } else {
                                                            accent_fg
                                                        },
                                                        12.5,
                                                    ))
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_size(px(11.5))
                                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                                            .text_color(if is_ungrouped {
                                                                theme.text_secondary
                                                            } else {
                                                                theme.text_primary
                                                            })
                                                            .child(display_label),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .when(batch_mode, |r| {
                                                        r.child(
                                                            div()
                                                                .id(("list-group-batch-toggle", sec_idx))
                                                                .occlude()
                                                                .px_1p5()
                                                                .py(px(1.))
                                                                .rounded(px(4.))
                                                                .bg(if sec_all_selected {
                                                                    theme.accent_soft
                                                                } else {
                                                                    gpui::Hsla::from(theme.bg_elevated)
                                                                })
                                                                .border_1()
                                                                .border_color(if sec_all_selected {
                                                                    theme.accent
                                                                } else {
                                                                    theme.border
                                                                })
                                                                .text_size(px(10.))
                                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                                .text_color(if sec_all_selected {
                                                                    accent_fg
                                                                } else {
                                                                    theme.text_secondary
                                                                })
                                                                .cursor_pointer()
                                                                .hover(move |s| s.opacity(0.85))
                                                                .child(if sec_all_selected {
                                                                    "取消本组"
                                                                } else {
                                                                    "选本组"
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        cx.stop_propagation();
                                                                        if sec_all_selected {
                                                                            for id in &sec_batch_ids {
                                                                                this.batch_selected_ids
                                                                                    .remove(id);
                                                                            }
                                                                        } else {
                                                                            for id in &sec_batch_ids {
                                                                                this.batch_selected_ids
                                                                                    .insert(*id);
                                                                            }
                                                                        }
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .px_1p5()
                                                            .py(px(1.))
                                                            .rounded(px(4.))
                                                            .bg(if sec_running > 0 {
                                                                theme.success_soft
                                                            } else if theme.is_dark {
                                                                hsla(0., 0., 1., 0.08)
                                                            } else {
                                                                hsla(0., 0., 0., 0.06)
                                                            })
                                                            .text_size(px(10.5))
                                                            .font_weight(gpui::FontWeight::MEDIUM)
                                                            .text_color(if sec_running > 0 {
                                                                theme.success
                                                            } else {
                                                                theme.text_muted
                                                            })
                                                            .child(if sec_running > 0 {
                                                                format!("{}/{}", sec_running, sec_total)
                                                            } else {
                                                                sec_total.to_string()
                                                            }),
                                                    ),
                                            )
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if !this
                                                    .collapsed_list_groups
                                                    .remove(&toggle_key)
                                                {
                                                    this.collapsed_list_groups
                                                        .insert(toggle_key.clone());
                                                }
                                                this.save_ui_prefs();
                                                cx.notify();
                                            })),
                                    )
                                    .when(is_expanded, |sec| {
                                        sec.children(group_hosts.into_iter().enumerate().map(
                                            |(vis_target, host)| {
                                                self.render_host_list_card(
                                                    host,
                                                    vis_target,
                                                    &sec_visible_ids,
                                                    sec_can_reorder,
                                                    false,
                                                    batch_mode,
                                                    has_active_drag,
                                                    current_drop_target,
                                                    accent_fg,
                                                    theme,
                                                    cx,
                                                )
                                            },
                                        ))
                                    })
                            },
                        ))
                    })
                    .when(!filtered_hosts.is_empty() && !use_grouped_sections, |scroll| {
                        scroll.children(filtered_hosts.into_iter().enumerate().map(
                            |(vis_target, host)| {
                                self.render_host_list_card(
                                    host,
                                    vis_target,
                                    &visible_ids,
                                    flat_can_reorder,
                                    show_card_group_badge,
                                    batch_mode,
                                    has_active_drag,
                                    current_drop_target,
                                    accent_fg,
                                    theme,
                                    cx,
                                )
                            },
                        ))
                    }),
            )
    }

    fn render_right_workspace(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let Some(selected_id) = self.selected_host_id else {
            return div()
                .flex_1()
                .min_w_0()
                .h_full()
                .p_8()
                .rounded(px(10.))
                .bg(theme.bg_surface)
                .border_1()
                .border_color(theme.border)
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.))
                .text_color(theme.text_muted)
                .child("请从左侧选择一条机器代号，或点击右上角「+ 新建主机」弹窗创建。")
                .into_any_element();
        };
        let Some(host) = self.hosts.iter().find(|h| h.id == selected_id).cloned() else {
            return div()
                .flex_1()
                .min_w_0()
                .h_full()
                .p_8()
                .rounded(px(10.))
                .bg(theme.bg_surface)
                .border_1()
                .border_color(theme.border)
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.))
                .text_color(theme.text_muted)
                .child("未找到选中的主机条目")
                .into_any_element();
        };
        let rt = self.runtimes.get(&selected_id).cloned().unwrap_or_default();
        let is_running = rt.status.is_running();
        let is_starting = matches!(rt.status, RelayStatus::Starting);
        let is_error = matches!(rt.status, RelayStatus::Error(_));
        let running_port = rt.status.local_port();
        let display_port = running_port.unwrap_or(host.local_port);
        let bind_host = if host.local_bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            host.local_bind_host.trim()
        };
        let codename = host.codename.clone();

        let mut preview_rt = rt.clone();
        if !is_running && display_port > 0 {
            preview_rt.status = RelayStatus::Running {
                local_port: display_port,
                active_sessions: 0,
            };
        }
        let snippet_preview = render_agent_snippet(&host, &preview_rt, CopyFormat::AgentPromptCard)
            .unwrap_or_else(|e| e.to_string());

        div()
            .flex_1()
            .min_w_0()
            .h_full()
            .min_h_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .gap(px(14.))
            // 第一区：主机顶栏卡片（身份、固定监听端口状态、核心操作按钮）
            .child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .px_5()
                    .py_4()
                    .rounded(px(10.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .child(host_avatar_badge(
                                        &host.codename,
                                        is_running,
                                        is_starting,
                                        is_error,
                                        38.0,
                                        theme,
                                    ))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .w_full()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_size(px(15.5))
                                                            .font_weight(gpui::FontWeight::BOLD)
                                                            .text_color(theme.text_primary)
                                                            .child(format!("[{}]", host.codename)),
                                                    )
                                                    .child({
                                                        let c_copy_hdr = codename.clone();
                                                        div()
                                                            .id("detail-copy-codename")
                                                            .flex_shrink_0()
                                                            .h(px(22.))
                                                            .px_1p5()
                                                            .rounded(px(5.))
                                                            .bg(theme.bg_elevated)
                                                            .border_1()
                                                            .border_color(theme.border)
                                                            .cursor_pointer()
                                                            .flex()
                                                            .items_center()
                                                            .gap_1()
                                                            .hover(move |s| {
                                                                s.bg(theme.accent_soft)
                                                                    .border_color(theme.accent)
                                                            })
                                                            .child(copy_icon(
                                                                theme.text_secondary,
                                                                11.5,
                                                            ))
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.5))
                                                                    .font_weight(
                                                                        gpui::FontWeight::MEDIUM,
                                                                    )
                                                                    .text_color(
                                                                        theme.text_secondary,
                                                                    )
                                                                    .child("复制"),
                                                            )
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.copy_codename_to_clipboard(
                                                                        &c_copy_hdr,
                                                                        cx,
                                                                    );
                                                                },
                                                            ))
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .min_w_0()
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .px_2()
                                                            .py(px(1.))
                                                            .rounded(px(4.))
                                                            .text_size(px(11.))
                                                            .font_weight(gpui::FontWeight::MEDIUM)
                                                            .bg(if is_running {
                                                                theme.success_soft
                                                            } else if is_error {
                                                                theme.danger_soft
                                                            } else {
                                                                hsla(0., 0., 0.5, 0.14)
                                                            })
                                                            .text_color(if is_running {
                                                                theme.success
                                                            } else if is_starting {
                                                                theme.warning
                                                            } else if is_error {
                                                                theme.danger
                                                            } else {
                                                                theme.text_secondary
                                                            })
                                                            .child(if is_running {
                                                                "运行中"
                                                            } else if is_starting {
                                                                "启动中"
                                                            } else if is_error {
                                                                "监听异常"
                                                            } else {
                                                                "已停止"
                                                            }),
                                                    )
                                                    .when(!host.group.is_empty(), |d| {
                                                        let g_click = host.group.clone();
                                                        let group_fg = if theme.is_dark {
                                                            theme.accent_hover
                                                        } else {
                                                            theme.accent
                                                        };
                                                        d.child(
                                                            div()
                                                                .id("detail-group-pill")
                                                                .flex_shrink_0()
                                                                .max_w(px(180.))
                                                                .px_2()
                                                                .py(px(1.))
                                                                .rounded(px(4.))
                                                                .bg(theme.accent_soft)
                                                                .border_1()
                                                                .border_color(theme.border)
                                                                .flex()
                                                                .items_center()
                                                                .gap_1()
                                                                .cursor_pointer()
                                                                .hover(move |s| {
                                                                    s.border_color(theme.accent)
                                                                })
                                                                .child(folder_icon(group_fg, 11.0))
                                                                .child(
                                                                    div()
                                                                        .min_w_0()
                                                                        .truncate()
                                                                        .text_size(px(11.))
                                                                        .font_weight(
                                                                            gpui::FontWeight::MEDIUM,
                                                                        )
                                                                        .text_color(group_fg)
                                                                        .child(
                                                                            host.group
                                                                                .replace('/', " / "),
                                                                        ),
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.selected_group =
                                                                            Some(g_click.clone());
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                        )
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child({
                                        let c_toggle = codename.clone();
                                        action_button(
                                            "detail-toggle-relay",
                                            if is_running {
                                                "停止"
                                            } else if is_starting {
                                                "启动中..."
                                            } else {
                                                "启动"
                                            },
                                            theme,
                                            !is_starting,
                                            is_running,
                                        )
                                        .when(!is_running && !is_starting, |b| {
                                            b.bg(theme.accent).text_color(rgb(0xffffff))
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if is_starting {
                                                return;
                                            }
                                            if let Some(p) = running_port {
                                                this.request_confirmation(
                                                    PendingAction::StopRelay {
                                                        id: selected_id,
                                                        codename: c_toggle.clone(),
                                                        local_port: p,
                                                    },
                                                    cx,
                                                );
                                            } else {
                                                this.request_confirmation(
                                                    PendingAction::StartRelay {
                                                        id: selected_id,
                                                        codename: c_toggle.clone(),
                                                    },
                                                    cx,
                                                );
                                            }
                                        }))
                                    })
                                    .child({
                                        let host_test = host.clone();
                                        let is_testing =
                                            self.testing_host_ids.contains(&selected_id);
                                        action_button(
                                            "detail-test-upstream",
                                            if is_testing { "测试中..." } else { "测试" },
                                            theme,
                                            !is_testing,
                                            false,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if !this.testing_host_ids.contains(&selected_id) {
                                                this.spawn_test_upstream(
                                                    host_test.clone(),
                                                    false,
                                                    cx,
                                                );
                                            }
                                        }))
                                    })
                                    .child({
                                        let host_edit = host.clone();
                                        action_button(
                                            "detail-edit-host",
                                            "编辑",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.populate_form_from_host(&host_edit, cx);
                                            this.show_host_modal = true;
                                            let fh = this.form_codename.read(cx).focus_handle(cx);
                                            window.focus(&fh);
                                            cx.notify();
                                        }))
                                    })
                                    .child({
                                        let c_del = codename.clone();
                                        action_button(
                                            "detail-delete-host",
                                            "删除",
                                            theme,
                                            true,
                                            true,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.request_confirmation(
                                                PendingAction::DeleteHost {
                                                    id: selected_id,
                                                    codename: c_del.clone(),
                                                },
                                                cx,
                                            );
                                        }))
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x_4()
                            .gap_y_1()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child(format!(
                                "本机监听: {}",
                                crate::models::format_host_port(bind_host, display_port)
                            ))
                            .child(format!("脱敏远端: {}", host.masked_real_endpoint()))
                            .child(format!("出站代理: {}", host.proxy.badge_text()))
                            .child(format!(
                                "指纹: {}",
                                if host.pinned_host_key_openssh.is_some() {
                                    "已绑定 (TOFU)"
                                } else {
                                    "首次连接自动绑定"
                                }
                            ))
                            .child(format!(
                                "会话: {} 活跃 / {} 累计",
                                rt.status.active_sessions(),
                                rt.total_connections
                            ))
                            .when(
                                Self::should_show_host_label(
                                    &host.label,
                                    &host.codename,
                                    &host.group,
                                ),
                                |bar| bar.child(format!("备注: {}", host.label.trim())),
                            ),
                    ),
            )
            // 第二区：双栏核心操作区（左栏：本地监听与凭证控制；右栏：发给 AI Agent 的配置与一键复制）
            .child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .gap(px(16.))
                    .child(
                        // 左栏：本地隔离凭证与认证方式
                        div()
                            .flex_1()
                            .min_w_0()
                            .p(px(18.))
                            .rounded(px(10.))
                            .bg(theme.bg_surface)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap_3p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(theme.text_primary)
                                            .child("本地隔离凭证"),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child({
                                                let c1 = codename.clone();
                                                let is_pwd = host.agent_auth_mode
                                                    == AgentAuthMode::EphemeralPassword;
                                                action_button(
                                                    "switch-mode-pwd",
                                                    "密码",
                                                    theme,
                                                    !is_pwd,
                                                    false,
                                                )
                                                .h(px(26.))
                                                .px_2p5()
                                                .when(is_pwd, |b| {
                                                    b.bg(theme.accent)
                                                        .text_color(rgb(0xffffff))
                                                        .opacity(1.0)
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !is_pwd {
                                                        this.request_confirmation(
                                                            PendingAction::ToggleAgentAuthMode {
                                                                id: selected_id,
                                                                codename: c1.clone(),
                                                                target_mode:
                                                                    AgentAuthMode::EphemeralPassword,
                                                            },
                                                            cx,
                                                        );
                                                    }
                                                }))
                                            })
                                            .child({
                                                let c2 = codename.clone();
                                                let is_key = host.agent_auth_mode
                                                    == AgentAuthMode::DedicatedKey;
                                                action_button(
                                                    "switch-mode-key",
                                                    "密钥",
                                                    theme,
                                                    !is_key,
                                                    false,
                                                )
                                                .h(px(26.))
                                                .px_2p5()
                                                .when(is_key, |b| {
                                                    b.bg(theme.accent)
                                                        .text_color(rgb(0xffffff))
                                                        .opacity(1.0)
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !is_key {
                                                        this.request_confirmation(
                                                            PendingAction::ToggleAgentAuthMode {
                                                                id: selected_id,
                                                                codename: c2.clone(),
                                                                target_mode:
                                                                    AgentAuthMode::DedicatedKey,
                                                            },
                                                            cx,
                                                        );
                                                    }
                                                }))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .p_3()
                                    .rounded(px(7.))
                                    .bg(theme.bg_code)
                                    .border_1()
                                    .border_color(theme.border)
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_2p5()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_size(px(11.))
                                                    .text_color(theme.text_muted)
                                                    .child(match host.agent_auth_mode {
                                                        AgentAuthMode::EphemeralPassword => {
                                                            "当前本地连接密码 (除手动更改外固定不变)"
                                                        }
                                                        AgentAuthMode::DedicatedKey => {
                                                            "本机专用 Ed25519 私钥路径 (0600 权限)"
                                                        }
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_size(px(12.5))
                                                    .font_weight(gpui::FontWeight::BOLD)
                                                    .text_color(theme.text_primary)
                                                    .child(match host.agent_auth_mode {
                                                        AgentAuthMode::EphemeralPassword => {
                                                            if self.show_local_pwd {
                                                                host.agent_password.clone()
                                                            } else {
                                                                "•".repeat(host.agent_password.len().min(27))
                                                            }
                                                        }
                                                        AgentAuthMode::DedicatedKey => rt
                                                            .dedicated_key_path
                                                            .clone()
                                                            .unwrap_or_else(|| "未生成".to_string()),
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .when(
                                                host.agent_auth_mode
                                                    == AgentAuthMode::EphemeralPassword,
                                                |row| {
                                                    row.child(
                                                        eye_icon_button(
                                                            "btn-eye-local-pwd",
                                                            self.show_local_pwd,
                                                            theme,
                                                        )
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.show_local_pwd =
                                                                !this.show_local_pwd;
                                                            cx.notify();
                                                        })),
                                                    )
                                                },
                                            )
                                            .child({
                                                let val_to_copy = match host.agent_auth_mode {
                                                    AgentAuthMode::EphemeralPassword => {
                                                        host.agent_password.clone()
                                                    }
                                                    AgentAuthMode::DedicatedKey => rt
                                                        .dedicated_key_path
                                                        .clone()
                                                        .unwrap_or_default(),
                                                };
                                                let c_copy = codename.clone();
                                                action_button(
                                                    "btn-copy-local-cred",
                                                    "复制",
                                                    theme,
                                                    !val_to_copy.is_empty(),
                                                    false,
                                                )
                                                .h(px(26.))
                                                .px_2p5()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !val_to_copy.is_empty() {
                                                        cx.write_to_clipboard(
                                                            ClipboardItem::new_string(
                                                                val_to_copy.clone(),
                                                            ),
                                                        );
                                                        this.push_toast(
                                                            format!(
                                                                "已复制代号 [{}] 的本地凭证到剪贴板",
                                                                c_copy
                                                            ),
                                                            false,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }
                                                }))
                                            })
                                            .child({
                                                let c_rot = codename.clone();
                                                let mode = host.agent_auth_mode;
                                                action_button(
                                                    "btn-rotate-cred",
                                                    "重置",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(26.))
                                                .px_2p5()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.request_confirmation(
                                                        PendingAction::RotateCredentials {
                                                            id: selected_id,
                                                            codename: c_rot.clone(),
                                                            mode,
                                                        },
                                                        cx,
                                                    );
                                                }))
                                            }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_2()
                                    .text_size(px(12.))
                                    .child(
                                        div()
                                            .flex()
                                            .justify_between()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_color(theme.text_muted)
                                                    .child("本机固定监听"),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_color(theme.text_primary)
                                                    .child(crate::models::format_host_port(
                                                        bind_host,
                                                        display_port,
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_color(theme.text_muted)
                                                    .child("Agent 登录用户"),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_color(theme.text_primary)
                                                            .child(host.codename.clone()),
                                                    )
                                                    .child({
                                                        let c_copy_user = codename.clone();
                                                        div()
                                                            .id("detail-cred-copy-codename")
                                                            .flex_shrink_0()
                                                            .px_1p5()
                                                            .py(px(1.))
                                                            .rounded(px(4.))
                                                            .bg(theme.bg_elevated)
                                                            .border_1()
                                                            .border_color(theme.border)
                                                            .cursor_pointer()
                                                            .text_size(px(10.5))
                                                            .text_color(theme.text_secondary)
                                                            .hover(move |s| {
                                                                s.bg(theme.accent_soft)
                                                                    .border_color(theme.accent)
                                                                    .text_color(theme.text_primary)
                                                            })
                                                            .child("复制")
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.copy_codename_to_clipboard(
                                                                        &c_copy_user,
                                                                        cx,
                                                                    );
                                                                },
                                                            ))
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .justify_between()
                                            .gap_3()
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_color(theme.text_muted)
                                                    .child("真实远端目标"),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .truncate()
                                                    .text_color(theme.text_secondary)
                                                    .child(host.masked_real_endpoint()),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        // 右栏：发给 AI Agent 的配置预览与一键复制
                        div()
                            .flex_1()
                            .min_w_0()
                            .p(px(18.))
                            .rounded(px(10.))
                            .bg(theme.bg_surface)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap_3p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .truncate()
                                            .text_size(px(13.5))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(theme.text_primary)
                                            .child("Agent 接入配置"),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap_1()
                                            .child({
                                                let c_card = codename.clone();
                                                action_button(
                                                    "btn-copy-agent-card",
                                                    "复制卡片",
                                                    theme,
                                                    is_running,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2()
                                                .text_size(px(11.5))
                                                .when(is_running, |b| {
                                                    b.bg(theme.accent).text_color(rgb(0xffffff))
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if is_running {
                                                        this.request_confirmation(
                                                            PendingAction::CopyAgentConfig {
                                                                id: selected_id,
                                                                codename: c_card.clone(),
                                                                format: CopyFormat::AgentPromptCard,
                                                            },
                                                            cx,
                                                        );
                                                    } else {
                                                        this.push_toast(
                                                            format!(
                                                                "请先启动代号 [{}] 的中转服务后再复制",
                                                                c_card
                                                            ),
                                                            true,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }
                                                }))
                                            })
                                            .child({
                                                let c_cmd = codename.clone();
                                                action_button(
                                                    "btn-copy-ssh-cmd",
                                                    "复制命令",
                                                    theme,
                                                    is_running,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2()
                                                .text_size(px(11.5))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if is_running {
                                                        this.request_confirmation(
                                                            PendingAction::CopyAgentConfig {
                                                                id: selected_id,
                                                                codename: c_cmd.clone(),
                                                                format: CopyFormat::SshCommandOnly,
                                                            },
                                                            cx,
                                                        );
                                                    }
                                                }))
                                            })
                                            .child(
                                                action_button(
                                                    "btn-host-panel-mcp",
                                                    "MCP",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2()
                                                .text_size(px(11.5))
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.request_confirmation(
                                                        PendingAction::CopyMcpConfig,
                                                        cx,
                                                    );
                                                })),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .w_full()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .p_3()
                                    .rounded(px(7.))
                                    .bg(theme.bg_code)
                                    .border_1()
                                    .border_color(theme.border)
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .flex()
                                    .flex_col()
                                    .justify_center()
                                    .gap_1()
                                    .children(
                                        snippet_preview
                                            .lines()
                                            .map(|line| div().whitespace_normal().child(line.to_string())),
                                    ),
                            ),
                    ),
            )
            // 第三区：底部实时转发审计流
            .child(self.render_audit_logs_tab(theme, cx))
            .into_any_element()
    }

    fn render_host_modal(&self, theme: WorkbenchTheme, cx: &mut Context<Self>) -> impl IntoElement {
        let is_editing = self.editing_host_id.is_some();
        let secret_masked = self.form_real_secret.read(cx).is_masked();
        let agent_pwd_masked = self.form_agent_password.read(cx).is_masked();
        let proxy_pwd_masked = self.form_proxy_pass.read(cx).is_masked();
        let form_feedback_is_err = self.form_error.is_some();
        let form_feedback = self
            .form_error
            .clone()
            .or_else(|| self.form_test_ok.clone())
            .or_else(|| {
                if self.form_testing {
                    Some("正在连接上游服务器验证代理与凭据...".to_string())
                } else {
                    None
                }
            });

        let (existing_groups, _) = self.group_counts();
        let accent_fg = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };

        div()
            .id("host-editor-modal-backdrop")
            .occlude()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .px(px(32.))
            .py(px(24.))
            .bg(hsla(0., 0., 0., 0.58))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(MouseButton::Left, |_, _, _| {})
            .child(
                div()
                    .w(px(680.))
                    .max_w_full()
                    .h(gpui::relative(0.94))
                    .max_h(px(650.))
                    .overflow_hidden()
                    .p(px(24.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border_focus)
                    .shadow_lg()
                    .flex()
                    .flex_col()
                    .gap_3p5()
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .pb_3()
                            .border_b_1()
                            .border_color(theme.border)
                            .child(
                                div()
                                    .text_size(px(15.5))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(theme.text_primary)
                                    .child(if is_editing {
                                        "编辑 SSH 中转主机与监听配置"
                                    } else {
                                        "新建 SSH 中转主机"
                                    }),
                            )
                            .child(
                                action_button("form-modal-close", "关闭", theme, true, false)
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.close_host_modal(cx);
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .id("host-editor-form-scroll")
                            .w_full()
                            .min_h_0()
                            .flex_1()
                            .overflow_y_scroll()
                            .pr_1p5()
                            .py_0p5()
                            .flex()
                            .flex_col()
                            .gap_4()
                    // 第一行：代号与备注
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(field_label(
                                                "机器代号 (Codename)",
                                                theme,
                                            ))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .id("btn-copy-form-codename")
                                                            .text_size(px(11.))
                                                            .text_color(theme.accent_hover)
                                                            .cursor_pointer()
                                                            .child("复制")
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    let val = this
                                                                        .form_codename
                                                                        .read(cx)
                                                                        .text();
                                                                    this.copy_codename_to_clipboard(
                                                                        &val, cx,
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .id("btn-random-codename")
                                                            .text_size(px(11.))
                                                            .text_color(theme.accent_hover)
                                                            .cursor_pointer()
                                                            .child("随机")
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    let generated =
                                                                        RelayHost::generate_codename(
                                                                            this.hosts.len(),
                                                                        );
                                                                    this.form_codename.update(
                                                                        cx,
                                                                        |f, cx| {
                                                                            f.set_text(
                                                                                generated, cx,
                                                                            )
                                                                        },
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            ),
                                    )
                                    .child(self.form_codename.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(field_label("本机备注 (仅本机可见)", theme))
                                    .child(self.form_label.clone()),
                            ),
                    )
                    // 第一行扩展：所属分组（可选，支持 / 分层路径）与已有分组快捷点选
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(field_label("所属分组 (可选，支持 / 分层如 Prod/Web)", theme))
                            .child(self.form_group.clone())
                            .when(!existing_groups.is_empty(), |col| {
                                col.child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1p5()
                                        .child(
                                            div()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child("快捷选择："),
                                        )
                                        .children(existing_groups.iter().take(8).enumerate().map(
                                            |(idx, (gname, _))| {
                                                let g_fill = gname.clone();
                                                div()
                                                    .id(("form-group-quick", idx))
                                                    .px_2()
                                                    .py(px(1.))
                                                    .rounded(px(4.))
                                                    .bg(theme.accent_soft)
                                                    .text_size(px(10.5))
                                                    .text_color(accent_fg)
                                                    .cursor_pointer()
                                                    .hover(move |s| s.opacity(0.85))
                                                    .child(gname.clone())
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.form_group.update(cx, |f, cx| {
                                                            f.set_text(g_fill.clone(), cx);
                                                        });
                                                        cx.notify();
                                                    }))
                                            },
                                        )),
                                )
                            }),
                    )
                    // 第二行：本机监听地址、本机固定端口、本机连接密码（新建后除手动修改外固定不变）
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .w(px(150.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(field_label("本机监听地址", theme))
                                    .child(self.form_local_host.clone()),
                            )
                            .child(
                                div()
                                    .w(px(130.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(field_label("本机固定端口", theme))
                                            .child(
                                                div()
                                                    .id("btn-random-port")
                                                    .text_size(px(11.))
                                                    .text_color(theme.accent_hover)
                                                    .cursor_pointer()
                                                    .child("随机")
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let bind = this
                                                            .form_local_host
                                                            .read(cx)
                                                            .text()
                                                            .trim()
                                                            .to_string();
                                                        let p =
                                                            RelayHost::allocate_free_local_port(
                                                                &bind,
                                                            );
                                                        this.form_local_port.update(cx, |f, cx| {
                                                            f.set_text(p.to_string(), cx)
                                                        });
                                                        cx.notify();
                                                    })),
                                            ),
                                    )
                                    .child(self.form_local_port.clone()),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(field_label("Agent 本地连接密码", theme))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(
                                                        eye_icon_button(
                                                            "btn-eye-form-agent-pwd",
                                                            !agent_pwd_masked,
                                                            theme,
                                                        )
                                                        .size(px(22.))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.form_agent_password.update(
                                                                    cx,
                                                                    |f, cx| {
                                                                        f.set_masked(
                                                                            !agent_pwd_masked,
                                                                            cx,
                                                                        )
                                                                    },
                                                                );
                                                                cx.notify();
                                                            },
                                                        )),
                                                    )
                                                    .child(
                                                        div()
                                                            .id("btn-copy-form-agent-pwd")
                                                            .text_size(px(11.))
                                                            .text_color(theme.accent_hover)
                                                            .cursor_pointer()
                                                            .child("复制")
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    let val = this
                                                                        .form_agent_password
                                                                        .read(cx)
                                                                        .text();
                                                                    if !val.is_empty() {
                                                                        cx.write_to_clipboard(
                                                                            ClipboardItem::new_string(
                                                                                val,
                                                                            ),
                                                                        );
                                                                        this.push_toast(
                                                                            "已复制本地连接密码到剪贴板",
                                                                            false,
                                                                            cx,
                                                                        );
                                                                        cx.notify();
                                                                    }
                                                                },
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .id("btn-random-agent-pwd")
                                                            .text_size(px(11.))
                                                            .text_color(theme.accent_hover)
                                                            .cursor_pointer()
                                                            .child("随机")
                                                            .on_click(cx.listener(
                                                                |this, _, _, cx| {
                                                                    let pwd = RelayHost::generate_ephemeral_password();
                                                                    this.form_agent_password
                                                                        .update(cx, |f, cx| {
                                                                            f.set_text(pwd, cx)
                                                                        });
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            ),
                                    )
                                    .child(self.form_agent_password.clone()),
                            ),
                    )
                    // 第三行：真实远端地址、端口、用户名
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(field_label("真实远端主机地址 (IP 或域名)", theme))
                                    .child(self.form_real_host.clone()),
                            )
                            .child(
                                div()
                                    .w(px(110.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(field_label("真实 SSH 端口", theme))
                                    .child(self.form_real_port.clone()),
                            )
                            .child(
                                div()
                                    .w(px(160.))
                                    .flex()
                                    .flex_col()
                                    .gap_1()
                                    .child(field_label("真实登录用户名", theme))
                                    .child(self.form_real_user.clone()),
                            ),
                    )
                    // 第四行：真实认证方式与密码/私钥输入
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(field_label("真实远端认证凭据 (AES-256-GCM 加密)", theme))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                action_button(
                                                    "auth-kind-pwd",
                                                    "密码",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .when(
                                                    self.form_real_auth_kind
                                                        == FormRealAuthKind::Password,
                                                    |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.form_real_auth_kind =
                                                        FormRealAuthKind::Password;
                                                    this.form_real_secret.update(cx, |f, cx| {
                                                        f.set_allow_newlines(false);
                                                        f.set_masked(true, cx);
                                                    });
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                action_button(
                                                    "auth-kind-key",
                                                    "私钥",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .when(
                                                    self.form_real_auth_kind
                                                        == FormRealAuthKind::PrivateKey,
                                                    |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.form_real_auth_kind =
                                                        FormRealAuthKind::PrivateKey;
                                                    this.form_real_secret.update(cx, |f, cx| {
                                                        f.set_allow_newlines(true);
                                                        f.set_masked(false, cx);
                                                    });
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                eye_icon_button(
                                                    "toggle-secret-mask",
                                                    !secret_masked,
                                                    theme,
                                                )
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.form_real_secret.update(cx, |f, cx| {
                                                        f.set_masked(!secret_masked, cx);
                                                    });
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                action_button(
                                                    "btn-copy-real-secret",
                                                    "复制",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let val =
                                                        this.form_real_secret.read(cx).text();
                                                    if !val.is_empty() {
                                                        cx.write_to_clipboard(
                                                            ClipboardItem::new_string(val),
                                                        );
                                                        this.push_toast(
                                                            "已复制远端认证凭据到剪贴板",
                                                            false,
                                                            cx,
                                                        );
                                                        cx.notify();
                                                    }
                                                })),
                                            ),
                                    ),
                            )
                            .child(self.form_real_secret.clone())
                            .when(
                                self.form_real_auth_kind == FormRealAuthKind::PrivateKey,
                                |d| {
                                    d.child(
                                        div()
                                            .flex()
                                            .gap_2p5()
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1()
                                                    .child(field_label(
                                                        "真实私钥解密口令 (无口令留空)",
                                                        theme,
                                                    ))
                                                    .child(self.form_real_passphrase.clone()),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .flex()
                                                    .flex_col()
                                                    .gap_1()
                                                    .child(field_label(
                                                        "公钥失败回退密码 (可选)",
                                                        theme,
                                                    ))
                                                    .child(self.form_real_fallback_password.clone()),
                                            ),
                                    )
                                },
                            ),
                    )
                    // 第五行：出站代理配置
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(field_label("出站代理设置", theme))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                action_button(
                                                    "proxy-none",
                                                    "直连",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .when(
                                                    self.form_proxy_kind == FormProxyKind::None,
                                                    |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.form_proxy_kind = FormProxyKind::None;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                action_button(
                                                    "proxy-socks5",
                                                    "SOCKS5",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .when(
                                                    self.form_proxy_kind == FormProxyKind::Socks5,
                                                    |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.form_proxy_kind = FormProxyKind::Socks5;
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                action_button(
                                                    "proxy-http",
                                                    "HTTP",
                                                    theme,
                                                    true,
                                                    false,
                                                )
                                                .h(px(25.))
                                                .px_2p5()
                                                .when(
                                                    self.form_proxy_kind
                                                        == FormProxyKind::HttpConnect,
                                                    |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.form_proxy_kind =
                                                        FormProxyKind::HttpConnect;
                                                    cx.notify();
                                                })),
                                            ),
                                    ),
                            )
                            .when(self.form_proxy_kind != FormProxyKind::None, |d| {
                                d.child(
                                    div()
                                        .flex()
                                        .gap_2p5()
                                        .child(
                                            div()
                                                .flex_1()
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(field_label("代理地址", theme))
                                                .child(self.form_proxy_host.clone()),
                                        )
                                        .child(
                                            div()
                                                .w(px(96.))
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(field_label("代理端口", theme))
                                                .child(self.form_proxy_port.clone()),
                                        )
                                        .child(
                                            div()
                                                .w(px(136.))
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(field_label("代理账号", theme))
                                                .child(self.form_proxy_user.clone()),
                                        )
                                        .child(
                                            div()
                                                .w(px(136.))
                                                .flex()
                                                .flex_col()
                                                .gap_1()
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .justify_between()
                                                        .child(field_label("代理密码", theme))
                                                        .child(
                                                            eye_icon_button(
                                                                "btn-eye-proxy-pwd",
                                                                !proxy_pwd_masked,
                                                                theme,
                                                            )
                                                            .size(px(20.))
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.form_proxy_pass.update(
                                                                        cx,
                                                                        |f, cx| {
                                                                            f.set_masked(
                                                                                !proxy_pwd_masked,
                                                                                cx,
                                                                            )
                                                                        },
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                        ),
                                                )
                                                .child(self.form_proxy_pass.clone()),
                                        ),
                                )
                            }),
                    )
                    // 第六行：暴露给 Agent 的默认认证方式
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(field_label("对 Agent 暴露认证方式:", theme))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        action_button(
                                            "form-agent-mode-pwd",
                                            "密码",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .h(px(26.))
                                        .px_2p5()
                                        .when(
                                            self.form_agent_auth_mode
                                                == AgentAuthMode::EphemeralPassword,
                                            |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.form_agent_auth_mode =
                                                AgentAuthMode::EphemeralPassword;
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "form-agent-mode-key",
                                            "密钥",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .h(px(26.))
                                        .px_2p5()
                                        .when(
                                            self.form_agent_auth_mode
                                                == AgentAuthMode::DedicatedKey,
                                            |b| b.bg(theme.accent).text_color(rgb(0xffffff)),
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.form_agent_auth_mode = AgentAuthMode::DedicatedKey;
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    )
                    // 底部栏：校验反馈 + 取消与保存按钮
                    .child(
                        div()
                            .flex_shrink_0()
                            .pt_3()
                            .border_t_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap_2p5()
                            .when(form_feedback.is_some(), |footer| {
                                let message = form_feedback.clone().unwrap_or_default();
                                let copy_message = message.clone();
                                footer.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .items_start()
                                        .gap_2()
                                        .child(
                                            div()
                                                .id("form-test-feedback")
                                                .flex_1()
                                                .min_w_0()
                                                .max_h(px(84.))
                                                .overflow_y_scroll()
                                                .whitespace_normal()
                                                .text_size(px(12.))
                                                .text_color(if form_feedback_is_err {
                                                    theme.danger
                                                } else if self.form_test_ok.is_some() {
                                                    theme.success
                                                } else {
                                                    theme.accent_hover
                                                })
                                                .child(message),
                                        )
                                        .child(
                                            action_button(
                                                "form-copy-feedback",
                                                "复制",
                                                theme,
                                                !copy_message.is_empty(),
                                                false,
                                            )
                                            .h(px(26.))
                                            .px_2()
                                            .flex_shrink_0()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    copy_message.clone(),
                                                ));
                                                this.push_toast("已复制测试结果", false, cx);
                                                cx.notify();
                                            })),
                                        ),
                                )
                            })
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_shrink_0()
                                    .items_center()
                                    .justify_end()
                                    .gap_2p5()
                                    .child(
                                        action_button(
                                            "form-test-upstream",
                                            if self.form_testing {
                                                "测试中..."
                                            } else {
                                                "测试连接"
                                            },
                                            theme,
                                            !self.form_testing,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if this.form_testing {
                                                return;
                                            }
                                            match this.validate_and_build_host(cx) {
                                                Ok((host, _)) => {
                                                    this.spawn_test_upstream(host, true, cx);
                                                }
                                                Err(err_msg) => {
                                                    this.form_error = Some(err_msg);
                                                    this.form_test_ok = None;
                                                    cx.notify();
                                                }
                                            }
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "form-modal-cancel",
                                            "取消",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.close_host_modal(cx);
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "form-save-submit",
                                            if is_editing {
                                                "保存"
                                            } else {
                                                "创建"
                                            },
                                            theme,
                                            true,
                                            false,
                                        )
                                        .bg(theme.accent)
                                        .text_color(rgb(0xffffff))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.try_submit_host_modal(cx);
                                        })),
                                    ),
                            ),
                    ),
            )
    }

    /// 判定备注 `label` 是否具有独立信息价值（过滤空值、与代号等价或与分组名/末级分组重复的冗余标签，避免详情顶栏重复展示或截断成残字）
    pub(crate) fn should_show_host_label(label: &str, codename: &str, group: &str) -> bool {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return false;
        }
        let norm = |s: &str| -> String {
            s.chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(|c| c.to_lowercase())
                .collect()
        };
        let n_label = norm(trimmed);
        if n_label.is_empty() || n_label == norm(codename) {
            return false;
        }
        let g_trimmed = group.trim();
        if !g_trimmed.is_empty() {
            if n_label == norm(g_trimmed) {
                return false;
            }
            if let Some(leaf) = g_trimmed.rsplit('/').next()
                && !leaf.is_empty()
                && n_label == norm(leaf)
            {
                return false;
            }
        }
        true
    }

    /// 规范化拼接一个或多个机器代号供写入剪贴板（去空白、保序去重，单个直接返回纯代号，多个按换行分隔）
    pub(crate) fn format_codenames_for_clipboard(codenames: &[String]) -> Option<(String, usize)> {
        let mut seen = HashSet::new();
        let mut cleaned = Vec::new();
        for raw in codenames {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                cleaned.push(trimmed.to_string());
            }
        }
        if cleaned.is_empty() {
            None
        } else {
            let count = cleaned.len();
            Some((cleaned.join("\n"), count))
        }
    }

    pub(crate) fn copy_codename_to_clipboard(&mut self, codename: &str, cx: &mut Context<Self>) {
        let trimmed = codename.trim();
        if trimmed.is_empty() {
            return;
        }
        cx.write_to_clipboard(ClipboardItem::new_string(trimmed.to_string()));
        self.push_toast(format!("已复制机器代号: {}", trimmed), false, cx);
        cx.notify();
    }

    pub(crate) fn copy_codenames_batch_to_clipboard(
        &mut self,
        codenames: &[String],
        cx: &mut Context<Self>,
    ) {
        let Some((payload, count)) = Self::format_codenames_for_clipboard(codenames) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(payload.clone()));
        if count == 1 {
            self.push_toast(format!("已复制机器代号: {}", payload), false, cx);
        } else {
            self.push_toast(format!("已批量复制 {} 个机器代号到剪贴板", count), false, cx);
        }
        cx.notify();
    }

    fn on_copy_selected_codename_action(
        &mut self,
        _: &CopySelectedCodenameAction,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.pending_confirm.is_some() || self.show_host_modal {
            return;
        }
        if self.batch_mode && !self.batch_selected_ids.is_empty() {
            let codes: Vec<String> = self
                .batch_selected_hosts()
                .into_iter()
                .map(|h| h.codename.clone())
                .collect();
            self.copy_codenames_batch_to_clipboard(&codes, cx);
            return;
        }
        if let Some(sel_id) = self.selected_host_id
            && let Some(code) = self
                .hosts
                .iter()
                .find(|h| h.id == sel_id)
                .map(|h| h.codename.clone())
        {
            self.copy_codename_to_clipboard(&code, cx);
        }
    }

    /// 在后台线程池异步探测本机 Termius 数据目录并缓存，避免 GPUI 渲染帧同步遍历文件系统（修复 [LOW-01]）
    pub(super) fn refresh_detected_termius_dir(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |weak_this, cx| {
            let detected = cx
                .background_executor()
                .spawn(async move { crate::termius_import::default_termius_data_dir() })
                .await;
            let _ = weak_this.update(cx, |this, cx| {
                if this.detected_termius_dir != detected {
                    this.detected_termius_dir = detected;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// 从 `<vault_dir>/mcp_audit.log` 增量聚合零端口 MCP 进程审计日志到桌面端内存视图（修复 [MED-02] / [MED-06]）
    pub(crate) fn refresh_mcp_audit_logs(&mut self) -> bool {
        const MAX_MCP_UI_LOGS: usize = 200;
        const MAX_INITIAL_TAIL_BYTES: u64 = 256 * 1024;

        let log_path = self.storage.base_dir().join("mcp_audit.log");
        let meta = match fs::symlink_metadata(&log_path) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => m,
            _ => {
                let had = !self.mcp_audit_logs.is_empty()
                    || self.mcp_audit_meta.is_some()
                    || self.mcp_audit_file_id.is_some();
                self.mcp_audit_logs.clear();
                self.mcp_audit_meta = None;
                self.mcp_audit_file_id = None;
                self.mcp_audit_read_offset = 0;
                self.mcp_audit_cleared_offset = 0;
                return had;
            }
        };
        #[cfg(unix)]
        let cur_meta = {
            use std::os::unix::fs::MetadataExt;
            (meta.modified().ok(), meta.len(), meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let cur_meta = (meta.modified().ok(), meta.len());
        if self.mcp_audit_meta == Some(cur_meta) {
            return false;
        }

        let start_from = self
            .mcp_audit_read_offset
            .max(self.mcp_audit_cleared_offset);
        let Some(inc) = crate::mcp::read_mcp_audit_logs_from_offset_with_id(
            self.storage.base_dir(),
            start_from,
            self.mcp_audit_file_id.as_ref(),
            MAX_INITIAL_TAIL_BYTES,
        ) else {
            return false;
        };
        let records = inc.records;
        let next_offset = inc.next_offset;
        let inc_file_len = inc.file_len;
        let mtime = inc.mtime;
        let rotated = inc.rotated;
        let file_id = inc.file_id;

        if rotated {
            self.mcp_audit_logs.clear();
            self.mcp_audit_cleared_offset = 0;
        }
        self.mcp_audit_read_offset = next_offset;
        self.mcp_audit_file_id = Some(file_id);
        // 统一使用同一次打开文件句柄采集的 (mtime, file_len, dev, ino)，消除跨时刻混装导致的失步重读（修复 [LOW-02]）
        #[cfg(unix)]
        {
            let dev = self
                .mcp_audit_file_id
                .as_ref()
                .map(|id| id.dev)
                .unwrap_or(cur_meta.2);
            let ino = self
                .mcp_audit_file_id
                .as_ref()
                .map(|id| id.ino)
                .unwrap_or(cur_meta.3);
            self.mcp_audit_meta = Some((mtime, inc_file_len, dev, ino));
        }
        #[cfg(not(unix))]
        {
            self.mcp_audit_meta = Some((mtime, inc_file_len));
        }

        if records.is_empty() {
            return rotated;
        }

        let today_prefix = format!("{} ", chrono::Local::now().format("%Y-%m-%d"));
        for rec in records {
            let ts = rec
                .ts
                .strip_prefix(&today_prefix)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if rec.ts.len() >= 16 && rec.ts.as_bytes().get(4) == Some(&b'-') {
                        rec.ts[5..].to_string()
                    } else if rec.ts.is_empty() {
                        chrono::Local::now().format("%H:%M:%S").to_string()
                    } else {
                        rec.ts.clone()
                    }
                });
            let codename = if rec.codename.trim().is_empty() {
                "MCP".to_string()
            } else {
                rec.codename
            };
            let event = if rec.tool.trim().is_empty() {
                "MCP 调用".to_string()
            } else {
                format!("MCP · {}", rec.tool.trim())
            };
            let detail = if !rec.detail.trim().is_empty() {
                format!("{} ({} ms)", rec.detail.trim(), rec.elapsed_ms)
            } else if rec.ok {
                format!("零端口出站调用成功 ({} ms)", rec.elapsed_ms)
            } else {
                format!("零端口出站调用失败 ({} ms)", rec.elapsed_ms)
            };
            self.mcp_audit_logs.insert(
                0,
                RelayAuditLog {
                    seq: next_audit_log_seq(),
                    timestamp: ts,
                    codename,
                    event,
                    detail,
                    is_error: !rec.ok,
                },
            );
        }
        if self.mcp_audit_logs.len() > MAX_MCP_UI_LOGS {
            self.mcp_audit_logs.truncate(MAX_MCP_UI_LOGS);
        }
        true
    }

    pub(super) fn total_audit_log_count(&self) -> usize {
        let relay_count: usize = self.runtimes.values().map(|r| r.logs.len()).sum();
        relay_count + self.mcp_audit_logs.len()
    }

    /// 合并本机中转内存日志与独立 MCP 进程审计日志，按 `log_scope` 与 `only_errors` 过滤并按时间倒序排列
    pub(super) fn collect_audit_logs(&self, only_errors: bool) -> Vec<RelayAuditLog> {
        let mut all_logs = Vec::new();
        let selected_codename = self
            .selected_host_id
            .and_then(|sel| self.hosts.iter().find(|h| h.id == sel))
            .map(|h| h.codename.as_str());

        for host in &self.hosts {
            if self.log_scope == LogScope::SelectedHost
                && self.selected_host_id.is_some_and(|sel| sel != host.id)
            {
                continue;
            }
            if let Some(rt) = self.runtimes.get(&host.id) {
                for log in &rt.logs {
                    if only_errors && !log.is_error {
                        continue;
                    }
                    all_logs.push(log.clone());
                }
            }
        }

        for log in &self.mcp_audit_logs {
            if only_errors && !log.is_error {
                continue;
            }
            if self.log_scope == LogScope::SelectedHost {
                let matches_selected = selected_codename
                    .is_some_and(|sel_code| log.codename.eq_ignore_ascii_case(sel_code));
                if !matches_selected {
                    continue;
                }
            }
            all_logs.push(log.clone());
        }

        all_logs.sort_by_key(|a| std::cmp::Reverse(a.seq));
        all_logs
    }

    fn render_audit_logs_tab(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let all_logs = self.collect_audit_logs(false);
        let total_log_count = all_logs.len();
        let is_cur_scope = self.log_scope == LogScope::SelectedHost;
        let all_logs_for_copy = all_logs.clone();

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .p(px(18.))
            .rounded(px(10.))
            .bg(theme.bg_surface)
            .border_1()
            .border_color(theme.border)
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex_shrink_0()
                    .pb_2p5()
                    .border_b_1()
                    .border_color(theme.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text_primary)
                            .child(format!("日志 ({})", all_logs.len())),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                action_button("log-expand-full", "全屏日志", theme, true, false)
                                    .h(px(24.))
                                    .px_2p5()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.nav_section = NavSection::Logs;
                                        cx.notify();
                                    })),
                            )
                            .child(
                                action_button(
                                    "log-copy-all",
                                    "复制全部",
                                    theme,
                                    !all_logs_for_copy.is_empty(),
                                    false,
                                )
                                .h(px(24.))
                                .px_2p5()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if !all_logs_for_copy.is_empty() {
                                        let text = all_logs_for_copy
                                            .iter()
                                            .map(|l| {
                                                format!(
                                                    "[{}] [{}] {} — {}",
                                                    l.timestamp, l.codename, l.event, l.detail
                                                )
                                            })
                                            .collect::<Vec<_>>()
                                            .join("\n");
                                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                                        this.push_toast(
                                            format!(
                                                "已复制全部 {} 条日志到剪贴板",
                                                all_logs_for_copy.len()
                                            ),
                                            false,
                                            cx,
                                        );
                                        cx.notify();
                                    }
                                })),
                            )
                            .child(
                                action_button(
                                    "log-scope-selected",
                                    "当前",
                                    theme,
                                    !is_cur_scope,
                                    false,
                                )
                                .h(px(24.))
                                .px_2p5()
                                .when(is_cur_scope, |b| {
                                    b.bg(theme.accent).text_color(rgb(0xffffff)).opacity(1.0)
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.log_scope = LogScope::SelectedHost;
                                    this.save_ui_prefs();
                                    cx.notify();
                                })),
                            )
                            .child(
                                action_button(
                                    "log-scope-all",
                                    "全部",
                                    theme,
                                    is_cur_scope,
                                    false,
                                )
                                .h(px(24.))
                                .px_2p5()
                                .when(!is_cur_scope, |b| {
                                    b.bg(theme.accent).text_color(rgb(0xffffff)).opacity(1.0)
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.log_scope = LogScope::AllHosts;
                                    this.save_ui_prefs();
                                    cx.notify();
                                })),
                            ),
                    ),
            )
            .child(
                div()
                    .id("audit-log-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .pr_1()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .when(all_logs.is_empty(), |d| {
                        d.child(
                            div()
                                .p_4()
                                .rounded(px(7.))
                                .bg(theme.bg_code)
                                .border_1()
                                .border_color(theme.border)
                                .text_size(px(12.))
                                .text_color(theme.text_muted)
                                .child("暂无日志记录。启动中转或由 Agent 发起连接后将实时记录详细诊断信息。"),
                        )
                    })
                    .children(all_logs.into_iter().take(80).enumerate().map(|(idx, entry)| {
                        let copy_line = format!(
                            "[{}] [{}] {} — {}",
                            entry.timestamp, entry.codename, entry.event, entry.detail
                        );
                        div()
                            .px_3()
                            .py_2()
                            .rounded(px(6.))
                            .bg(theme.bg_code)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .text_size(px(11.5))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(theme.text_muted)
                                            .child(entry.timestamp),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(px(3.))
                                            .bg(theme.accent_soft)
                                            .text_color(theme.accent_hover)
                                            .child(format!("[{}]", entry.codename)),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(if entry.is_error {
                                                theme.danger
                                            } else {
                                                theme.text_primary
                                            })
                                            .child(entry.event),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .whitespace_normal()
                                            .text_color(if entry.is_error {
                                                theme.danger_hover
                                            } else {
                                                theme.text_secondary
                                            })
                                            .child(entry.detail),
                                    ),
                            )
                            .child(
                                action_button(("copy-log-row", idx), "复制", theme, true, false)
                                    .h(px(22.))
                                    .px_2()
                                    .flex_shrink_0()
                                    .text_size(px(11.))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_line.clone(),
                                        ));
                                        this.push_toast("已复制该条日志详情到剪贴板", false, cx);
                                        cx.notify();
                                    })),
                            )
                    }))
                    .when(total_log_count > 80, |d| {
                        d.child(
                            div()
                                .py_2()
                                .text_center()
                                .text_size(px(11.))
                                .text_color(theme.text_muted)
                                .child(format!(
                                    "仅展示最新 80 条，共 {} 条（可点击「全屏日志」或「复制全部」查看完整记录）",
                                    total_log_count
                                )),
                        )
                    }),
            )
    }

    fn render_confirm_modal(
        &self,
        action: &PendingAction,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_destructive = action.is_destructive();
        let confirm_action_clone = action.clone();

        div()
            .id("confirm-modal-backdrop")
            .occlude()
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(28.))
            .bg(hsla(0., 0., 0., 0.62))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(MouseButton::Left, |_, _, _| {})
            .child(
                div()
                    .w(px(520.))
                    .max_w_full()
                    .p(px(24.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(if is_destructive {
                        theme.danger
                    } else {
                        theme.border_focus
                    })
                    .shadow_lg()
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .text_size(px(16.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(theme.text_primary)
                                    .child(action.title()),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .child(
                                        div()
                                            .max_w_full()
                                            .min_w_0()
                                            .px_2p5()
                                            .py_1()
                                            .rounded(px(5.))
                                            .bg(if is_destructive {
                                                theme.danger_soft
                                            } else {
                                                theme.accent_soft
                                            })
                                            .text_color(if is_destructive {
                                                theme.danger
                                            } else {
                                                theme.accent_hover
                                            })
                                            .text_size(px(12.))
                                            .overflow_hidden()
                                            .child(format!("目标: [{}]", action.codename())),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .p_3p5()
                            .rounded(px(7.))
                            .bg(theme.bg_code)
                            .border_1()
                            .border_color(theme.border)
                            .text_size(px(13.))
                            .text_color(theme.text_secondary)
                            .child(action.description()),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap_2p5()
                            .child(
                                action_button("modal-cancel-btn", "取消", theme, true, false)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.pending_confirm = None;
                                        this.push_toast("已取消该操作", false, cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                action_button(
                                    "modal-confirm-btn",
                                    action.confirm_button_label(),
                                    theme,
                                    true,
                                    is_destructive,
                                )
                                .bg(if is_destructive {
                                    theme.danger
                                } else {
                                    theme.accent
                                })
                                .text_color(rgb(0xffffff))
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        this.pending_confirm = None;
                                        this.execute_confirmed_action(
                                            confirm_action_clone.clone(),
                                            cx,
                                        );
                                    },
                                )),
                            ),
                    ),
            )
    }
}

impl Render for AgentGateWorkbench {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !cx.has_active_drag() && self.drag_drop_target.is_some() {
            self.drag_drop_target = None;
        }

        // 保持焦点链始终挂载在当前活跃视图树上，并对打开的弹窗实施严格焦点锁定（修复 [MED-04]）
        if self.pending_confirm.is_some() {
            if !self.focus_handle.is_focused(window) {
                window.focus(&self.focus_handle);
            }
        } else if self.show_host_modal {
            let modal_handles = self.modal_visible_focus_handles(cx);
            let focused_in_modal = modal_handles.iter().any(|h| h.is_focused(window));
            if !focused_in_modal && let Some(first) = modal_handles.first() {
                window.focus(first);
            }
        } else if !self.focus_handle.is_focused(window)
            && !self.search_input.read(cx).focus_handle(cx).is_focused(window)
            && !self
                .batch_group_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        {
            window.focus(&self.focus_handle);
        }

        let theme = if self.is_dark {
            WorkbenchTheme::dark()
        } else {
            WorkbenchTheme::light()
        };

        div()
            .id("agentgate-root")
            .on_action(cx.listener(Self::on_confirm_modal_action))
            .on_action(cx.listener(Self::on_submit_host_modal_action))
            .on_action(cx.listener(Self::on_cancel_modal_action))
            .on_action(cx.listener(Self::on_focus_search_action))
            .on_action(cx.listener(Self::on_new_host_action))
            .on_action(cx.listener(Self::on_copy_selected_codename_action))
            .on_action(cx.listener(|this, _: &SelectPrevHostAction, _, cx| {
                this.select_adjacent_host(false, cx);
            }))
            .on_action(cx.listener(|this, _: &SelectNextHostAction, _, cx| {
                this.select_adjacent_host(true, cx);
            }))
            .on_action(cx.listener(|this, _: &QuitApp, _, cx| {
                this.shutdown_all_and_quit(cx);
            }))
            .on_action(|_: &HideToTrayAction, window: &mut Window, _cx: &mut App| {
                platform_set_window_visible(false);
                #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                window.minimize_window();
                #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
                let _ = window;
            })
            .on_action(cx.listener(|this, _: &NextFieldTab, window, cx| {
                if this.pending_confirm.is_some() {
                    return;
                }
                if this.show_host_modal {
                    this.step_host_modal_focus(true, window, cx);
                } else {
                    window.focus_next();
                }
            }))
            .on_action(cx.listener(|this, _: &PrevFieldTab, window, cx| {
                if this.pending_confirm.is_some() {
                    return;
                }
                if this.show_host_modal {
                    this.step_host_modal_focus(false, window, cx);
                } else {
                    window.focus_prev();
                }
            }))
            .size_full()
            .relative()
            .flex()
            .flex_row()
            .bg(theme.bg_app)
            .text_color(theme.text_primary)
            // Termius 左侧固定导航栏
            .child(self.render_sidebar(theme, cx))
            // 右侧主工作列：顶部命令条 + 当前活跃功能区
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_command_bar(theme, cx))
                    .when_some(self.vault_load_error.clone(), |col, err_msg| {
                        col.child(
                            div()
                                .flex_shrink_0()
                                .mx(px(20.))
                                .mt(px(12.))
                                .px_4()
                                .py_2p5()
                                .rounded(px(9.))
                                .bg(theme.danger_soft)
                                .border_1()
                                .border_color(theme.danger)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .whitespace_normal()
                                        .text_size(px(12.))
                                        .text_color(theme.danger_hover)
                                        .child(format!(
                                            "本地加密仓库未能加载（已暂停覆盖运行态清单）：{}",
                                            err_msg
                                        )),
                                )
                                .child(
                                    action_button(
                                        "retry-load-vault-btn",
                                        "重试解锁",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .flex_shrink_0()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.retry_load_vault(cx);
                                    })),
                                ),
                        )
                    })
                    .child(
                        div()
                            .id("agentgate-workspace-body")
                            .track_focus(&self.focus_handle)
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .relative()
                            .overflow_hidden()
                            .flex()
                            .flex_col()
                            .child(match self.nav_section {
                                NavSection::Hosts => div()
                                    .id("agentgate-workspace-canvas")
                                    .size_full()
                                    .min_h_0()
                                    .px(px(20.))
                                    .pt(px(18.))
                                    .pb(px(20.))
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_h_0()
                                            .w_full()
                                            .flex()
                                            .flex_row()
                                            .gap(px(16.))
                                            .child(self.render_left_host_list(theme, cx))
                                            .child(if self.batch_mode {
                                                self.render_batch_workspace(theme, cx)
                                                    .into_any_element()
                                            } else {
                                                self.render_right_workspace(theme, cx)
                                                    .into_any_element()
                                            }),
                                    )
                                    .into_any_element(),
                                NavSection::Mcp => {
                                    self.render_mcp_view(theme, cx).into_any_element()
                                }
                                NavSection::Logs => {
                                    self.render_logs_view(theme, cx).into_any_element()
                                }
                                NavSection::Settings => {
                                    self.render_settings_view(theme, cx).into_any_element()
                                }
                                NavSection::About => {
                                    self.render_about_view(theme, cx).into_any_element()
                                }
                            }),
                    ),
            )
            // 全窗口浮层：主机编辑弹窗、二次确认弹窗与悬浮通知
            .when(self.show_host_modal, |root| {
                root.child(self.render_host_modal(theme, cx))
            })
            .when_some(self.pending_confirm.clone(), |root, pending| {
                root.child(self.render_confirm_modal(&pending, theme, cx))
            })
            .when_some(self.status_banner.clone(), |root, (msg, is_err)| {
                root.child(self.render_floating_toast(msg, is_err, theme, cx))
            })
    }
}

/// 渲染 2x3 几何圆点拖拽手柄图标
fn drag_grip_icon(theme: WorkbenchTheme) -> impl IntoElement {
    let dot = || {
        div()
            .size(px(2.5))
            .rounded(px(1.25))
            .bg(theme.text_muted)
            .opacity(0.75)
    };
    div()
        .w(px(10.))
        .h(px(14.))
        .flex()
        .items_center()
        .justify_center()
        .gap(px(2.5))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.5))
                .child(dot())
                .child(dot())
                .child(dot()),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(2.5))
                .child(dot())
                .child(dot())
                .child(dot()),
        )
}

/// 辅助函数：将点序列按斜线走廊 `|x - y| / sqrt(2) >= gap` 切分为多段连续折线并绘制
fn paint_clipped_polyline(
    window: &mut Window,
    pts: &[(f32, f32)],
    center: gpui::Point<gpui::Pixels>,
    scale: f32,
    stroke_width: gpui::Pixels,
    color: gpui::Rgba,
    clip_slash_gap: Option<f32>,
) {
    let mut current_seg: Vec<gpui::Point<gpui::Pixels>> = Vec::new();
    for &(lx, ly) in pts {
        let keep = if let Some(gap) = clip_slash_gap {
            ((lx - ly).abs() * std::f32::consts::FRAC_1_SQRT_2) >= gap
        } else {
            true
        };
        if keep {
            current_seg.push(point(center.x + px(lx * scale), center.y + px(ly * scale)));
        } else if current_seg.len() >= 2 {
            let mut pb = PathBuilder::stroke(stroke_width);
            pb.move_to(current_seg[0]);
            for &pt in &current_seg[1..] {
                pb.line_to(pt);
            }
            if let Ok(path) = pb.build() {
                window.paint_path(path, color);
            }
            current_seg.clear();
        } else {
            current_seg.clear();
        }
    }
    if current_seg.len() >= 2 {
        let mut pb = PathBuilder::stroke(stroke_width);
        pb.move_to(current_seg[0]);
        for &pt in &current_seg[1..] {
            pb.line_to(pt);
        }
        if let Ok(path) = pb.build() {
            window.paint_path(path, color);
        }
    }
}

/// 渲染矢量小眼睛显隐控制图标按钮（is_visible=true 绘制杏仁眼框+空心圆瞳孔，false 绘制分段眼框+斜杠）
fn eye_icon_button(
    id: impl Into<ElementId>,
    is_visible: bool,
    theme: WorkbenchTheme,
) -> Stateful<gpui::Div> {
    let stroke = if is_visible {
        theme.text_primary
    } else {
        theme.text_secondary
    };
    div()
        .id(id)
        .w(px(28.))
        .h(px(26.))
        .rounded(px(5.))
        .border_1()
        .border_color(theme.border)
        .bg(theme.bg_elevated)
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| s.bg(theme.bg_subtle))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let center = bounds.center();
                    // 采用 Lucide 24x24 标准比例（眼宽 20，眼高 14.4，中心圆瞳孔半径 3.3）
                    let scale = 0.74_f32;
                    let sw = px(1.55);
                    let gap = if is_visible { None } else { Some(2.45_f32) };

                    // 上眼睑与下眼睑完整采样（饱满圆润杏仁形）
                    let steps = 40usize;
                    let mut upper = Vec::with_capacity(steps + 1);
                    let mut lower = Vec::with_capacity(steps + 1);
                    for i in 0..=steps {
                        let u = (i as f32) / (steps as f32);
                        let x = -10.0 + 20.0 * u;
                        let y = 7.2 * (u * std::f32::consts::PI).sin();
                        upper.push((x, -y));
                        lower.push((x, y));
                    }
                    paint_clipped_polyline(window, &upper, center, scale, sw, stroke, gap);
                    paint_clipped_polyline(window, &lower, center, scale, sw, stroke, gap);

                    // 中心空心圆瞳孔（半径 3.3）
                    let pupil_steps = 48usize;
                    let r = 3.3_f32;
                    let mut pupil = Vec::with_capacity(pupil_steps + 1);
                    for i in 0..=pupil_steps {
                        // 从 45°（斜线处）开始采样，确保闭眼态下圆弧起止点自然对齐斜线缺口
                        let ang = std::f32::consts::FRAC_PI_4
                            + (i as f32) * std::f32::consts::TAU / (pupil_steps as f32);
                        pupil.push((r * ang.cos(), r * ang.sin()));
                    }
                    paint_clipped_polyline(window, &pupil, center, scale, sw, stroke, gap);

                    // 闭眼态绘制左上到右下贯穿斜杠
                    if !is_visible {
                        let mut slash = PathBuilder::stroke(sw);
                        slash.move_to(point(
                            center.x + px(-8.4 * scale),
                            center.y + px(-8.4 * scale),
                        ));
                        slash.line_to(point(
                            center.x + px(8.4 * scale),
                            center.y + px(8.4 * scale),
                        ));
                        if let Ok(path) = slash.build() {
                            window.paint_path(path, stroke);
                        }
                    }
                },
            )
            .size(px(18.)),
        )
}

/// 渲染非 macOS 平台的最小化 / 最大化 / 关闭窗口图标按钮
pub(super) fn window_ctrl_button(
    id: impl Into<ElementId>,
    symbol: &'static str,
    theme: WorkbenchTheme,
    is_close: bool,
) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .size(px(28.))
        .rounded(px(4.))
        .border_1()
        .border_color(theme.border)
        .bg(theme.bg_elevated)
        .text_color(theme.text_secondary)
        .text_size(px(12.))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .hover(move |s| {
            if is_close {
                s.bg(theme.danger).text_color(rgb(0xffffff))
            } else {
                s.bg(theme.bg_subtle).text_color(theme.text_primary)
            }
        })
        .child(symbol)
}

fn field_label(text: &'static str, theme: WorkbenchTheme) -> impl IntoElement {
    div()
        .text_size(px(12.))
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(theme.text_secondary)
        .child(text)
}

pub(super) fn action_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    theme: WorkbenchTheme,
    enabled: bool,
    danger: bool,
) -> Stateful<gpui::Div> {
    let border_col = if danger { theme.danger } else { theme.border };
    let text_col = if !enabled {
        theme.text_muted
    } else if danger {
        theme.danger_hover
    } else {
        theme.text_primary
    };

    div()
        .id(id)
        .h(px(30.))
        .px_3()
        .rounded(px(5.))
        .border_1()
        .border_color(border_col)
        .bg(theme.bg_elevated)
        .text_color(text_col)
        .text_size(px(12.))
        .flex()
        .items_center()
        .justify_center()
        .when(enabled, |b| {
            b.cursor_pointer().hover(move |s| {
                if danger {
                    s.bg(theme.danger).text_color(rgb(0xffffff))
                } else {
                    s.bg(theme.bg_subtle)
                }
            })
        })
        .when(!enabled, |b| b.opacity(0.45))
        .child(label.into())
}

#[cfg(debug_assertions)]
pub mod live_selftest {
    use super::*;
    use bytes::Bytes;
    use gpui::{
        Application, Bounds, Keystroke, Modifiers, MouseDownEvent, MouseMoveEvent, MouseUpEvent,
        TitlebarOptions, WindowBounds, WindowKind, WindowOptions, size,
    };
    use russh::keys::ssh_key::{Algorithm, PublicKey};
    use russh::server::{Auth, Msg as ServerMsg, Session as ServerSession, VerifiedPublicKey};
    use russh::{Channel, ChannelId, Pty, server};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    struct LiveProbeUpstreamServer {
        expected_user: String,
        expected_password: String,
        expected_pubkey: Option<PublicKey>,
        chan_modes: HashMap<ChannelId, String>,
        chan_stdin_bytes: HashMap<ChannelId, usize>,
    }

    impl server::Handler for LiveProbeUpstreamServer {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == self.expected_user && password == self.expected_password {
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
            if user == self.expected_user
                && self
                    .expected_pubkey
                    .as_ref()
                    .is_some_and(|pk| pk == key.public_key)
            {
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

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            self.chan_modes.insert(channel, "shell".to_string());
            let _ = session.channel_success(channel);
            let _ = session
                .handle()
                .data(channel, Bytes::from("LIVE_PTY_READY> "))
                .await;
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
            match cmd.as_str() {
                "sink_count" => {
                    self.chan_modes.insert(channel, "sink_count".to_string());
                    self.chan_stdin_bytes.insert(channel, 0);
                }
                "big_stdout" => {
                    tokio::spawn(async move {
                        let chunk = Bytes::from(vec![b'A'; 16384]);
                        for _ in 0..32 {
                            if handle.data(channel, chunk.clone()).await.is_err() {
                                return;
                            }
                        }
                        let _ = handle.exit_status_request(channel, 0).await;
                        let _ = handle.eof(channel).await;
                        let _ = handle.close(channel).await;
                    });
                }
                "stderr_and_exit_42" => {
                    let _ = handle.data(channel, Bytes::from("OUT_LINE\n")).await;
                    let _ = handle
                        .extended_data(channel, 1, Bytes::from("ERR_LINE\n"))
                        .await;
                    let _ = handle.exit_status_request(channel, 42).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                }
                _ => {
                    let reply = format!("EXEC_OK:{}\n", cmd);
                    let _ = handle.data(channel, Bytes::from(reply)).await;
                    let _ = handle.exit_status_request(channel, 0).await;
                    let _ = handle.eof(channel).await;
                    let _ = handle.close(channel).await;
                }
            }
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel: ChannelId,
            name: &str,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if name == "echo_subsys" {
                let _ = session.channel_success(channel);
                let handle = session.handle();
                let _ = handle.data(channel, Bytes::from("SUBSYS_OK\n")).await;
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
            match self.chan_modes.get(&channel).map(String::as_str) {
                Some("sink_count") => {
                    *self.chan_stdin_bytes.entry(channel).or_insert(0) += data.len();
                }
                Some("shell") => {
                    let s = String::from_utf8_lossy(data);
                    let handle = session.handle();
                    let _ = handle
                        .data(channel, Bytes::from(format!("PTY_ECHO:{}", s)))
                        .await;
                    if s.contains("exit") {
                        let _ = handle.exit_status_request(channel, 0).await;
                        let _ = handle.eof(channel).await;
                        let _ = handle.close(channel).await;
                    }
                }
                _ => {}
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            session: &mut ServerSession,
        ) -> Result<(), Self::Error> {
            if self.chan_modes.get(&channel).map(String::as_str) == Some("sink_count") {
                let total = self.chan_stdin_bytes.get(&channel).copied().unwrap_or(0);
                let handle = session.handle();
                let _ = handle
                    .data(channel, Bytes::from(format!("STDIN_BYTES:{}\n", total)))
                    .await;
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            }
            Ok(())
        }
    }

    pub fn run_live_workbench_selftest() {
        let temp_root: PathBuf =
            std::env::temp_dir().join(format!("agentgate-selftest-{}", Uuid::new_v4().simple()));
        let data_dir = temp_root.join("agentgate_data");
        let autostart_dir = temp_root.join("autostart");
        std::fs::create_dir_all(&data_dir).expect("mkdir data");
        std::fs::create_dir_all(&autostart_dir).expect("mkdir autostart");
        unsafe {
            std::env::set_var("AGENTGATE_DATA_DIR", &data_dir);
            std::env::set_var("AGENTGATE_AUTOSTART_DIR", &autostart_dir);
            std::env::set_var("AGENTGATE_DEMO_SEED", "1");
        }

        let upstream_client_priv =
            PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("upstream client key");
        let upstream_client_pub = upstream_client_priv.public_key().clone();
        let upstream_client_pem = upstream_client_priv
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .expect("upstream client pem")
            .to_string();

        // 启动真实上游模拟 SSH 服务器 + 慢速 Tarpit 端口（用于测试模态框关闭后异步回调串台）
        let rt_handle = global_tokio_runtime();
        let (remote_port, tarpit_port) = rt_handle.block_on(async {
            let remote_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind remote");
            let r_port = remote_listener.local_addr().unwrap().port();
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
                    let exp_pub = upstream_client_pub.clone();
                    tokio::spawn(async move {
                        let handler = LiveProbeUpstreamServer {
                            expected_user: "real_ops_admin".to_string(),
                            expected_password: "RealUpstreamSecret#2026".to_string(),
                            expected_pubkey: Some(exp_pub),
                            chan_modes: HashMap::new(),
                            chan_stdin_bytes: HashMap::new(),
                        };
                        let _ = server::run_stream(cfg, socket, handler).await;
                    });
                }
            });

            let tarpit_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tarpit");
            let t_port = tarpit_listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((socket, _)) = tarpit_listener.accept().await {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(350)).await;
                        drop(socket);
                    });
                }
            });

            (r_port, t_port)
        });

        let findings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let findings_ref = findings.clone();
        let temp_path = temp_root.clone();

        Application::new().run(move |cx: &mut App| {
            register_workbench_keys(cx);
            cx.activate(true);
            let orig_clipboard = cx.read_from_clipboard().and_then(|c| c.text());

            let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
            let win_handle = cx
                .open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        window_min_size: Some(size(px(1040.0), px(680.0))),
                        titlebar: Some(TitlebarOptions {
                            title: Some("AgentGate-LiveTest".into()),
                            appears_transparent: false,
                            traffic_light_position: None,
                        }),
                        focus: true,
                        show: true,
                        kind: WindowKind::Normal,
                        is_movable: true,
                        is_resizable: true,
                        is_minimizable: true,
                        ..Default::default()
                    },
                    |window, cx| cx.new(|cx| AgentGateWorkbench::new(window, cx)),
                )
                .expect("open live GPUI window");

            let entity = win_handle.entity(cx).expect("workbench entity");
            let findings_inner = findings_ref.clone();

            cx.spawn(async move |cx| {
                let record = |msg: String| {
                    println!("{}", msg);
                    findings_inner.lock().unwrap().push(msg);
                };

                // 等待首次渲染与异步启动完成
                cx.background_executor()
                    .timer(Duration::from_millis(550))
                    .await;

                // === Phase 1: 启动状态、Demo Seed 与顶栏布局边界 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    let vp = window.viewport_size();
                    record(format!(
                        "[INFO] Phase 1 viewport = {:?}, hosts = {}",
                        vp,
                        this.hosts.len()
                    ));
                    if let Some((msg, is_err)) = &this.status_banner {
                        if *is_err {
                            record(format!(
                                "[FAIL] Phase 1 startup status_banner has error: {}",
                                msg
                            ));
                        } else {
                            record(format!("[PASS] Phase 1 startup status_banner ok: {}", msg));
                        }
                    }
                    let running_codes: Vec<String> = this
                        .hosts
                        .iter()
                        .filter(|h| {
                            this.runtimes
                                .get(&h.id)
                                .is_some_and(|r| r.status.is_running())
                        })
                        .map(|h| h.codename.clone())
                        .collect();
                    if running_codes.len() != 1 {
                        record(format!(
                            "[FAIL] Phase 1 demo_seed expected only h1 running, but running = {:?}",
                            running_codes
                        ));
                    } else {
                        record(format!(
                            "[PASS] Phase 1 demo_seed running hosts = {:?}",
                            running_codes
                        ));
                    }
                    if let Some(sb) = this.search_input.read(cx).last_bounds() {
                        record(format!("[INFO] Phase 1 search_input bounds = {:?}", sb));
                    } else {
                        record("[FAIL] Phase 1 search_input did not paint bounds".to_string());
                    }

                    // 1b: 验证在未点击任何输入框前打开确认弹窗，直接按 Esc 即可关闭弹窗（焦点链完整性验证）
                    let h1 = this.hosts[0].clone();
                    this.request_confirmation(
                        PendingAction::CopyAgentConfig {
                            id: h1.id,
                            codename: h1.codename.clone(),
                            format: CopyFormat::AgentPromptCard,
                        },
                        cx,
                    );
                });

                let any_win_init: gpui::AnyWindowHandle = win_handle.into();
                let _ = any_win_init.update(cx, |_, window, cx| {
                    let _ = window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx);
                });

                let _ = win_handle.update(cx, |this, window, cx| {
                    if this.pending_confirm.is_none() {
                        record(
                            "[PASS] Phase 1b Escape dismissed confirm modal without prior input click"
                                .to_string(),
                        );
                    } else {
                        record(
                            "[FAIL] Phase 1b Escape failed to dismiss confirm modal without prior input click"
                                .to_string(),
                        );
                        this.pending_confirm = None;
                    }

                    // 打开主机编辑弹窗进入 Phase 2
                    let h1 = this.hosts[0].clone();
                    this.populate_form_from_host(&h1, cx);
                    this.show_host_modal = true;
                    let fh = this.form_codename.read(cx).focus_handle(cx);
                    window.focus(&fh);
                    crate::tray::platform_set_window_visible(true);
                    window.activate_window();
                    cx.notify();
                    window.refresh();
                });

                for _ in 0..12 {
                    cx.background_executor()
                        .timer(Duration::from_millis(60))
                        .await;
                    let painted = win_handle
                        .update(cx, |this, window, cx| {
                            if this.form_codename.read(cx).last_bounds().is_some() {
                                true
                            } else {
                                crate::tray::platform_set_window_visible(true);
                                cx.activate(true);
                                window.activate_window();
                                cx.notify();
                                window.refresh();
                                false
                            }
                        })
                        .unwrap_or(false);
                    if painted {
                        break;
                    }
                }

                // === Phase 2: 实机窗口鼠标单击/双击/三击全选 + 抖动容错 + Cmd+C ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    let (target_field, cb, is_modal_field) =
                        if let Some(cb) = this.form_codename.read(cx).last_bounds() {
                            (this.form_codename.clone(), cb, true)
                        } else if let Some(sb) = this.search_input.read(cx).last_bounds() {
                            this.search_input
                                .update(cx, |f, cx| f.set_text("cobalt-nexus-01", cx));
                            (this.search_input.clone(), sb, false)
                        } else {
                            record("[FAIL] Phase 2 input last_bounds is None".to_string());
                            return;
                        };
                    record(format!("[INFO] Phase 2 input bounds = {:?}", cb));

                    if is_modal_field {
                        // 检查模态框外边距（窗口宽 1280，模态框宽 680 居中，左右应 > 280px 且 < 1000px）
                        if cb.left() < px(280.) || cb.right() > px(1000.) {
                            record(format!(
                                "[FAIL] Phase 2 form_codename outside expected centered modal margins: {:?}",
                                cb
                            ));
                        } else {
                            record("[PASS] Phase 2 modal input outer margins verified".to_string());
                        }
                    }

                    let click_pt = gpui::point(cb.left() + px(8.), cb.center().y);

                    // 1) 单击
                    target_field.update(cx, |f, cx| {
                        f.on_mouse_down(
                            &MouseDownEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 1,
                                first_mouse: false,
                            },
                            window,
                            cx,
                        );
                        f.on_mouse_up(
                            &MouseUpEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 1,
                            },
                            window,
                            cx,
                        );
                    });
                    let r1 = target_field.read(cx).selected_range();
                    if r1.is_empty() && r1.start > 0 && r1.start < 15 {
                        record(format!("[PASS] Phase 2 single-click placed cursor at {:?}", r1));
                    } else {
                        record(format!("[FAIL] Phase 2 single-click unexpected range {:?}", r1));
                    }

                    // 2) 双击 + 2px 抖动（应选中首词 "cobalt" = 0..6）
                    target_field.update(cx, |f, cx| {
                        f.on_mouse_down(
                            &MouseDownEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 2,
                                first_mouse: false,
                            },
                            window,
                            cx,
                        );
                        f.on_mouse_move(
                            &MouseMoveEvent {
                                position: gpui::point(click_pt.x + px(2.), click_pt.y + px(1.)),
                                pressed_button: Some(MouseButton::Left),
                                modifiers: Modifiers::default(),
                            },
                            window,
                            cx,
                        );
                        f.on_mouse_up(
                            &MouseUpEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 2,
                            },
                            window,
                            cx,
                        );
                    });
                    let r2 = target_field.read(cx).selected_range();
                    if r2 == (0..6) {
                        record("[PASS] Phase 2 double-click + jitter selected 'cobalt' (0..6)".to_string());
                    } else {
                        record(format!("[FAIL] Phase 2 double-click expected 0..6, got {:?}", r2));
                    }

                    // 3) 三击 + 6px 鼠标抖动（必须全选整个 "cobalt-nexus-01" = 0..15）
                    target_field.update(cx, |f, cx| {
                        f.on_mouse_down(
                            &MouseDownEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 3,
                                first_mouse: false,
                            },
                            window,
                            cx,
                        );
                        f.on_mouse_move(
                            &MouseMoveEvent {
                                position: gpui::point(click_pt.x + px(6.), click_pt.y - px(2.)),
                                pressed_button: Some(MouseButton::Left),
                                modifiers: Modifiers::default(),
                            },
                            window,
                            cx,
                        );
                        f.on_mouse_up(
                            &MouseUpEvent {
                                button: MouseButton::Left,
                                position: click_pt,
                                modifiers: Modifiers::default(),
                                click_count: 3,
                            },
                            window,
                            cx,
                        );
                    });
                    let r3 = target_field.read(cx).selected_range();
                    let full_len = target_field.read(cx).text().len();
                    if r3 == (0..full_len) && full_len == 15 {
                        record("[PASS] Phase 2 triple-click + jitter selected ALL (0..15)".to_string());
                    } else {
                        record(format!(
                            "[FAIL] Phase 2 triple-click expected 0..{}, got {:?}",
                            full_len, r3
                        ));
                    }

                    // 5) 缩放窗口至最小尺寸 1040x680 验证不崩溃
                    window.resize(size(px(1040.0), px(680.0)));
                    window.refresh();
                });

                // 4) 在不持有 AgentGateWorkbench 借用的窗口上下文中派发真实按键 Cmd+C
                let any_win: gpui::AnyWindowHandle = win_handle.into();
                let _ = any_win.update(cx, |_, window, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string("__INIT__".to_string()));
                    let _ = window.dispatch_keystroke(Keystroke::parse("cmd-c").unwrap(), cx);
                    let clip_after = cx.read_from_clipboard().and_then(|c| c.text());
                    if clip_after.as_deref() == Some("cobalt-nexus-01") {
                        record("[PASS] Phase 2 Cmd+C copied triple-click selection".to_string());
                    } else {
                        record(format!(
                            "[FAIL] Phase 2 Cmd+C clipboard = {:?}",
                            clip_after
                        ));
                    }
                });

                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;

                // === Phase 3: 模态框 Esc 关闭状态清理与慢速测试串台检查 ===
                let _ = win_handle.update(cx, |this, _window, cx| {
                    this.search_input.update(cx, |f, cx| f.set_text("", cx));
                    let mut tarpit_host = this.hosts[0].clone();
                    tarpit_host.real_host = "127.0.0.1".to_string();
                    tarpit_host.real_port = tarpit_port;
                    tarpit_host.proxy = ProxyConfig::None;
                    this.form_test_ok = Some("上次残留成功提示".to_string());
                    this.spawn_test_upstream(tarpit_host, true, cx);
                });

                let _ = any_win.update(cx, |_, window, cx| {
                    // 按 Esc 关闭编辑弹窗
                    let _ = window.dispatch_keystroke(Keystroke::parse("escape").unwrap(), cx);
                });

                let _ = win_handle.update(cx, |this, _window, cx| {
                    if this.show_host_modal {
                        record("[FAIL] Phase 3 Escape did not close host modal".to_string());
                    }
                    if this.form_testing || this.form_test_ok.is_some() {
                        record(format!(
                            "[FAIL] Phase 3 Escape left stale modal state: form_testing={}, form_test_ok={:?}",
                            this.form_testing, this.form_test_ok
                        ));
                    } else {
                        record("[PASS] Phase 3 Escape cleaned modal test state".to_string());
                    }

                    // 立即点击「+ 新建」打开新表单，等待刚才 350ms 的 tarpit 测试返回
                    this.reset_form_for_new_host(cx);
                    this.show_host_modal = true;
                    cx.notify();
                });

                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;

                let _ = win_handle.update(cx, |this, _window, cx| {
                    if let Some(leaked_err) = &this.form_error {
                        record(format!(
                            "[FAIL] Phase 3 stale upstream test leaked error into newly opened modal: {}",
                            leaked_err
                        ));
                    } else {
                        record("[PASS] Phase 3 no stale upstream test leakage into new modal".to_string());
                    }
                    this.show_host_modal = false;
                    cx.notify();
                });

                // === Phase 4: 固定端口 Stop -> 立即 Start 及运行中重复 Start 竞态测试 ===
                let probe_port = RelayHost::allocate_free_local_port("127.0.0.1");
                let probe_pwd = "ProbeLocalPwd-2026-AbcXyz".to_string();
                let probe_id = Uuid::new_v4();
                let probe_host = RelayHost {
                    id: probe_id,
                    codename: "live-probe-01".to_string(),
                    label: "实机探针节点".to_string(),
                    group: "Probe/Core".to_string(),
                    termius_host_id: None,
                    local_bind_host: "127.0.0.1".to_string(),
                    local_port: probe_port,
                    agent_password: probe_pwd.clone(),
                    real_host: "127.0.0.1".to_string(),
                    real_port: remote_port,
                    real_user: "real_ops_admin".to_string(),
                    real_auth: RealAuthConfig::Password {
                        password: "RealUpstreamSecret#2026".to_string(),
                    },
                    proxy: ProxyConfig::None,
                    agent_auth_mode: AgentAuthMode::EphemeralPassword,
                    dedicated_key_openssh_pem: None,
                    pinned_host_key_openssh: None,
                    created_at: RelayHost::now_str(),
                    updated_at: RelayHost::now_str(),
                };

                let _ = entity.update(cx, |this, cx| {
                    this.execute_confirmed_action(
                        PendingAction::SaveHost {
                            host: Box::new(probe_host.clone()),
                            is_new: true,
                        },
                        cx,
                    );
                    this.execute_confirmed_action(
                        PendingAction::StartRelay {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                        },
                        cx,
                    );
                });

                cx.background_executor()
                    .timer(Duration::from_millis(300))
                    .await;

                // 执行 StopRelay 紧接着立即 StartRelay（同固定端口 probe_port）
                let _ = entity.update(cx, |this, cx| {
                    this.execute_confirmed_action(
                        PendingAction::StopRelay {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                            local_port: probe_port,
                        },
                        cx,
                    );
                    this.execute_confirmed_action(
                        PendingAction::StartRelay {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                        },
                        cx,
                    );
                });

                // 等待超过 80ms 轮询周期，观察旧实例的 RelayEvent::Stopped 是否误杀新实例！
                cx.background_executor()
                    .timer(Duration::from_millis(350))
                    .await;

                let mut key_path_opt: Option<String> = None;
                let _ = entity.update(cx, |this, _cx| {
                    let rt = this.runtimes.get(&probe_id).cloned().unwrap_or_default();
                    let has_ctrl = this.controls.contains_key(&probe_id);
                    key_path_opt = rt.dedicated_key_path.clone();
                    if rt.status.is_running() && has_ctrl {
                        record(format!(
                            "[PASS] Phase 4 fixed-port Stop->Start stayed Running on :{}",
                            probe_port
                        ));
                    } else {
                        record(format!(
                            "[FAIL] Phase 4 fixed-port Stop->Start broken! status={:?}, has_ctrl={}",
                            rt.status, has_ctrl
                        ));
                    }
                });

                // 若 Phase 4 被误杀，再重新启动一次以便继续执行 Phase 5~7 协议实测
                let need_restart = entity
                    .read_with(cx, |this, _| !this.controls.contains_key(&probe_id))
                    .unwrap_or(false);
                if need_restart {
                    let _ = entity.update(cx, |this, cx| {
                        this.execute_confirmed_action(
                            PendingAction::StartRelay {
                                id: probe_id,
                                codename: "live-probe-01".to_string(),
                            },
                            cx,
                        );
                    });
                    cx.background_executor()
                        .timer(Duration::from_millis(300))
                        .await;
                }

                // === Phase 5 & 6: 调用系统真实 /usr/bin/ssh 执行全矩阵实测 ===
                let askpass_script = temp_path.join("askpass.sh");
                std::fs::write(
                    &askpass_script,
                    format!("#!/bin/sh\necho '{}'\n", probe_pwd),
                )
                .expect("write askpass");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(
                        &askpass_script,
                        std::fs::Permissions::from_mode(0o700),
                    )
                    .expect("chmod askpass");
                }

                let key_path_str = key_path_opt.unwrap_or_default();
                let key_path_str2 = key_path_str.clone();
                let askpass_str = askpass_script.to_string_lossy().to_string();
                let askpass_str2 = askpass_str.clone();

                let ssh_results = global_tokio_runtime()
                    .spawn_blocking(move || {
                        let mut logs = Vec::new();

                        // 5a: 默认密码认证 (SSH_ASKPASS_REQUIRE=force, PubkeyAuthentication=no)
                        let out_pwd = std::process::Command::new("ssh")
                            .env("SSH_ASKPASS", &askpass_str)
                            .env("SSH_ASKPASS_REQUIRE", "force")
                            .env("DISPLAY", ":0")
                            .args([
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "PubkeyAuthentication=no",
                                "-o",
                                "ConnectTimeout=5",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_pwd",
                            ])
                            .output()
                            .expect("ssh pwd");
                        if out_pwd.status.success()
                            && String::from_utf8_lossy(&out_pwd.stdout).trim() == "EXEC_OK:hello_pwd"
                        {
                            logs.push("[PASS] Phase 5a real /usr/bin/ssh password auth via SSH_ASKPASS".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 5a ssh password auth failed: status={}, stdout={:?}, stderr={:?}",
                                out_pwd.status,
                                String::from_utf8_lossy(&out_pwd.stdout),
                                String::from_utf8_lossy(&out_pwd.stderr)
                            ));
                        }

                        // 5b: 强制 keyboard-interactive 认证（模拟 MobaXterm / PAM 客户端）
                        let out_kbd = std::process::Command::new("ssh")
                            .env("SSH_ASKPASS", &askpass_str)
                            .env("SSH_ASKPASS_REQUIRE", "force")
                            .env("DISPLAY", ":0")
                            .args([
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "PreferredAuthentications=keyboard-interactive",
                                "-o",
                                "ConnectTimeout=5",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_kbd",
                            ])
                            .output()
                            .expect("ssh kbd");
                        if out_kbd.status.success()
                            && String::from_utf8_lossy(&out_kbd.stdout).trim() == "EXEC_OK:hello_kbd"
                        {
                            logs.push("[PASS] Phase 5b real /usr/bin/ssh keyboard-interactive auth".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 5b ssh keyboard-interactive auth rejected (MethodSet missing KeyboardInteractive?): stderr={:?}",
                                String::from_utf8_lossy(&out_kbd.stderr)
                            ));
                        }

                        // 5c: EphemeralPassword 模式下，专用密钥登录必须被强制拒绝（验证 AgentAuthMode 严格互斥）
                        let out_key_blocked = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_key_blocked",
                            ])
                            .output()
                            .expect("ssh key blocked check");
                        if !out_key_blocked.status.success() {
                            logs.push(
                                "[PASS] Phase 5c EphemeralPassword mode strictly rejected dedicated key auth"
                                    .to_string(),
                            );
                        } else {
                            logs.push(
                                "[FAIL] Phase 5c EphemeralPassword mode unexpectedly accepted dedicated key"
                                    .to_string(),
                            );
                        }

                        logs
                    })
                    .await
                    .expect("join ssh phase5 probe");

                for line in ssh_results {
                    record(line);
                }

                // 切换为 DedicatedKey 模式后再验证密码被拒绝 + 专用密钥全套通道（6a..7a）
                let _ = entity.update(cx, |this, cx| {
                    this.execute_confirmed_action(
                        PendingAction::ToggleAgentAuthMode {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                            target_mode: AgentAuthMode::DedicatedKey,
                        },
                        cx,
                    );
                });

                let ssh_key_results = global_tokio_runtime()
                    .spawn_blocking(move || {
                        let mut logs = Vec::new();
                        let key_path_str = key_path_str2;

                        // 6a-guard: DedicatedKey 模式下，临时密码登录必须被强制拒绝
                        let out_pwd_blocked = std::process::Command::new("ssh")
                            .env("SSH_ASKPASS", &askpass_str2)
                            .env("SSH_ASKPASS_REQUIRE", "force")
                            .env("DISPLAY", ":0")
                            .args([
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "PubkeyAuthentication=no",
                                "-o",
                                "ConnectTimeout=5",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_pwd_blocked",
                            ])
                            .output()
                            .expect("ssh pwd blocked check");
                        if !out_pwd_blocked.status.success() {
                            logs.push(
                                "[PASS] Phase 6a-guard DedicatedKey mode strictly rejected password auth"
                                    .to_string(),
                            );
                        } else {
                            logs.push(
                                "[FAIL] Phase 6a-guard DedicatedKey mode unexpectedly accepted password"
                                    .to_string(),
                            );
                        }

                        // 6a: DedicatedKey 模式下专用 Ed25519 密钥认证通过
                        let out_key = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_key",
                            ])
                            .output()
                            .expect("ssh key");
                        if out_key.status.success()
                            && String::from_utf8_lossy(&out_key.stdout).trim() == "EXEC_OK:hello_key"
                        {
                            logs.push("[PASS] Phase 6a real /usr/bin/ssh dedicated key auth".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6a ssh key auth failed: stderr={:?}",
                                String::from_utf8_lossy(&out_key.stderr)
                            ));
                        }

                        // 6b: 512KB 大数据流 stdin 管道写入 + EOF 传递测试
                        use std::io::Write;
                        let mut child_in = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "sink_count",
                            ])
                            .stdin(std::process::Stdio::piped())
                            .stdout(std::process::Stdio::piped())
                            .stderr(std::process::Stdio::piped())
                            .spawn()
                            .expect("spawn ssh sink_count");
                        let payload = vec![b'X'; 524_288];
                        if let Some(mut stdin) = child_in.stdin.take() {
                            let _ = stdin.write_all(&payload);
                        }
                        let out_sink = child_in.wait_with_output().expect("wait sink_count");
                        let sink_stdout = String::from_utf8_lossy(&out_sink.stdout).trim().to_string();
                        if out_sink.status.success() && sink_stdout == "STDIN_BYTES:524288" {
                            logs.push("[PASS] Phase 6b 512KB piped stdin + EOF flow control".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6b 512KB piped stdin failed: status={}, stdout={:?}, stderr={:?}",
                                out_sink.status,
                                sink_stdout,
                                String::from_utf8_lossy(&out_sink.stderr)
                            ));
                        }

                        // 6c: 512KB 大数据流 stdout 下行读取测试
                        let out_big = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "big_stdout",
                            ])
                            .output()
                            .expect("ssh big_stdout");
                        if out_big.status.success() && out_big.stdout.len() == 524_288 {
                            logs.push("[PASS] Phase 6c 512KB upstream stdout streaming".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6c 512KB stdout expected 524288 bytes, got {} (status={})",
                                out_big.stdout.len(),
                                out_big.status
                            ));
                        }

                        // 6d: stdout / stderr 通道分离与非零退出码 42 透传
                        let out_err42 = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "LogLevel=ERROR",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "stderr_and_exit_42",
                            ])
                            .output()
                            .expect("ssh exit 42");
                        if out_err42.status.code() == Some(42)
                            && out_err42.stdout == b"OUT_LINE\n"
                            && String::from_utf8_lossy(&out_err42.stderr).contains("ERR_LINE")
                        {
                            logs.push("[PASS] Phase 6d stdout/stderr separation & exit code 42".to_string());
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6d exit42 mismatch: code={:?}, stdout={:?}, stderr={:?}",
                                out_err42.status.code(),
                                String::from_utf8_lossy(&out_err42.stdout),
                                String::from_utf8_lossy(&out_err42.stderr)
                            ));
                        }

                        // 6e: direct-tcpip (-W) 与 tcpip-forward (-R) 端口转发拦截测试
                        let out_fwd_w = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "ConnectTimeout=5",
                                "-W",
                                "127.0.0.1:80",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                            ])
                            .output()
                            .expect("ssh -W");
                        let out_fwd_r = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "ExitOnForwardFailure=yes",
                                "-R",
                                "0:127.0.0.1:80",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "hello_r",
                            ])
                            .output()
                            .expect("ssh -R");
                        if !out_fwd_w.status.success() && !out_fwd_r.status.success() {
                            logs.push(
                                "[PASS] Phase 6e direct-tcpip (-W) & tcpip-forward (-R) blocked as expected"
                                    .to_string(),
                            );
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6e port forwarding was not blocked: -W={}, -R={}",
                                out_fwd_w.status, out_fwd_r.status
                            ));
                        }

                        // 6f: 子系统透传与不存在子系统快速返回 CHANNEL_FAILURE（不卡死）测试
                        let out_sub_ok = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "-s",
                                "live-probe-01@127.0.0.1",
                                "echo_subsys",
                            ])
                            .output()
                            .expect("ssh -s echo_subsys");
                        let out_sub_bad = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &key_path_str,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "-s",
                                "live-probe-01@127.0.0.1",
                                "nonexistent_subsys",
                            ])
                            .output()
                            .expect("ssh -s nonexistent_subsys");
                        if out_sub_ok.status.success()
                            && String::from_utf8_lossy(&out_sub_ok.stdout).trim() == "SUBSYS_OK"
                            && !out_sub_bad.status.success()
                        {
                            logs.push(
                                "[PASS] Phase 6f subsystem success & fast CHANNEL_FAILURE propagation"
                                    .to_string(),
                            );
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 6f subsystem mismatch: ok=({},{:?}), bad={}",
                                out_sub_ok.status,
                                String::from_utf8_lossy(&out_sub_ok.stdout),
                                out_sub_bad.status
                            ));
                        }

                        // 7a: 真实伪终端交互式 Shell (`ssh -tt`) 测试
                        let pty_py = r#"
import os, pty, select, subprocess, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execvp("ssh", [
        "ssh", "-tt",
        "-i", sys.argv[1],
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "LogLevel=ERROR",
        "-p", sys.argv[2],
        "live-probe-01@127.0.0.1"
    ])
buf = b""
sent = False
deadline = time.time() + 5.0
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.1)
    if r:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if (not sent) and b"LIVE_PTY_READY>" in buf:
            os.write(fd, b"ping_pty_ok\nexit\n")
            sent = True
    wpid, status = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        break
os.close(fd)
sys.stdout.buffer.write(buf)
"#;
                        let out_pty = std::process::Command::new("python3")
                            .args(["-c", pty_py, &key_path_str, &probe_port.to_string()])
                            .output()
                            .expect("python3 pty ssh -tt");
                        let pty_str = String::from_utf8_lossy(&out_pty.stdout);
                        if out_pty.status.success()
                            && pty_str.contains("LIVE_PTY_READY>")
                            && pty_str.contains("PTY_ECHO:ping_pty_ok")
                        {
                            logs.push(
                                "[PASS] Phase 7a real interactive PTY terminal (`ssh -tt`) session"
                                    .to_string(),
                            );
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 7a interactive PTY failed: status={}, out={:?}, err={:?}",
                                out_pty.status,
                                pty_str,
                                String::from_utf8_lossy(&out_pty.stderr)
                            ));
                        }

                        logs
                    })
                    .await
                    .expect("join ssh probe");

                for line in ssh_key_results {
                    record(line);
                }

                // === Phase 7b: 热轮换专用密钥（DedicatedKey 模式）与临时密码（EphemeralPassword 模式） ===
                let old_pwd = probe_pwd.clone();
                let mut rotated_pwd = String::new();
                let mut rotated_key_path = String::new();
                let old_key_copy = temp_path.join("old_agent_key");
                if let Some(existing_kp) = entity
                    .read_with(cx, |this, _| {
                        this.runtimes
                            .get(&probe_id)
                            .and_then(|r| r.dedicated_key_path.clone())
                    })
                    .ok()
                    .flatten()
                {
                    let _ = std::fs::copy(&existing_kp, &old_key_copy);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &old_key_copy,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                }

                // 先在 DedicatedKey 模式下轮换专用密钥并验证旧密钥失效、新密钥通过
                let _ = entity.update(cx, |this, cx| {
                    this.execute_confirmed_action(
                        PendingAction::RotateCredentials {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                            mode: AgentAuthMode::DedicatedKey,
                        },
                        cx,
                    );
                    if let Some(rt) = this.runtimes.get(&probe_id) {
                        rotated_key_path = rt.dedicated_key_path.clone().unwrap_or_default();
                    }
                });

                let old_key_s = old_key_copy.to_string_lossy().to_string();
                let (old_k_ok, new_k_ok) = global_tokio_runtime()
                    .spawn_blocking(move || {
                        let old_k = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &old_key_s,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "old_key_check",
                            ])
                            .output()
                            .expect("old key ssh");
                        let new_k = std::process::Command::new("ssh")
                            .args([
                                "-i",
                                &rotated_key_path,
                                "-o",
                                "IdentitiesOnly=yes",
                                "-o",
                                "BatchMode=yes",
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "new_key_check",
                            ])
                            .output()
                            .expect("new key ssh");
                        (old_k.status.success(), new_k.status.success())
                    })
                    .await
                    .expect("join key rot check");

                // 再切回 EphemeralPassword 模式并轮换临时密码，验证旧密码失效、新密码通过
                let _ = entity.update(cx, |this, cx| {
                    this.execute_confirmed_action(
                        PendingAction::ToggleAgentAuthMode {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                            target_mode: AgentAuthMode::EphemeralPassword,
                        },
                        cx,
                    );
                    this.execute_confirmed_action(
                        PendingAction::RotateCredentials {
                            id: probe_id,
                            codename: "live-probe-01".to_string(),
                            mode: AgentAuthMode::EphemeralPassword,
                        },
                        cx,
                    );
                    if let Some(h) = this.hosts.iter().find(|h| h.id == probe_id) {
                        rotated_pwd = h.agent_password.clone();
                    }
                });

                let new_askpass = temp_path.join("askpass_new.sh");
                std::fs::write(&new_askpass, format!("#!/bin/sh\necho '{}'\n", rotated_pwd))
                    .expect("write new askpass");
                let old_askpass = temp_path.join("askpass_old.sh");
                std::fs::write(&old_askpass, format!("#!/bin/sh\necho '{}'\n", old_pwd))
                    .expect("write old askpass");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &new_askpass,
                        std::fs::Permissions::from_mode(0o700),
                    );
                    let _ = std::fs::set_permissions(
                        &old_askpass,
                        std::fs::Permissions::from_mode(0o700),
                    );
                }
                let old_askpass_s = old_askpass.to_string_lossy().to_string();
                let new_askpass_s = new_askpass.to_string_lossy().to_string();

                let rot_logs = global_tokio_runtime()
                    .spawn_blocking(move || {
                        let mut logs = Vec::new();
                        let old_p = std::process::Command::new("ssh")
                            .env("SSH_ASKPASS", &old_askpass_s)
                            .env("SSH_ASKPASS_REQUIRE", "force")
                            .env("DISPLAY", ":0")
                            .args([
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "PubkeyAuthentication=no",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "old_pwd_check",
                            ])
                            .output()
                            .expect("old pwd ssh");
                        let new_p = std::process::Command::new("ssh")
                            .env("SSH_ASKPASS", &new_askpass_s)
                            .env("SSH_ASKPASS_REQUIRE", "force")
                            .env("DISPLAY", ":0")
                            .args([
                                "-o",
                                "StrictHostKeyChecking=no",
                                "-o",
                                "UserKnownHostsFile=/dev/null",
                                "-o",
                                "PubkeyAuthentication=no",
                                "-p",
                                &probe_port.to_string(),
                                "live-probe-01@127.0.0.1",
                                "new_pwd_check",
                            ])
                            .output()
                            .expect("new pwd ssh");
                        if !old_p.status.success()
                            && new_p.status.success()
                            && !old_k_ok
                            && new_k_ok
                        {
                            logs.push(
                                "[PASS] Phase 7b live password & Ed25519 key hot-rotation invalidated old creds immediately"
                                    .to_string(),
                            );
                        } else {
                            logs.push(format!(
                                "[FAIL] Phase 7b credential rotation mismatch: old_p={}, new_p={}, old_k_ok={}, new_k_ok={}",
                                old_p.status, new_p.status, old_k_ok, new_k_ok
                            ));
                        }
                        logs
                    })
                    .await
                    .expect("join rot check");

                for line in rot_logs {
                    record(line);
                }

                // === Phase 7c: 验证弹窗「测试连接」TOFU 公钥直接带入新建主机 + AES-GCM 磁盘重载一致性 ===
                let _ = win_handle.update(cx, |this, _window, cx| {
                    this.reset_form_for_new_host(cx);
                    this.show_host_modal = true;
                    this.form_codename
                        .update(cx, |f, cx| f.set_text("modal-tofu-02", cx));
                    this.form_real_host
                        .update(cx, |f, cx| f.set_text("127.0.0.1", cx));
                    this.form_real_port
                        .update(cx, |f, cx| f.set_text(remote_port.to_string(), cx));
                    this.form_real_user
                        .update(cx, |f, cx| f.set_text("real_ops_admin", cx));
                    this.form_real_secret
                        .update(cx, |f, cx| f.set_text("RealUpstreamSecret#2026", cx));
                    let (built, _) = this.validate_and_build_host(cx).expect("build modal host");
                    this.spawn_test_upstream(built, true, cx);
                });

                cx.background_executor()
                    .timer(Duration::from_millis(350))
                    .await;

                let _ = win_handle.update(cx, |this, _window, cx| {
                    if this.form_test_ok.is_some() && !this.form_testing {
                        let (built_after_test, is_new) = this
                            .validate_and_build_host(cx)
                            .expect("build modal host after test");
                        if built_after_test.pinned_host_key_openssh.is_some() {
                            record(
                                "[PASS] Phase 7c modal upstream test preserved verified TOFU host key on new host"
                                    .to_string(),
                            );
                        } else {
                            record(
                                "[FAIL] Phase 7c modal upstream test dropped TOFU host key on new host"
                                    .to_string(),
                            );
                        }
                        this.execute_confirmed_action(
                            PendingAction::SaveHost {
                                host: Box::new(built_after_test),
                                is_new,
                            },
                            cx,
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7c modal upstream test did not complete: ok={:?}, err={:?}",
                            this.form_test_ok, this.form_error
                        ));
                    }

                    // 重新从磁盘加载 EncryptedStorage 校验持久化一致性
                    let reloaded_storage = EncryptedStorage::new_default().expect("reload storage");
                    let reloaded_hosts = reloaded_storage.load_hosts().expect("reload hosts");
                    let saved_probe = reloaded_hosts.iter().find(|h| h.id == probe_id);
                    if saved_probe.is_some_and(|h| {
                        h.local_port == probe_port
                            && h.agent_password == rotated_pwd
                            && h.pinned_host_key_openssh.is_some()
                    }) {
                        record(
                            "[PASS] Phase 7d AES-256-GCM vault reload verified fixed port, rotated password & TOFU key"
                                .to_string(),
                        );
                    } else {
                        record("[FAIL] Phase 7d vault reload mismatch".to_string());
                    }
                });

                // === Phase 7e: 实机模拟弹窗 Cmd+V 粘贴多行 PEM 与单行无换行 PEM 私钥并执行上游测试 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    this.reset_form_for_new_host(cx);
                    this.show_host_modal = true;
                    this.form_real_auth_kind = FormRealAuthKind::PrivateKey;
                    this.form_codename
                        .update(cx, |f, cx| f.set_text("modal-pem-key-03", cx));
                    this.form_real_host
                        .update(cx, |f, cx| f.set_text("127.0.0.1", cx));
                    this.form_real_port
                        .update(cx, |f, cx| f.set_text(remote_port.to_string(), cx));
                    this.form_real_user
                        .update(cx, |f, cx| f.set_text("real_ops_admin", cx));
                    this.form_real_secret.update(cx, |f, cx| {
                        f.set_allow_newlines(true);
                        f.set_masked(false, cx);
                        f.set_text("", cx);
                    });
                    let fh = this.form_real_secret.read(cx).focus_handle(cx);
                    window.focus(&fh);
                    cx.notify();
                    window.refresh();
                });

                let _ = any_win.update(cx, |_, window, cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string(upstream_client_pem.clone()));
                    let _ = window.dispatch_keystroke(Keystroke::parse("cmd-v").unwrap(), cx);
                });

                let _ = win_handle.update(cx, |this, _window, cx| {
                    let pasted = this.form_real_secret.read(cx).text();
                    if pasted.contains('\n') {
                        record(
                            "[PASS] Phase 7e Cmd+V preserved PEM newlines in form_real_secret"
                                .to_string(),
                        );
                    } else {
                        record(
                            "[FAIL] Phase 7e Cmd+V stripped PEM newlines in form_real_secret"
                                .to_string(),
                        );
                    }
                    // 进一步将输入框直接改为用户反馈的单行无换行 PEM：
                    // `-----BEGIN OPENSSH PRIVATE KEY-----XXXXXXX-----END OPENSSH PRIVATE KEY-----`
                    let single_line_pem = upstream_client_pem.replace(['\r', '\n'], "");
                    this.form_real_secret
                        .update(cx, |f, cx| f.set_text(single_line_pem, cx));
                    match this.validate_and_build_host(cx) {
                        Ok((built_key_host, _)) => {
                            this.spawn_test_upstream(built_key_host, true, cx);
                        }
                        Err(e) => {
                            record(format!(
                                "[FAIL] Phase 7e validate_and_build_host rejected single-line PEM: {}",
                                e
                            ));
                        }
                    }
                });

                cx.background_executor()
                    .timer(Duration::from_millis(350))
                    .await;

                let _ = win_handle.update(cx, |this, _window, _cx| {
                    if this.form_test_ok.is_some() && this.form_error.is_none() {
                        record(
                            "[PASS] Phase 7e single-line & pasted OpenSSH private key upstream test succeeded"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7e OpenSSH private key upstream test failed: ok={:?}, err={:?}",
                            this.form_test_ok, this.form_error
                        ));
                    }
                    this.show_host_modal = false;
                });

                // === Phase 7f: 悬浮通知（零布局挤压 / 手动关闭 / 序号防覆盖）与主机拖拽重排持久化校验 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    this.dismiss_toast();
                    cx.notify();
                    window.refresh();
                    let bounds_without_toast = this.search_input.read(cx).last_bounds();

                    this.push_toast("悬浮通知测试：不应挤压工作区下移", false, cx);
                    cx.notify();
                    window.refresh();
                    let bounds_with_toast = this.search_input.read(cx).last_bounds();
                    let toast_active = this
                        .status_banner
                        .as_ref()
                        .is_some_and(|(m, err)| m.contains("悬浮通知测试") && !*err);

                    this.dismiss_toast();
                    let toast_dismissed = this.status_banner.is_none();

                    if toast_active && toast_dismissed && bounds_without_toast == bounds_with_toast {
                        record(
                            "[PASS] Phase 7f floating toast overlay rendered & dismissed with zero vertical layout shift"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7f floating toast check failed: active={}, dismissed={}, before={:?}, after={:?}",
                            toast_active, toast_dismissed, bounds_without_toast, bounds_with_toast
                        ));
                    }

                    // 拖拽重排并验证 vault.enc 顺序持久化
                    let orig_ids: Vec<Uuid> = this.hosts.iter().map(|h| h.id).collect();
                    if orig_ids.len() >= 3 {
                        let first_id = orig_ids[0];
                        let second_id = orig_ids[1];
                        let last_id = *orig_ids.last().unwrap();

                        // 1) 将末尾主机拖到第一项之前
                        this.reorder_host(last_id, first_id, false, cx);
                        let step1_ok =
                            this.hosts[0].id == last_id && this.hosts[1].id == first_id;

                        // 2) 再将该主机拖到原第二项之后
                        this.reorder_host(last_id, second_id, true, cx);
                        let step2_ok = this.hosts[0].id == first_id
                            && this.hosts[1].id == second_id
                            && this.hosts[2].id == last_id;

                        let expected_ids: Vec<Uuid> = this.hosts.iter().map(|h| h.id).collect();
                        let reloaded = EncryptedStorage::new_default()
                            .expect("reload storage for reorder")
                            .load_hosts()
                            .expect("load reordered hosts");
                        let reloaded_ids: Vec<Uuid> = reloaded.iter().map(|h| h.id).collect();

                        if step1_ok && step2_ok && reloaded_ids == expected_ids {
                            record(
                                "[PASS] Phase 7f host drag-and-drop reorder & AES-GCM vault order persistence verified"
                                    .to_string(),
                            );
                        } else {
                            record(format!(
                                "[FAIL] Phase 7f host reorder mismatch: step1={}, step2={}, expected={:?}, reloaded={:?}",
                                step1_ok, step2_ok, expected_ids, reloaded_ids
                            ));
                        }
                    } else {
                        record(format!(
                            "[FAIL] Phase 7f expected >=3 hosts for reorder test, got {}",
                            orig_ids.len()
                        ));
                    }
                });

                // === Phase 7g: Termius 导航视图（主机/MCP/日志/设置）切换、设置页持久化与 TOFU 清理校验 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    for section in [
                        NavSection::Mcp,
                        NavSection::Logs,
                        NavSection::Settings,
                        NavSection::About,
                        NavSection::Hosts,
                    ] {
                        this.nav_section = section;
                        cx.notify();
                        window.refresh();
                    }
                    this.nav_section = NavSection::Settings;
                    for tab in [
                        SettingsTab::General,
                        SettingsTab::Security,
                        SettingsTab::Network,
                        SettingsTab::McpAndImport,
                    ] {
                        this.settings_tab = tab;
                        cx.notify();
                        window.refresh();
                    }

                    // 修改设置项并校验 ui_state.json 持久化一致性
                    this.auto_restore_relays = false;
                    this.close_to_tray = false;
                    set_close_to_tray(false);
                    this.require_confirm_non_destructive = false;
                    this.default_show_local_pwd = true;
                    this.default_local_bind_host = "::1".to_string();
                    this.default_agent_auth_mode = AgentAuthMode::DedicatedKey;
                    this.upstream_retry_profile = UpstreamRetryProfile::Aggressive;
                    set_runtime_retry_profile(UpstreamRetryProfile::Aggressive);
                    this.save_ui_prefs();

                    let reloaded_prefs = AgentGateWorkbench::load_ui_prefs(&this.storage);
                    let prefs_ok = !reloaded_prefs.auto_restore_relays
                        && !reloaded_prefs.close_to_tray
                        && !reloaded_prefs.require_confirm_non_destructive
                        && reloaded_prefs.default_show_local_pwd
                        && reloaded_prefs.default_local_bind_host == "::1"
                        && reloaded_prefs.default_agent_auth_mode == AgentAuthMode::DedicatedKey
                        && reloaded_prefs.upstream_retry_profile
                            == UpstreamRetryProfile::Aggressive
                        && !should_close_to_tray();

                    // 验证清除全部 TOFU 指纹动作并持久化到 vault.enc
                    let pinned_before = this
                        .hosts
                        .iter()
                        .filter(|h| h.pinned_host_key_openssh.is_some())
                        .count();
                    this.execute_confirmed_action(
                        PendingAction::ClearAllTofuKeys {
                            pinned_count: pinned_before,
                        },
                        cx,
                    );
                    let reloaded_after_clear = EncryptedStorage::new_default()
                        .expect("reload storage after tofu clear")
                        .load_hosts()
                        .expect("load hosts after tofu clear");
                    let pinned_after = reloaded_after_clear
                        .iter()
                        .filter(|h| h.pinned_host_key_openssh.is_some())
                        .count();

                    // 恢复默认全局设置状态，避免影响其它进程内状态
                    set_close_to_tray(true);
                    set_runtime_retry_profile(UpstreamRetryProfile::Standard);
                    this.nav_section = NavSection::Hosts;

                    if prefs_ok && pinned_before > 0 && pinned_after == 0 {
                        record(
                            "[PASS] Phase 7g Termius views, Settings ui_state.json persistence & ClearAllTofuKeys verified"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7g settings/tofu check failed: prefs_ok={}, pinned_before={}, pinned_after={}",
                            prefs_ok, pinned_before, pinned_after
                        ));
                    }
                });

                // === Phase 7h: 开机自启动开关（隔离目录）与批量管理工作台 E2E 校验 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    // 1) 开机自启动开关与启动方式（默认最小化到菜单栏 / 托盘 <-> 打开主窗口，在隔离目录内完成切换验证）
                    let auto_init = crate::autostart::is_autostart_enabled();
                    let enable_res = crate::autostart::set_autostart_enabled_with_mode(
                        true,
                        AutostartLaunchMode::MinimizedToTray,
                    );
                    let auto_after_enable = crate::autostart::is_autostart_enabled();
                    let mode_minimized_ok = crate::autostart::detected_autostart_mode()
                        == Some(AutostartLaunchMode::MinimizedToTray);
                    let switch_win_res = crate::autostart::set_autostart_enabled_with_mode(
                        true,
                        AutostartLaunchMode::ShowWindow,
                    );
                    let mode_window_ok = crate::autostart::detected_autostart_mode()
                        == Some(AutostartLaunchMode::ShowWindow);
                    this.launch_at_login = auto_after_enable;
                    this.autostart_launch_mode = AutostartLaunchMode::MinimizedToTray;
                    this.nav_section = NavSection::Settings;
                    this.settings_tab = SettingsTab::General;
                    cx.notify();
                    window.refresh();
                    let disable_res = crate::autostart::set_autostart_enabled(false);
                    let auto_after_disable = crate::autostart::is_autostart_enabled();
                    this.launch_at_login = auto_after_disable;
                    if !auto_init
                        && enable_res.is_ok()
                        && auto_after_enable
                        && mode_minimized_ok
                        && switch_win_res.is_ok()
                        && mode_window_ok
                        && disable_res.is_ok()
                        && !auto_after_disable
                    {
                        record(
                            "[PASS] Phase 7h launch-at-login toggle & minimized/windowed mode verified in isolated dir"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7h autostart failed: init={}, enable={:?}, after_enable={}, min_ok={}, win_res={:?}, win_ok={}, disable={:?}, after_disable={}",
                            auto_init,
                            enable_res,
                            auto_after_enable,
                            mode_minimized_ok,
                            switch_win_res,
                            mode_window_ok,
                            disable_res,
                            auto_after_disable
                        ));
                    }

                    // 2) 批量管理工作台：进入批量模式、勾选主机、切换认证模式、重置本地密码、清除 TOFU、批量删除临时主机
                    this.nav_section = NavSection::Hosts;
                    let batch_temp_id = Uuid::new_v4();
                    let mut temp_host = RelayHost::new_template(99);
                    temp_host.id = batch_temp_id;
                    temp_host.codename = "batch-temp-99".to_string();
                    temp_host.real_host = "127.0.0.1".to_string();
                    temp_host.real_port = remote_port;
                    temp_host.real_user = "ops".to_string();
                    temp_host.pinned_host_key_openssh =
                        Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBatchTestKey".to_string());
                    this.execute_confirmed_action(
                        PendingAction::SaveHost {
                            host: Box::new(temp_host),
                            is_new: true,
                        },
                        cx,
                    );

                    this.toggle_batch_mode(cx);
                    let target_ids: Vec<Uuid> = vec![this.hosts[0].id, batch_temp_id];
                    let target_codes: Vec<String> = vec![
                        this.hosts[0].codename.clone(),
                        "batch-temp-99".to_string(),
                    ];
                    for id in &target_ids {
                        this.batch_selected_ids.insert(*id);
                    }
                    cx.notify();
                    window.refresh();

                    let old_pwd_0 = this.hosts[0].agent_password.clone();
                    this.execute_confirmed_action(
                        PendingAction::BatchSetAuthMode {
                            ids: target_ids.clone(),
                            codenames: target_codes.clone(),
                            target_mode: AgentAuthMode::DedicatedKey,
                        },
                        cx,
                    );
                    this.execute_confirmed_action(
                        PendingAction::BatchRotatePasswords {
                            ids: target_ids.clone(),
                            codenames: target_codes.clone(),
                        },
                        cx,
                    );
                    this.execute_confirmed_action(
                        PendingAction::BatchClearTofuKeys {
                            ids: vec![batch_temp_id],
                            codenames: vec!["batch-temp-99".to_string()],
                            pinned_count: 1,
                        },
                        cx,
                    );

                    let auth_ok = this
                        .hosts
                        .iter()
                        .filter(|h| target_ids.contains(&h.id))
                        .all(|h| h.agent_auth_mode == AgentAuthMode::DedicatedKey);
                    let pwd_rotated_ok = this.hosts[0].agent_password != old_pwd_0;
                    let tofu_cleared_ok = this
                        .hosts
                        .iter()
                        .find(|h| h.id == batch_temp_id)
                        .is_some_and(|h| h.pinned_host_key_openssh.is_none());

                    this.execute_confirmed_action(
                        PendingAction::BatchDeleteHosts {
                            ids: vec![batch_temp_id],
                            codenames: vec!["batch-temp-99".to_string()],
                        },
                        cx,
                    );
                    let deleted_ok = !this.hosts.iter().any(|h| h.id == batch_temp_id)
                        && !this.batch_selected_ids.contains(&batch_temp_id);
                    let reloaded_hosts = EncryptedStorage::new_default()
                        .expect("reload storage after batch ops")
                        .load_hosts()
                        .expect("load hosts after batch ops");
                    let persisted_ok = !reloaded_hosts.iter().any(|h| h.id == batch_temp_id)
                        && reloaded_hosts
                            .iter()
                            .find(|h| h.id == target_ids[0])
                            .is_some_and(|h| {
                                h.agent_auth_mode == AgentAuthMode::DedicatedKey
                                    && h.agent_password != old_pwd_0
                            });

                    this.toggle_batch_mode(cx);
                    window.refresh();

                    if auth_ok && pwd_rotated_ok && tofu_cleared_ok && deleted_ok && persisted_ok {
                        record(
                            "[PASS] Phase 7h batch management (auth mode, password rotate, TOFU clear, delete & vault persistence) verified"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7h batch management failed: auth={}, pwd={}, tofu={}, deleted={}, persisted={}",
                            auth_ok, pwd_rotated_ok, tofu_cleared_ok, deleted_ok, persisted_ok
                        ));
                    }
                });

                // === Phase 7i: 分组管理（创建/筛选/搜索/批量分组）、外部同步热更新、简化 MCP 视图与托盘打开设置 ===
                let _ = win_handle.update(cx, |this, window, cx| {
                    // 1) 通过新建表单保存带嵌套分组路径的主机（验证 normalize_group 与 vault 持久化）
                    this.nav_section = NavSection::Hosts;
                    this.selected_group = None;
                    this.search_input.update(cx, |f, cx| f.set_text("", cx));
                    this.reset_form_for_new_host(cx);
                    this.form_codename
                        .update(cx, |f, cx| f.set_text("group-node-01", cx));
                    this.form_group
                        .update(cx, |f, cx| f.set_text(" /Prod / Web\\Edge/ ", cx));
                    this.form_label
                        .update(cx, |f, cx| f.set_text("分组验证节点", cx));
                    this.form_real_host
                        .update(cx, |f, cx| f.set_text("127.0.0.1", cx));
                    this.form_real_port
                        .update(cx, |f, cx| f.set_text(remote_port.to_string(), cx));
                    this.form_real_user
                        .update(cx, |f, cx| f.set_text("ops_group", cx));
                    this.form_real_secret
                        .update(cx, |f, cx| f.set_text("RealUpstreamSecret#2026", cx));
                    let built = this.validate_and_build_host(cx);
                    let group_form_ok = if let Ok((built_host, is_new)) = built {
                        let norm_ok = built_host.group == "Prod/Web/Edge" && is_new;
                        let new_id = built_host.id;
                        this.execute_confirmed_action(
                            PendingAction::SaveHost {
                                host: Box::new(built_host),
                                is_new,
                            },
                            cx,
                        );
                        norm_ok
                            && this
                                .hosts
                                .iter()
                                .find(|h| h.id == new_id)
                                .is_some_and(|h| h.group == "Prod/Web/Edge")
                    } else {
                        false
                    };

                    // 2) 分组筛选栏 + 搜索框匹配分组路径
                    this.selected_group = Some("Prod/Web/Edge".to_string());
                    cx.notify();
                    window.refresh();
                    let filtered_prod = this.filtered_host_ids(cx);
                    let filter_exact_ok = filtered_prod.len() == 1
                        && this
                            .hosts
                            .iter()
                            .find(|h| h.id == filtered_prod[0])
                            .is_some_and(|h| h.codename == "group-node-01");

                    this.selected_group = None;
                    this.search_input
                        .update(cx, |f, cx| f.set_text("Web/Edge", cx));
                    let search_group_ok = this.filtered_host_ids(cx).len() == 1;
                    this.search_input.update(cx, |f, cx| f.set_text("", cx));

                    // 3) 批量分组管理（BatchSetGroup -> 归入 Staging/Edge -> 再清除为未分组）
                    let group_target_ids: Vec<Uuid> =
                        this.hosts.iter().take(2).map(|h| h.id).collect();
                    let group_target_codes: Vec<String> =
                        this.hosts.iter().take(2).map(|h| h.codename.clone()).collect();
                    this.toggle_batch_mode(cx);
                    for id in &group_target_ids {
                        this.batch_selected_ids.insert(*id);
                    }
                    this.batch_group_input
                        .update(cx, |f, cx| f.set_text("Staging/Edge", cx));
                    cx.notify();
                    window.refresh();

                    this.execute_confirmed_action(
                        PendingAction::BatchSetGroup {
                            ids: group_target_ids.clone(),
                            codenames: group_target_codes.clone(),
                            group: " /Staging/Edge/ ".to_string(),
                        },
                        cx,
                    );
                    let batch_set_ok = this
                        .hosts
                        .iter()
                        .filter(|h| group_target_ids.contains(&h.id))
                        .all(|h| h.group == "Staging/Edge");

                    let reloaded_grp = EncryptedStorage::new_default()
                        .expect("reload storage after BatchSetGroup")
                        .load_hosts()
                        .expect("load hosts after BatchSetGroup");
                    let batch_persisted_ok = reloaded_grp
                        .iter()
                        .filter(|h| group_target_ids.contains(&h.id))
                        .all(|h| h.group == "Staging/Edge");

                    // 清除分组移入「未分组」
                    this.execute_confirmed_action(
                        PendingAction::BatchSetGroup {
                            ids: vec![group_target_ids[0]],
                            codenames: vec![group_target_codes[0].clone()],
                            group: String::new(),
                        },
                        cx,
                    );
                    let batch_clear_ok = this
                        .hosts
                        .iter()
                        .find(|h| h.id == group_target_ids[0])
                        .is_some_and(|h| h.group.is_empty());
                    this.toggle_batch_mode(cx);

                    // 4) 模拟 Termius 权威同步外部改写 vault.enc（覆盖分组 + 移除已删条目 + 新增条目）并热同步到 UI
                    let mut ext_hosts = this.storage.load_hosts().expect("load for ext sync");
                    let removed_id = ext_hosts
                        .iter()
                        .find(|h| h.codename == "group-node-01")
                        .map(|h| h.id);
                    ext_hosts.retain(|h| Some(h.id) != removed_id);
                    if let Some(first) = ext_hosts.first_mut() {
                        first.group = "Termius/Synced".to_string();
                    }
                    let mut synced_new = RelayHost::new_template(88);
                    synced_new.codename = "termius-ext-88".to_string();
                    synced_new.group = "Termius/Synced".to_string();
                    synced_new.termius_host_id = Some("termius-uuid-88".to_string());
                    synced_new.real_host = "127.0.0.1".to_string();
                    synced_new.real_port = remote_port;
                    synced_new.real_user = "ops_ext".to_string();
                    ext_hosts.push(synced_new);
                    this.storage
                        .save_hosts(&ext_hosts)
                        .expect("save external sync vault");
                    this.selected_group = Some("Prod/Web/Edge".to_string());
                    this.sync_hosts_after_external_import();
                    let ext_sync_ok = removed_id.is_some_and(|rid| {
                        !this.hosts.iter().any(|h| h.id == rid)
                            && !this.runtimes.contains_key(&rid)
                    }) && this
                        .hosts
                        .iter()
                        .any(|h| h.codename == "termius-ext-88" && h.group == "Termius/Synced")
                        && this.selected_group.is_none();

                    // 5) 渲染精简后的 MCP 接入页（仅全部客户端指引）与设置页
                    this.nav_section = NavSection::Mcp;
                    cx.notify();
                    window.refresh();
                    this.nav_section = NavSection::Settings;
                    this.settings_tab = SettingsTab::McpAndImport;
                    cx.notify();
                    window.refresh();
                    this.nav_section = NavSection::Hosts;
                    cx.notify();
                    window.refresh();

                    if group_form_ok
                        && filter_exact_ok
                        && search_group_ok
                        && batch_set_ok
                        && batch_persisted_ok
                        && batch_clear_ok
                        && ext_sync_ok
                    {
                        record(
                            "[PASS] Phase 7i groups (form, filter, search, BatchSetGroup), external sync hot-update & simplified MCP view verified"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7i failed: form={}, filter={}, search={}, batch_set={}, batch_persist={}, batch_clear={}, ext_sync={}",
                            group_form_ok,
                            filter_exact_ok,
                            search_group_ok,
                            batch_set_ok,
                            batch_persisted_ok,
                            batch_clear_ok,
                            ext_sync_ok
                        ));
                    }

                    // 24. 验证弹窗 Tab 焦点锁 ([MED-04])、键盘提交、搜索 Esc 清空、上下键切换及 MCP 审计日志增量聚合 ([MED-02])
                    this.nav_section = NavSection::Hosts;
                    this.batch_mode = false;
                    this.pending_confirm = None;
                    this.reset_form_for_new_host(cx);
                    this.form_codename.update(cx, |f, cx| f.set_text("trap-check-01", cx));
                    this.form_real_host.update(cx, |f, cx| f.set_text("[2001:db8::99]", cx));
                    this.form_real_user.update(cx, |f, cx| f.set_text("deploy", cx));
                    this.form_real_secret.update(cx, |f, cx| f.set_text("Pwd#Trap2026", cx));
                    this.show_host_modal = true;
                    let first = this.form_codename.read(cx).focus_handle(cx);
                    window.focus(&first);

                    let visible_handles = this.modal_visible_focus_handles(cx);
                    let search_fh = this.search_input.read(cx).focus_handle(cx);
                    let mut stayed_inside = !visible_handles.is_empty();
                    for _ in 0..(visible_handles.len() + 2) {
                        this.step_host_modal_focus(true, window, cx);
                        if search_fh.is_focused(window)
                            || !visible_handles.iter().any(|h| h.is_focused(window))
                        {
                            stayed_inside = false;
                            break;
                        }
                    }
                    let modal_trap_ok = stayed_inside;

                    // 验证 Cmd+Enter 提交触发 SaveHost 二次确认且剥离 [2001:db8::99] 方括号
                    let prev_confirm_pref = this.require_confirm_non_destructive;
                    this.require_confirm_non_destructive = true;
                    this.on_submit_host_modal_action(&SubmitHostModalAction, window, cx);
                    let modal_submit_ok = matches!(
                        &this.pending_confirm,
                        Some(PendingAction::SaveHost { host, .. })
                            if host.real_host == "2001:db8::99"
                    );
                    this.require_confirm_non_destructive = prev_confirm_pref;
                    this.pending_confirm = None;
                    this.close_host_modal(cx);

                    // 验证 Esc 清空搜索框 & 上下键切换选中主机
                    this.search_input.update(cx, |f, cx| f.set_text("filter-temp", cx));
                    this.on_cancel_modal_action(&CancelModalAction, window, cx);
                    let search_cleared = this.search_input.read(cx).text().is_empty();
                    let vis = this.visible_display_host_ids(cx);
                    let moved_ok = if vis.len() >= 2 {
                        this.selected_host_id = Some(vis[0]);
                        this.select_adjacent_host(true, cx);
                        this.selected_host_id == Some(vis[1])
                    } else {
                        true
                    };
                    let nav_esc_ok = search_cleared && moved_ok;

                    // 验证 MCP 审计日志增量聚合 + ClearAuditLogs 水位线隔离
                    let target_code = this
                        .hosts
                        .first()
                        .map(|h| h.codename.clone())
                        .unwrap_or_else(|| "mcp-demo-01".to_string());
                    if let Some(first_h) = this.hosts.first() {
                        this.selected_host_id = Some(first_h.id);
                    }
                    let audit_path = this.storage.base_dir().join("mcp_audit.log");
                    let line1 = format!(
                        "{{\"ts\":\"2026-12-16 10:00:01\",\"tool\":\"ssh_exec\",\"codename\":\"{}\",\"ok\":true,\"elapsed_ms\":42,\"detail\":\"cmd: uptime\"}}\n",
                        target_code
                    );
                    let _ = std::fs::write(&audit_path, line1);
                    let loaded1 = this.refresh_mcp_audit_logs();
                    this.log_scope = LogScope::SelectedHost;
                    let matched_sel = this
                        .collect_audit_logs(false)
                        .iter()
                        .any(|l| l.event == "MCP · ssh_exec" && l.codename == target_code);

                    let count_before = this.total_audit_log_count();
                    this.execute_confirmed_action(
                        PendingAction::ClearAuditLogs {
                            log_count: count_before,
                        },
                        cx,
                    );
                    let cleared_empty = this.total_audit_log_count() == 0;

                    let line2 = format!(
                        "{{\"ts\":\"2026-12-16 10:00:05\",\"tool\":\"ssh_upload\",\"codename\":\"{}\",\"ok\":false,\"elapsed_ms\":19,\"detail\":\"permission denied\"}}\n",
                        target_code
                    );
                    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&audit_path) {
                        use std::io::Write;
                        let _ = f.write_all(line2.as_bytes());
                    }
                    let loaded2 = this.refresh_mcp_audit_logs();
                    let only_err_found = this
                        .collect_audit_logs(true)
                        .iter()
                        .any(|l| l.event == "MCP · ssh_upload" && l.is_error);

                    let mcp_log_agg_ok =
                        loaded1 && matched_sel && cleared_empty && loaded2 && only_err_found;
                    cx.notify();

                    if modal_trap_ok && modal_submit_ok && nav_esc_ok && mcp_log_agg_ok {
                        record(
                            "[PASS] Phase 7j modal focus trap, IPv6 submit, Esc/arrow nav & MCP audit log aggregation verified"
                                .to_string(),
                        );
                    } else {
                        record(format!(
                            "[FAIL] Phase 7j failed: modal_trap={} modal_submit={} nav_esc={} mcp_log_agg={}",
                            modal_trap_ok, modal_submit_ok, nav_esc_ok, mcp_log_agg_ok
                        ));
                    }
                });

                // 恢复系统剪贴板、清理临时目录，并在 cx.quit() 前校验退出码（macOS NSApp terminate 会直接退出）
                let _ = cx.update(|cx| {
                    if let Some(orig) = orig_clipboard {
                        cx.write_to_clipboard(ClipboardItem::new_string(orig));
                    }
                    let _ = std::fs::remove_dir_all(&temp_path);
                    let final_findings = findings_inner.lock().unwrap().clone();
                    let failures: Vec<&String> = final_findings
                        .iter()
                        .filter(|s| s.starts_with("[FAIL]"))
                        .collect();
                    if !failures.is_empty() {
                        eprintln!("Live machine E2E uncovered {} issues:", failures.len());
                        for f in &failures {
                            eprintln!("  {}", f);
                        }
                        std::process::exit(1);
                    }
                    let pass_count = final_findings
                        .iter()
                        .filter(|s| s.starts_with("[PASS]"))
                        .count();
                    println!("ALL {} LIVE SELFTEST CHECKS PASSED!", pass_count);
                    cx.quit();
                });
            })
            .detach();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_host(codename: &str) -> RelayHost {
        RelayHost {
            id: Uuid::new_v4(),
            codename: codename.to_string(),
            label: String::new(),
            group: String::new(),
            termius_host_id: None,
            local_bind_host: "127.0.0.1".to_string(),
            local_port: 22000,
            agent_password: "pwd".to_string(),
            real_host: "10.0.0.1".to_string(),
            real_port: 22,
            real_user: "root".to_string(),
            real_auth: RealAuthConfig::Password {
                password: "secret".to_string(),
            },
            proxy: ProxyConfig::None,
            agent_auth_mode: AgentAuthMode::EphemeralPassword,
            dedicated_key_openssh_pem: None,
            pinned_host_key_openssh: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn test_reorder_hosts_vec_positions_and_noops() {
        let mut hosts = vec![
            dummy_host("h1"),
            dummy_host("h2"),
            dummy_host("h3"),
            dummy_host("h4"),
        ];
        let (id1, id2, id3, id4) = (hosts[0].id, hosts[1].id, hosts[2].id, hosts[3].id);

        // 自身拖拽与相邻原位插入应返回 false 且不改动顺序
        assert!(!AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id1, id1, false
        ));
        assert!(!AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id1, id2, false
        ));
        assert!(!AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id2, id1, true
        ));
        assert!(!AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts,
            Uuid::new_v4(),
            id1,
            false
        ));
        assert_eq!(
            hosts.iter().map(|h| h.codename.as_str()).collect::<Vec<_>>(),
            vec!["h1", "h2", "h3", "h4"]
        );

        // 末尾项拖至首项之前 -> [h4, h1, h2, h3]
        assert!(AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id4, id1, false
        ));
        assert_eq!(
            hosts.iter().map(|h| h.codename.as_str()).collect::<Vec<_>>(),
            vec!["h4", "h1", "h2", "h3"]
        );

        // 首项 (h4) 拖至末尾项 (h3) 之后 -> [h1, h2, h3, h4]
        assert!(AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id4, id3, true
        ));
        assert_eq!(
            hosts.iter().map(|h| h.codename.as_str()).collect::<Vec<_>>(),
            vec!["h1", "h2", "h3", "h4"]
        );

        // 中间项向下拖至 h3 之后 -> [h1, h3, h2, h4]
        assert!(AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id2, id3, true
        ));
        assert_eq!(
            hosts.iter().map(|h| h.codename.as_str()).collect::<Vec<_>>(),
            vec!["h1", "h3", "h2", "h4"]
        );

        // 中间项向上拖至 h3 之前 -> [h1, h2, h3, h4]
        assert!(AgentGateWorkbench::reorder_hosts_vec(
            &mut hosts, id2, id3, false
        ));
        assert_eq!(
            hosts.iter().map(|h| h.codename.as_str()).collect::<Vec<_>>(),
            vec!["h1", "h2", "h3", "h4"]
        );
    }

    #[test]
    fn test_persisted_ui_prefs_backwards_compatible_upgrade() {
        let legacy_json = r#"{
            "is_dark": false,
            "log_scope": "all_hosts",
            "selected_host_id": null,
            "running_host_ids": []
        }"#;
        let prefs: PersistedUiPrefs =
            serde_json::from_str(legacy_json).expect("legacy ui_state.json must deserialize");
        assert!(!prefs.is_dark);
        assert_eq!(prefs.log_scope, LogScope::AllHosts);
        assert!(prefs.auto_restore_relays);
        assert!(prefs.close_to_tray);
        assert!(prefs.require_confirm_non_destructive);
        assert!(!prefs.default_show_local_pwd);
        assert_eq!(prefs.default_local_bind_host, "127.0.0.1");
        assert_eq!(prefs.default_agent_auth_mode, AgentAuthMode::EphemeralPassword);
        assert_eq!(prefs.upstream_retry_profile, UpstreamRetryProfile::Standard);
        assert_eq!(prefs.autostart_launch_mode, AutostartLaunchMode::MinimizedToTray);
        assert!(prefs.grouped_list_view);
        assert!(prefs.collapsed_sidebar_groups.is_empty());
        assert!(prefs.collapsed_list_groups.is_empty());
    }

    #[test]
    fn test_group_matches_selection_exact_prefix_and_ungrouped() {
        // 未分组精确匹配
        assert!(AgentGateWorkbench::group_matches_selection("", ""));
        assert!(AgentGateWorkbench::group_matches_selection("   ", ""));
        assert!(!AgentGateWorkbench::group_matches_selection("xtj", ""));

        // 父分组前缀匹配（严禁匹配相似前缀如 xtj2）
        assert!(AgentGateWorkbench::group_matches_selection("xtj", "xtj"));
        assert!(AgentGateWorkbench::group_matches_selection("xtj/vps", "xtj"));
        assert!(AgentGateWorkbench::group_matches_selection("xtj/vps/hk", "xtj"));
        assert!(!AgentGateWorkbench::group_matches_selection("xtj2/vps", "xtj"));
        assert!(!AgentGateWorkbench::group_matches_selection("", "xtj"));

        // 叶子分组精确匹配
        assert!(AgentGateWorkbench::group_matches_selection("xtj/vps", "xtj/vps"));
        assert!(!AgentGateWorkbench::group_matches_selection("xtj/offiice", "xtj/vps"));
    }

    #[test]
    fn test_build_group_tree_nodes_hierarchy_counts_and_collapse() {
        let make = |name: &str, group: &str| {
            let mut h = dummy_host(name);
            h.group = group.to_string();
            h
        };
        let hosts = vec![
            make("a1", "bhn"),
            make("x1", "xtj/offiice"),
            make("x2", "xtj/offiice"),
            make("x3", "xtj/vps"),
            make("y1", "yun"),
            make("u1", ""),
        ];

        let expanded = AgentGateWorkbench::build_group_tree_nodes(&hosts, &HashSet::new());
        let summary: Vec<(&str, &str, usize, usize, bool, bool)> = expanded
            .iter()
            .map(|n| {
                (
                    n.full_path.as_str(),
                    n.name.as_str(),
                    n.depth,
                    n.total_count,
                    n.has_children,
                    n.is_expanded,
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("bhn", "bhn", 0, 1, false, true),
                ("xtj", "xtj", 0, 3, true, true),
                ("xtj/offiice", "offiice", 1, 2, false, true),
                ("xtj/vps", "vps", 1, 1, false, true),
                ("yun", "yun", 0, 1, false, true),
            ]
        );

        let mut collapsed_set = HashSet::new();
        collapsed_set.insert("xtj".to_string());
        let collapsed = AgentGateWorkbench::build_group_tree_nodes(&hosts, &collapsed_set);
        assert_eq!(
            collapsed
                .iter()
                .map(|n| (n.full_path.as_str(), n.total_count, n.is_expanded))
                .collect::<Vec<_>>(),
            vec![("bhn", 1, true), ("xtj", 3, false), ("yun", 1, true)]
        );
    }

    #[test]
    fn test_save_host_transaction_conflict_checks_and_auto_restore_defaults() {
        // 1. 验证 [MED-05]：缺失 running_host_ids (None) 或关闭自动恢复时，均不自动拉起任何主机
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        assert!(AgentGateWorkbench::resolve_auto_restore_host_ids(true, None).is_empty());
        assert!(
            AgentGateWorkbench::resolve_auto_restore_host_ids(false, Some(&[id1, id2])).is_empty()
        );
        assert_eq!(
            AgentGateWorkbench::resolve_auto_restore_host_ids(true, Some(&[id1, id2])),
            vec![id1, id2]
        );

        // 2. 验证 [MED-02]：SaveHost 在锁内必须校验磁盘上的 codename 与本地端口冲突，且编辑自身时保留磁盘最新 TOFU
        let mut h1 = dummy_host("prod-alpha");
        h1.local_port = 22010;
        h1.real_host = "2001:db8::1".to_string();
        h1.pinned_host_key_openssh = Some("ssh-ed25519 AAAAC3NzaDiskPinnedKey".to_string());
        let mut disk_hosts = vec![h1.clone()];

        // 新建冲突代号（忽略大小写）-> 拒绝
        let mut dup_code = dummy_host("PROD-ALPHA");
        dup_code.local_port = 22011;
        assert!(
            AgentGateWorkbench::apply_save_host_in_transaction(
                &mut disk_hosts,
                &mut dup_code,
                true
            )
            .is_err()
        );

        // 新建冲突本地监听端口 -> 拒绝
        let mut dup_port = dummy_host("prod-beta");
        dup_port.local_port = 22010;
        assert!(
            AgentGateWorkbench::apply_save_host_in_transaction(
                &mut disk_hosts,
                &mut dup_port,
                true
            )
            .is_err()
        );

        // 合法新建 -> 成功追加
        let mut ok_new = dummy_host("prod-beta");
        ok_new.local_port = 22012;
        AgentGateWorkbench::apply_save_host_in_transaction(&mut disk_hosts, &mut ok_new, true)
            .expect("unique new host must succeed");
        assert_eq!(disk_hosts.len(), 2);

        // 编辑已有主机（同规范 IPv6 端点）且表单未带 TOFU -> 自动保留磁盘最新 TOFU 公钥
        let mut edit_h1 = h1.clone();
        edit_h1.real_host = "2001:0db8::0001".to_string();
        edit_h1.pinned_host_key_openssh = None;
        edit_h1.label = "updated-label".to_string();
        AgentGateWorkbench::apply_save_host_in_transaction(&mut disk_hosts, &mut edit_h1, false)
            .expect("editing existing host must succeed");
        assert_eq!(
            disk_hosts[0].pinned_host_key_openssh.as_deref(),
            Some("ssh-ed25519 AAAAC3NzaDiskPinnedKey")
        );
        assert_eq!(disk_hosts[0].label, "updated-label");
    }

    #[test]
    fn test_format_codenames_for_clipboard_trims_and_deduplicates() {
        assert_eq!(
            AgentGateWorkbench::format_codenames_for_clipboard(&[]),
            None
        );
        assert_eq!(
            AgentGateWorkbench::format_codenames_for_clipboard(&[
                "   ".to_string(),
                "".to_string()
            ]),
            None
        );
        assert_eq!(
            AgentGateWorkbench::format_codenames_for_clipboard(&["  jp-oca-01  ".to_string()]),
            Some(("jp-oca-01".to_string(), 1))
        );
        assert_eq!(
            AgentGateWorkbench::format_codenames_for_clipboard(&[
                "jp-oca-01".to_string(),
                " us-vha-02 ".to_string(),
                "jp-oca-01".to_string(),
                "".to_string(),
                "nl-vla-03".to_string(),
            ]),
            Some(("jp-oca-01\nus-vha-02\nnl-vla-03".to_string(), 3))
        );

        // 冗余备注过滤：与代号或分组/末级分组重复时必须隐藏，独立备注正常保留
        assert!(!AgentGateWorkbench::should_show_host_label(
            "bhn",
            "bhn-156-238-254-26",
            "bhn"
        ));
        assert!(!AgentGateWorkbench::should_show_host_label(
            "bhn-156.238.254.26",
            "bhn-156-238-254-26",
            "bhn"
        ));
        assert!(!AgentGateWorkbench::should_show_host_label(
            "vps",
            "us-ccsa",
            "xtj/vps"
        ));
        assert!(AgentGateWorkbench::should_show_host_label(
            "东京生产主节点",
            "jp-oca-129-225-189-150",
            "yun"
        ));
    }
}
