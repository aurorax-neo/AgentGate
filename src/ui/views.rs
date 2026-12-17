use gpui::{ClipboardItem, Context, Focusable, Hsla, SharedString, WindowControlArea, div, prelude::*, px, rgb};
use uuid::Uuid;

use crate::autostart::{
    AutostartLaunchMode, detected_autostart_mode, is_autostart_enabled, platform_autostart_hint,
    set_autostart_enabled_with_mode,
};
use crate::models::{AgentAuthMode, PendingAction, RelayStatus, format_host_port};
use crate::prompt_tpl::{McpConfigFormat, render_mcp_config, resolve_agentgate_executable};
use crate::ssh_relay::{UpstreamRetryProfile, set_runtime_retry_profile};
use crate::tray::{platform_set_window_visible, platform_toggle_maximize_window};
use crate::updater::{ISSUES_URL, RELEASES_URL, REPO_URL, UpdateCheckState};
use crate::ui::icons::{
    brand_emblem, chevron_icon, copy_icon, folder_icon, host_avatar_badge, nav_about_icon,
    nav_hosts_icon, nav_logs_icon, nav_mcp_icon, nav_moon_icon, nav_settings_icon, nav_sun_icon,
    search_magnifier_icon, sidebar_nav_item, termius_toggle_switch,
};
use crate::ui::theme::WorkbenchTheme;
use crate::ui::{
    AgentGateWorkbench, HostFilterMode, LogScope, NavSection, SettingsTab, action_button,
    set_close_to_tray, window_ctrl_button,
};

impl AgentGateWorkbench {
    /// Termius 风格左侧固定导航栏（品牌区 + VAULT 导航 + 实时状态卡片 + 外观/设置底栏）
    pub(super) fn render_sidebar(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let running_count = self
            .runtimes
            .values()
            .filter(|r| r.status.is_running())
            .count();
        let stoppable_count = self
            .runtimes
            .values()
            .filter(|r| r.status.is_running() || matches!(r.status, RelayStatus::Starting))
            .count();
        let active_sessions: usize = self
            .runtimes
            .values()
            .map(|r| r.status.active_sessions())
            .sum();
        let total_logs: usize = self.total_audit_log_count();

        let accent_fg = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };

        div()
            .w(px(214.))
            .flex_shrink_0()
            .h_full()
            .bg(theme.bg_sidebar)
            .border_r_1()
            .border_color(theme.border)
            .flex()
            .flex_col()
            // 顶部品牌区（支持拖动窗口）
            .child(
                div()
                    .h(px(56.))
                    .px_4()
                    .flex_shrink_0()
                    .border_b_1()
                    .border_color(theme.border)
                    .window_control_area(WindowControlArea::Drag)
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .child(brand_emblem(theme))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(14.))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(theme.text_primary)
                                    .child("AgentGate"),
                            )
                            .child(
                                div()
                                    .id("sidebar-brand-about-link")
                                    .occlude()
                                    .cursor_pointer()
                                    .rounded(px(4.))
                                    .px_1()
                                    .ml(px(-4.))
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .hover(move |s| {
                                        s.bg(theme.bg_elevated).text_color(theme.text_primary)
                                    })
                                    .child(format!("Local Vault · v{}", env!("CARGO_PKG_VERSION")))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.nav_section = NavSection::About;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            // 主导航列表
            .child(
                div()
                    .flex_shrink_0()
                    .px_3()
                    .pt_3p5()
                    .pb_2p5()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .px_2p5()
                            .pb_1p5()
                            .text_size(px(10.5))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text_muted)
                            .child("VAULT 工作台"),
                    )
                    .child(
                        sidebar_nav_item(
                            "nav-hosts",
                            "主机列表",
                            self.nav_section == NavSection::Hosts,
                            Some(self.hosts.len().to_string()),
                            self.nav_section == NavSection::Hosts,
                            nav_hosts_icon(if self.nav_section == NavSection::Hosts {
                                accent_fg
                            } else {
                                theme.text_secondary
                            }),
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.nav_section = NavSection::Hosts;
                            cx.notify();
                        })),
                    )
                    .child(
                        sidebar_nav_item(
                            "nav-mcp",
                            "MCP 接入",
                            self.nav_section == NavSection::Mcp,
                            Some("零端口".to_string()),
                            true,
                            nav_mcp_icon(if self.nav_section == NavSection::Mcp {
                                accent_fg
                            } else {
                                theme.text_secondary
                            }),
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.nav_section = NavSection::Mcp;
                            cx.notify();
                        })),
                    )
                    .child(
                        sidebar_nav_item(
                            "nav-logs",
                            "审计日志",
                            self.nav_section == NavSection::Logs,
                            Some(total_logs.to_string()),
                            false,
                            nav_logs_icon(if self.nav_section == NavSection::Logs {
                                accent_fg
                            } else {
                                theme.text_secondary
                            }),
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.nav_section = NavSection::Logs;
                            cx.notify();
                        })),
                    ),
            )
            // 层级分组导航树（Termius 风格：充分利用侧边栏中段空间，清晰展示多级目录并零裁切滚动）
            .child({
                let tree_nodes = self.group_tree_nodes();
                let (named_groups, ungrouped_count) = self.group_counts();
                let total_hosts = self.hosts.len();
                let is_hosts_nav = self.nav_section == NavSection::Hosts;
                let is_all_active = is_hosts_nav && self.selected_group.is_none();
                let is_ungrouped_active =
                    is_hosts_nav && self.selected_group.as_deref() == Some("");
                let selected_group_cur = self.selected_group.clone();
                let has_any_group = !tree_nodes.is_empty();

                div()
                    .flex_1()
                    .min_h_0()
                    .px_3()
                    .py_2p5()
                    .border_t_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .when(has_any_group, |col| {
                        col.child(
                            div()
                                .px_2p5()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(theme.text_muted)
                                        .child(format!("分组 · {}", named_groups.len())),
                                )
                                .when(self.selected_group.is_some(), |hdr| {
                                    hdr.child(
                                        div()
                                            .id("sidebar-group-reset")
                                            .px_1p5()
                                            .py(px(1.))
                                            .rounded(px(4.))
                                            .text_size(px(10.5))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(accent_fg)
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(theme.accent_soft))
                                            .child("全部")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.nav_section = NavSection::Hosts;
                                                this.selected_group = None;
                                                cx.notify();
                                            })),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id("sidebar-group-tree-scroll")
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                // 全部分组入口
                                .child(
                                    div()
                                        .id("sidebar-group-all")
                                        .w_full()
                                        .h(px(29.))
                                        .pl(px(6.))
                                        .pr_2p5()
                                        .rounded(px(6.))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_1p5()
                                        .when(is_all_active, |d| d.bg(theme.bg_elevated))
                                        .when(!is_all_active, |d| {
                                            d.hover(move |s| s.bg(theme.bg_subtle))
                                        })
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .child(div().w(px(14.)).flex_shrink_0())
                                                .child(folder_icon(
                                                    if is_all_active {
                                                        accent_fg
                                                    } else {
                                                        theme.text_muted
                                                    },
                                                    13.0,
                                                ))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_size(px(12.))
                                                        .font_weight(if is_all_active {
                                                            gpui::FontWeight::SEMIBOLD
                                                        } else {
                                                            gpui::FontWeight::NORMAL
                                                        })
                                                        .text_color(if is_all_active {
                                                            theme.text_primary
                                                        } else {
                                                            theme.text_secondary
                                                        })
                                                        .child("全部主机"),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .px_1p5()
                                                .py(px(1.))
                                                .rounded(px(4.))
                                                .bg(if is_all_active {
                                                    theme.accent_soft
                                                } else {
                                                    Hsla::from(theme.bg_subtle)
                                                })
                                                .text_size(px(10.5))
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(if is_all_active {
                                                    accent_fg
                                                } else {
                                                    theme.text_muted
                                                })
                                                .child(total_hosts.to_string()),
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.nav_section = NavSection::Hosts;
                                            this.selected_group = None;
                                            cx.notify();
                                        })),
                                )
                                // 多级目录树节点
                                .children(tree_nodes.into_iter().enumerate().map(|(idx, node)| {
                                    let active = is_hosts_nav
                                        && selected_group_cur.as_deref()
                                            == Some(node.full_path.as_str());
                                    let g_click = node.full_path.clone();
                                    let g_toggle = node.full_path.clone();
                                    let left_pad = px(6.0 + (node.depth as f32) * 14.0);
                                    div()
                                        .id(("sidebar-group-node", idx))
                                        .w_full()
                                        .h(px(29.))
                                        .pl(left_pad)
                                        .pr_2p5()
                                        .rounded(px(6.))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_1p5()
                                        .when(active, |d| d.bg(theme.bg_elevated))
                                        .when(!active, |d| {
                                            d.hover(move |s| s.bg(theme.bg_subtle))
                                        })
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .items_center()
                                                .gap_1p5()
                                                .child(if node.has_children {
                                                    div()
                                                        .id(("sidebar-group-chevron", idx))
                                                        .occlude()
                                                        .w(px(14.))
                                                        .h(px(18.))
                                                        .rounded(px(3.))
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .hover(move |s| s.bg(theme.bg_subtle))
                                                        .child(chevron_icon(
                                                            node.is_expanded,
                                                            theme.text_muted,
                                                        ))
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                cx.stop_propagation();
                                                                if !this
                                                                    .collapsed_sidebar_groups
                                                                    .remove(&g_toggle)
                                                                {
                                                                    this.collapsed_sidebar_groups
                                                                        .insert(g_toggle.clone());
                                                                }
                                                                this.save_ui_prefs();
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .into_any_element()
                                                } else {
                                                    div().w(px(14.)).flex_shrink_0().into_any_element()
                                                })
                                                .child(folder_icon(
                                                    if active {
                                                        accent_fg
                                                    } else if node.has_children {
                                                        theme.brand_blue
                                                    } else {
                                                        theme.text_muted
                                                    },
                                                    13.0,
                                                ))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .truncate()
                                                        .text_size(px(12.))
                                                        .font_weight(if active {
                                                            gpui::FontWeight::SEMIBOLD
                                                        } else {
                                                            gpui::FontWeight::NORMAL
                                                        })
                                                        .text_color(if active {
                                                            accent_fg
                                                        } else {
                                                            theme.text_secondary
                                                        })
                                                        .child(node.name),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .px_1p5()
                                                .py(px(1.))
                                                .rounded(px(4.))
                                                .bg(if active {
                                                    theme.accent_soft
                                                } else {
                                                    Hsla::from(theme.bg_subtle)
                                                })
                                                .text_size(px(10.5))
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(if active {
                                                    accent_fg
                                                } else {
                                                    theme.text_muted
                                                })
                                                .child(node.total_count.to_string()),
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.nav_section = NavSection::Hosts;
                                            if this.selected_group.as_deref()
                                                == Some(g_click.as_str())
                                            {
                                                this.selected_group = None;
                                            } else {
                                                this.selected_group = Some(g_click.clone());
                                            }
                                            cx.notify();
                                        }))
                                }))
                                // 未分组入口
                                .when(ungrouped_count > 0, |list| {
                                    list.child(
                                        div()
                                            .id("sidebar-group-ungrouped")
                                            .w_full()
                                            .h(px(29.))
                                            .pl(px(6.))
                                            .pr_2p5()
                                            .rounded(px(6.))
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap_1p5()
                                            .when(is_ungrouped_active, |d| d.bg(theme.bg_elevated))
                                            .when(!is_ungrouped_active, |d| {
                                                d.hover(move |s| s.bg(theme.bg_subtle))
                                            })
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .flex()
                                                    .items_center()
                                                    .gap_1p5()
                                                    .child(div().w(px(14.)).flex_shrink_0())
                                                    .child(
                                                        div()
                                                            .w(px(13.))
                                                            .h(px(13.))
                                                            .flex_shrink_0()
                                                            .flex()
                                                            .items_center()
                                                            .justify_center()
                                                            .child(
                                                                div()
                                                                    .size(px(5.5))
                                                                    .rounded(px(3.))
                                                                    .bg(if is_ungrouped_active {
                                                                        accent_fg
                                                                    } else {
                                                                        theme.text_muted
                                                                    }),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_size(px(12.))
                                                            .font_weight(if is_ungrouped_active {
                                                                gpui::FontWeight::SEMIBOLD
                                                            } else {
                                                                gpui::FontWeight::NORMAL
                                                            })
                                                            .text_color(if is_ungrouped_active {
                                                                accent_fg
                                                            } else {
                                                                theme.text_muted
                                                            })
                                                            .child("未分组"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px_1p5()
                                                    .py(px(1.))
                                                    .rounded(px(4.))
                                                    .bg(if is_ungrouped_active {
                                                        theme.accent_soft
                                                    } else {
                                                        Hsla::from(theme.bg_subtle)
                                                    })
                                                    .text_size(px(10.5))
                                                    .font_weight(gpui::FontWeight::MEDIUM)
                                                    .text_color(if is_ungrouped_active {
                                                        accent_fg
                                                    } else {
                                                        theme.text_muted
                                                    })
                                                    .child(ungrouped_count.to_string()),
                                            )
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.nav_section = NavSection::Hosts;
                                                if this.selected_group.as_deref() == Some("") {
                                                    this.selected_group = None;
                                                } else {
                                                    this.selected_group = Some(String::new());
                                                }
                                                cx.notify();
                                            })),
                                    )
                                }),
                        )
                    })
            })
            // 运行态摘要微卡片
            .child(
                div()
                    .px_3()
                    .pb_3()
                    .child(
                        div()
                            .p_3()
                            .rounded(px(9.))
                            .bg(theme.bg_surface)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(
                                                div()
                                                    .size(px(7.))
                                                    .rounded(px(3.5))
                                                    .bg(if running_count > 0 {
                                                        theme.success
                                                    } else {
                                                        theme.text_muted
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(theme.text_primary)
                                                    .child(format!(
                                                        "运行中 {} / {}",
                                                        running_count,
                                                        self.hosts.len()
                                                    )),
                                            ),
                                    )
                                    .when(stoppable_count > 0, |d| {
                                        d.child(
                                            div()
                                                .id("sidebar-stop-all")
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(theme.danger_soft)
                                                .text_size(px(10.5))
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(theme.danger_hover)
                                                .cursor_pointer()
                                                .hover(move |s| {
                                                    s.bg(theme.danger).text_color(rgb(0xffffff))
                                                })
                                                .child("全停")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.request_confirmation(
                                                        PendingAction::StopAllRelays {
                                                            running_count: stoppable_count,
                                                        },
                                                        cx,
                                                    );
                                                })),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .text_size(px(11.))
                                    .text_color(theme.text_muted)
                                    .child("活跃 SSH 会话")
                                    .child(
                                        div()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(if active_sessions > 0 {
                                                accent_fg
                                            } else {
                                                theme.text_secondary
                                            })
                                            .child(format!("{} 个", active_sessions)),
                                    ),
                            ),
                    ),
            )
            // 底部外观切换与设置入口
            .child(
                div()
                    .px_3()
                    .py_3()
                    .border_t_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        sidebar_nav_item(
                            "nav-settings",
                            "设置",
                            self.nav_section == NavSection::Settings,
                            None,
                            false,
                            nav_settings_icon(if self.nav_section == NavSection::Settings {
                                accent_fg
                            } else {
                                theme.text_secondary
                            }),
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.launch_at_login = is_autostart_enabled();
                            if let Some(detected) = detected_autostart_mode() {
                                this.autostart_launch_mode = detected;
                            }
                            this.nav_section = NavSection::Settings;
                            if this.settings_tab == SettingsTab::McpAndImport {
                                this.refresh_detected_termius_dir(cx);
                            }
                            cx.notify();
                        })),
                    )
                    .child(
                        sidebar_nav_item(
                            "sidebar-theme-toggle",
                            "外观主题",
                            false,
                            Some(if self.is_dark {
                                "深色".to_string()
                            } else {
                                "浅色".to_string()
                            }),
                            false,
                            if self.is_dark {
                                nav_moon_icon(theme.text_secondary).into_any_element()
                            } else {
                                nav_sun_icon(theme.text_secondary).into_any_element()
                            },
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.is_dark = !this.is_dark;
                            this.sync_inputs_theme(cx);
                            this.save_ui_prefs();
                            cx.notify();
                        })),
                    )
                    .child(
                        sidebar_nav_item(
                            "nav-about",
                            "关于软件",
                            self.nav_section == NavSection::About,
                            Some(if self.update_state.has_update() {
                                "新版本".to_string()
                            } else {
                                format!("v{}", env!("CARGO_PKG_VERSION"))
                            }),
                            self.update_state.has_update(),
                            nav_about_icon(if self.nav_section == NavSection::About {
                                accent_fg
                            } else {
                                theme.text_secondary
                            }),
                            theme,
                        )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.nav_section = NavSection::About;
                            cx.notify();
                        })),
                    ),
            )
    }

    /// Termius 风格顶部命令条（全局搜索框 + 视图筛选/面包屑 + 新建/导入主操作 + 非 macOS 窗口按钮）
    pub(super) fn render_command_bar(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let section_hint = match self.nav_section {
            NavSection::Hosts => None,
            NavSection::Mcp => Some("零监听端口 stdio MCP Server"),
            NavSection::Logs => Some("全局安全审计与诊断流"),
            NavSection::Settings => Some(match self.settings_tab {
                SettingsTab::General => "设置 · 通用与外观",
                SettingsTab::Security => "设置 · 安全与加密仓库",
                SettingsTab::Network => "设置 · 中转与网络重试",
                SettingsTab::McpAndImport => "设置 · MCP 与批量导入",
            }),
            NavSection::About => Some("关于软件"),
        };

        div()
            .h(px(56.))
            .flex_shrink_0()
            .w_full()
            .px(px(20.))
            .bg(theme.bg_surface)
            .border_b_1()
            .border_color(theme.border)
            .window_control_area(WindowControlArea::Drag)
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            // 左侧：全局搜索框（常驻渲染以保证快速定位与实机测试）+ 视图过滤/面包屑
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .items_center()
                    .gap_3()
                    .window_control_area(WindowControlArea::Drag)
                    .child({
                        let has_search_text = !self.search_input.read(cx).text().is_empty();
                        div()
                            .occlude()
                            .w(px(248.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2p5()
                            .rounded(px(8.))
                            .bg(theme.bg_app)
                            .border_1()
                            .border_color(theme.border)
                            .child(search_magnifier_icon(theme.text_muted))
                            .child(div().flex_1().min_w_0().child(self.search_input.clone()))
                            .when(has_search_text, |box_el| {
                                box_el.child(
                                    div()
                                        .id("btn-clear-search-input")
                                        .flex_shrink_0()
                                        .size(px(18.))
                                        .rounded(px(9.))
                                        .bg(theme.bg_subtle)
                                        .text_size(px(11.))
                                        .text_color(theme.text_secondary)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .cursor_pointer()
                                        .hover(move |s| s.text_color(theme.text_primary))
                                        .child("×")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.search_input
                                                .update(cx, |f, cx| f.set_text("", cx));
                                            cx.notify();
                                        })),
                                )
                            })
                    })
                    .when(self.nav_section == NavSection::Hosts, |bar| {
                        let mode = self.host_filter_mode;
                        bar.child(
                            div()
                                .occlude()
                                .flex()
                                .items_center()
                                .gap_1()
                                .p(px(3.))
                                .rounded(px(7.))
                                .bg(theme.bg_app)
                                .border_1()
                                .border_color(theme.border)
                                .child(filter_pill(
                                    "filter-hosts-all",
                                    "全部",
                                    mode == HostFilterMode::All,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.host_filter_mode = HostFilterMode::All;
                                    cx.notify();
                                })))
                                .child(filter_pill(
                                    "filter-hosts-running",
                                    "运行中",
                                    mode == HostFilterMode::Running,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.host_filter_mode = HostFilterMode::Running;
                                    cx.notify();
                                })))
                                .child(filter_pill(
                                    "filter-hosts-stopped",
                                    "已停止",
                                    mode == HostFilterMode::Stopped,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.host_filter_mode = HostFilterMode::Stopped;
                                    cx.notify();
                                }))),
                        )
                    })
                    .when_some(section_hint, |bar, hint| {
                        bar.child(
                            div()
                                .truncate()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.text_secondary)
                                .child(hint),
                        )
                    }),
            )
            // 右侧：核心主操作按钮
            .child(
                div()
                    .occlude()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        action_button(
                            "btn-import-termius",
                            if self.importing_termius {
                                "Termius 同步中..."
                            } else {
                                "同步 Termius"
                            },
                            theme,
                            !self.importing_termius,
                            false,
                        )
                        .h(px(34.))
                        .px_3()
                        .rounded(px(7.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.importing_termius {
                                this.spawn_import_termius_local(None, cx);
                            }
                        })),
                    )
                    .child(
                        action_button(
                            "btn-import-ssh-config",
                            if self.importing_ssh_config {
                                "导入中..."
                            } else {
                                "导入 ssh_config"
                            },
                            theme,
                            !self.importing_ssh_config,
                            false,
                        )
                        .h(px(34.))
                        .px_3()
                        .rounded(px(7.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            if !this.importing_ssh_config {
                                this.spawn_import_ssh_config_dialog(cx);
                            }
                        })),
                    )
                    .child(
                        action_button("btn-new-host", "+ 新建主机", theme, true, false)
                            .h(px(34.))
                            .px_3p5()
                            .rounded(px(7.))
                            .bg(theme.accent)
                            .border_color(theme.accent)
                            .text_color(rgb(0xffffff))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.nav_section = NavSection::Hosts;
                                this.batch_mode = false;
                                this.batch_selected_ids.clear();
                                this.reset_form_for_new_host(cx);
                                this.show_host_modal = true;
                                let fh = this.form_codename.read(cx).focus_handle(cx);
                                window.focus(&fh);
                                cx.notify();
                            })),
                    )
                    .when(cfg!(not(target_os = "macos")), |bar| {
                        bar.child(
                            div()
                                .pl_1p5()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    window_ctrl_button("win-btn-min", "—", theme, false).on_click(
                                        cx.listener(|_, _, window, _| {
                                            platform_set_window_visible(false);
                                            #[cfg(any(
                                                target_os = "linux",
                                                target_os = "freebsd"
                                            ))]
                                            window.minimize_window();
                                            #[cfg(not(any(
                                                target_os = "linux",
                                                target_os = "freebsd"
                                            )))]
                                            let _ = window;
                                        }),
                                    ),
                                )
                                .child(
                                    window_ctrl_button("win-btn-max", "□", theme, false).on_click(
                                        cx.listener(|_, _, window, _| {
                                            platform_toggle_maximize_window(window);
                                        }),
                                    ),
                                )
                                .child(
                                    window_ctrl_button("win-btn-close", "×", theme, true).on_click(
                                        cx.listener(|this, _, window, cx| {
                                            if this.close_to_tray {
                                                platform_set_window_visible(false);
                                                #[cfg(any(
                                                    target_os = "linux",
                                                    target_os = "freebsd"
                                                ))]
                                                window.minimize_window();
                                                #[cfg(not(any(
                                                    target_os = "linux",
                                                    target_os = "freebsd"
                                                )))]
                                                let _ = window;
                                            } else {
                                                this.shutdown_all_and_quit(cx);
                                            }
                                        }),
                                    ),
                                ),
                        )
                    }),
            )
    }

    /// 批量管理工作台视图（右侧面板）：支持批量启停、批量测试、批量认证策略变更、重置密码、清除 TOFU 与批量删除
    pub(super) fn render_batch_workspace(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let visible_ids = self.filtered_host_ids(cx);
        let visible_id_set: std::collections::HashSet<Uuid> =
            visible_ids.iter().copied().collect();
        let selected_hosts = self.batch_selected_hosts();
        let selected_count = selected_hosts.len();
        let visible_selected_count = selected_hosts
            .iter()
            .filter(|h| visible_id_set.contains(&h.id))
            .count();
        let hidden_selected_count = selected_count.saturating_sub(visible_selected_count);
        let total_hosts = self.hosts.len();

        let selected_ids: Vec<Uuid> = selected_hosts.iter().map(|h| h.id).collect();
        let selected_codenames: Vec<String> =
            selected_hosts.iter().map(|h| h.codename.clone()).collect();

        let running_hosts: Vec<&crate::models::RelayHost> = selected_hosts
            .iter()
            .filter(|h| {
                self.runtimes.get(&h.id).is_some_and(|r| {
                    r.status.is_running() || matches!(r.status, RelayStatus::Starting)
                })
            })
            .collect();
        let stopped_hosts: Vec<&crate::models::RelayHost> = selected_hosts
            .iter()
            .filter(|h| {
                !self.runtimes.get(&h.id).is_some_and(|r| {
                    r.status.is_running() || matches!(r.status, RelayStatus::Starting)
                })
            })
            .collect();
        let pinned_hosts: Vec<&crate::models::RelayHost> = selected_hosts
            .iter()
            .filter(|h| h.pinned_host_key_openssh.is_some())
            .collect();
        let testable_count = selected_hosts
            .iter()
            .filter(|h| !self.testing_host_ids.contains(&h.id))
            .count();

        let start_ids: Vec<Uuid> = stopped_hosts.iter().map(|h| h.id).collect();
        let start_codes: Vec<String> = stopped_hosts.iter().map(|h| h.codename.clone()).collect();
        let stop_ids: Vec<Uuid> = running_hosts.iter().map(|h| h.id).collect();
        let stop_codes: Vec<String> = running_hosts.iter().map(|h| h.codename.clone()).collect();
        let tofu_ids: Vec<Uuid> = pinned_hosts.iter().map(|h| h.id).collect();
        let tofu_codes: Vec<String> = pinned_hosts.iter().map(|h| h.codename.clone()).collect();
        let pinned_selected = pinned_hosts.len();
        let running_selected = running_hosts.len();
        let stopped_selected = stopped_hosts.len();

        let ids_del = selected_ids.clone();
        let codes_del = selected_codenames.clone();
        let ids_auth_pwd = selected_ids.clone();
        let codes_auth_pwd = selected_codenames.clone();
        let ids_auth_key = selected_ids.clone();
        let codes_auth_key = selected_codenames.clone();
        let ids_rotate = selected_ids.clone();
        let codes_rotate = selected_codenames.clone();
        let ids_group_apply = selected_ids.clone();
        let codes_group_apply = selected_codenames.clone();
        let ids_group_clear = selected_ids.clone();
        let codes_group_clear = selected_codenames.clone();
        let codes_copy_batch = selected_codenames.clone();
        let (existing_groups, _) = self.group_counts();
        let vis_select_all = visible_ids.clone();
        let vis_invert = visible_ids.clone();

        let accent_fg = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };

        div()
            .id("batch-workspace-scroll")
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .pr_1()
            .flex()
            .flex_col()
            .gap_4()
            // 1. 顶部总览与选择控制卡片
            .child(
                div()
                    .p(px(20.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .justify_between()
                            .gap_4()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap_1p5()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_size(px(16.))
                                                    .font_weight(gpui::FontWeight::BOLD)
                                                    .text_color(theme.text_primary)
                                                    .child("批量管理工作台"),
                                            )
                                            .child(
                                                div()
                                                    .px_2()
                                                    .py_0p5()
                                                    .rounded(px(4.))
                                                    .bg(if hidden_selected_count > 0 {
                                                        theme.warning_soft
                                                    } else {
                                                        theme.accent_soft
                                                    })
                                                    .text_size(px(11.))
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(if hidden_selected_count > 0 {
                                                        theme.warning
                                                    } else {
                                                        accent_fg
                                                    })
                                                    .child(if hidden_selected_count > 0 {
                                                        format!(
                                                            "已选 {} / 总计 {} 台（含 {} 台筛选外）",
                                                            selected_count,
                                                            total_hosts,
                                                            hidden_selected_count
                                                        )
                                                    } else {
                                                        format!(
                                                            "已选 {} / 总计 {} 台",
                                                            selected_count, total_hosts
                                                        )
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .whitespace_normal()
                                            .text_size(px(12.5))
                                            .text_color(theme.text_secondary)
                                            .child("在左侧勾选多台机器后可一键批量启停、并发测试连通性、统一切换认证策略或批量清理。所有变更原子写入加密仓库，破坏性操作仍受二次确认保护（按 Esc 退出）。"),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        action_button(
                                            "batch-ws-copy-codenames",
                                            format!("复制代号 ({})", selected_count),
                                            theme,
                                            selected_count > 0,
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.copy_codenames_batch_to_clipboard(
                                                &codes_copy_batch,
                                                cx,
                                            );
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-ws-select-all",
                                            "全选当前",
                                            theme,
                                            !visible_ids.is_empty(),
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            for id in &vis_select_all {
                                                this.batch_selected_ids.insert(*id);
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-ws-invert",
                                            "反选",
                                            theme,
                                            !visible_ids.is_empty(),
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            for id in &vis_invert {
                                                if !this.batch_selected_ids.remove(id) {
                                                    this.batch_selected_ids.insert(*id);
                                                }
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-ws-clear",
                                            "清空",
                                            theme,
                                            selected_count > 0,
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.batch_selected_ids.clear();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "batch-ws-exit",
                                            "退出批量",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_3()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_batch_mode(cx);
                                        })),
                                    ),
                            ),
                    )
                    .when(hidden_selected_count > 0, |card| {
                        let keep_set = visible_id_set.clone();
                        card.child(
                            div()
                                .id("batch-ws-hidden-warning")
                                .px_3p5()
                                .py_2p5()
                                .rounded(px(8.))
                                .bg(theme.warning_soft)
                                .border_1()
                                .border_color(theme.warning)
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
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.warning)
                                        .child(format!(
                                            "注意：当前勾选的 {} 台主机中有 {} 台位于当前筛选/分组视图之外，批量操作将对全部 {} 台生效。",
                                            selected_count, hidden_selected_count, selected_count
                                        )),
                                )
                                .child(
                                    action_button(
                                        "batch-ws-keep-visible",
                                        format!("仅保留当前可见 ({})", visible_selected_count),
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .flex_shrink_0()
                                    .border_color(theme.warning)
                                    .text_color(theme.warning)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.batch_selected_ids.retain(|id| keep_set.contains(id));
                                        cx.notify();
                                    })),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .gap_2p5()
                            .child(stat_chip("已选节点", format!("{} 台", selected_count), theme))
                            .child(stat_chip("运行中", format!("{} 台", running_selected), theme))
                            .child(stat_chip(
                                "已停止 / 异常",
                                format!("{} 台", stopped_selected),
                                theme,
                            ))
                            .child(stat_chip(
                                "TOFU 已绑定",
                                format!("{} 台", pinned_selected),
                                theme,
                            )),
                    ),
            )
            // 2. 批量运行控制与连通性
            .child(
                settings_section_card(
                    "批量运行控制与连通性测试",
                    "对勾选的机器节点统一执行启动中转、停止监听、上游连通性并发探针或永久删除。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2p5()
                        .child(
                            action_button(
                                "batch-act-start",
                                format!("批量启动中转 ({})", stopped_selected),
                                theme,
                                stopped_selected > 0,
                                false,
                            )
                            .h(px(34.))
                            .px_3p5()
                            .when(stopped_selected > 0, |b| {
                                b.bg(theme.accent)
                                    .border_color(theme.accent)
                                    .text_color(rgb(0xffffff))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if start_ids.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchStartRelays {
                                        ids: start_ids.clone(),
                                        codenames: start_codes.clone(),
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-stop",
                                format!("批量停止中转 ({})", running_selected),
                                theme,
                                running_selected > 0,
                                true,
                            )
                            .h(px(34.))
                            .px_3p5()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if stop_ids.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchStopRelays {
                                        ids: stop_ids.clone(),
                                        codenames: stop_codes.clone(),
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-test",
                                format!("批量测试上游 ({})", testable_count),
                                theme,
                                testable_count > 0,
                                false,
                            )
                            .h(px(34.))
                            .px_3p5()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.batch_selected_ids.is_empty() {
                                    this.batch_test_selected(cx);
                                }
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-delete",
                                format!("批量删除主机 ({})", selected_count),
                                theme,
                                selected_count > 0,
                                true,
                            )
                            .h(px(34.))
                            .px_3p5()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_del.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchDeleteHosts {
                                        ids: ids_del.clone(),
                                        codenames: codes_del.clone(),
                                    },
                                    cx,
                                );
                            })),
                        ),
                ),
            )
            // 2.5 批量分组管理
            .child(
                settings_section_card(
                    "批量分组管理",
                    "将勾选主机统一归入指定分组（支持 / 多级路径，如 Prod/Web），或一键清除分组归入「未分组」。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(div().flex_1().min_w_0().child(self.batch_group_input.clone()))
                        .child(
                            action_button(
                                "batch-act-group-apply",
                                format!("应用分组 ({})", selected_count),
                                theme,
                                selected_count > 0,
                                false,
                            )
                            .h(px(34.))
                            .px_3()
                            .when(selected_count > 0, |b| {
                                b.bg(theme.accent)
                                    .border_color(theme.accent)
                                    .text_color(rgb(0xffffff))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_group_apply.is_empty() {
                                    return;
                                }
                                let group = crate::models::RelayHost::normalize_group(
                                    &this.batch_group_input.read(cx).text(),
                                );
                                this.request_confirmation(
                                    PendingAction::BatchSetGroup {
                                        ids: ids_group_apply.clone(),
                                        codenames: codes_group_apply.clone(),
                                        group,
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-group-clear",
                                "移入未分组",
                                theme,
                                selected_count > 0,
                                false,
                            )
                            .h(px(34.))
                            .px_3()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_group_clear.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchSetGroup {
                                        ids: ids_group_clear.clone(),
                                        codenames: codes_group_clear.clone(),
                                        group: String::new(),
                                    },
                                    cx,
                                );
                            })),
                        ),
                )
                .when(!existing_groups.is_empty(), |card| {
                    card.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.text_muted)
                                    .child("已有分组快捷填入："),
                            )
                            .children(existing_groups.iter().enumerate().map(|(idx, (g, cnt))| {
                                let g_fill = g.clone();
                                div()
                                    .id(("batch-group-chip", idx))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(4.))
                                    .bg(theme.accent_soft)
                                    .text_size(px(11.))
                                    .text_color(accent_fg)
                                    .cursor_pointer()
                                    .hover(move |s| s.opacity(0.85))
                                    .child(format!("{} ({})", g, cnt))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.batch_group_input.update(cx, |f, cx| {
                                            f.set_text(g_fill.clone(), cx);
                                        });
                                        cx.notify();
                                    }))
                            })),
                    )
                }),
            )
            // 3. 批量安全与认证策略
            .child(
                settings_section_card(
                    "批量安全与认证策略",
                    "一键统一切换 Agent 本地认证模式、轮换 24 位本地固定密码或重置已绑定的 TOFU 远端主机指纹。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2p5()
                        .child(
                            action_button(
                                "batch-act-auth-pwd",
                                "统一设为本地密码",
                                theme,
                                selected_count > 0,
                                false,
                            )
                            .h(px(32.))
                            .px_3()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_auth_pwd.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchSetAuthMode {
                                        ids: ids_auth_pwd.clone(),
                                        codenames: codes_auth_pwd.clone(),
                                        target_mode: AgentAuthMode::EphemeralPassword,
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-auth-key",
                                "统一设为专用密钥",
                                theme,
                                selected_count > 0,
                                false,
                            )
                            .h(px(32.))
                            .px_3()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_auth_key.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchSetAuthMode {
                                        ids: ids_auth_key.clone(),
                                        codenames: codes_auth_key.clone(),
                                        target_mode: AgentAuthMode::DedicatedKey,
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-rotate-pwd",
                                format!("批量重置本地密码 ({})", selected_count),
                                theme,
                                selected_count > 0,
                                true,
                            )
                            .h(px(32.))
                            .px_3()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if ids_rotate.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchRotatePasswords {
                                        ids: ids_rotate.clone(),
                                        codenames: codes_rotate.clone(),
                                    },
                                    cx,
                                );
                            })),
                        )
                        .child(
                            action_button(
                                "batch-act-clear-tofu",
                                format!("批量清除 TOFU 指纹 ({})", pinned_selected),
                                theme,
                                pinned_selected > 0,
                                true,
                            )
                            .h(px(32.))
                            .px_3()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if tofu_ids.is_empty() {
                                    return;
                                }
                                this.request_confirmation(
                                    PendingAction::BatchClearTofuKeys {
                                        ids: tofu_ids.clone(),
                                        codenames: tofu_codes.clone(),
                                        pinned_count: pinned_selected,
                                    },
                                    cx,
                                );
                            })),
                        ),
                ),
            )
            // 4. 已选主机清单
            .child(
                div()
                    .p(px(18.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_3()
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
                                    .child(format!("已勾选机器清单 ({})", selected_count)),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("点击左侧列表卡片可增减勾选"),
                            ),
                    )
                    .when(selected_hosts.is_empty(), |d| {
                        d.child(
                            div()
                                .p_6()
                                .rounded(px(8.))
                                .bg(theme.bg_code)
                                .border_1()
                                .border_color(theme.border)
                                .text_size(px(12.5))
                                .text_color(theme.text_muted)
                                .child("尚未勾选任何主机。请在左侧列表点击目标主机，或点击右上角「全选当前」快速选中。"),
                        )
                    })
                    .children(selected_hosts.into_iter().map(|host| {
                        let id = host.id;
                        let rt = self.runtimes.get(&id).cloned().unwrap_or_default();
                        let is_running = rt.status.is_running();
                        let is_starting = matches!(rt.status, RelayStatus::Starting);
                        let is_error = matches!(rt.status, RelayStatus::Error(_));
                        let is_testing = self.testing_host_ids.contains(&id);
                        let port = rt.status.local_port().unwrap_or(host.local_port);
                        let bind = if host.local_bind_host.trim().is_empty() {
                            "127.0.0.1"
                        } else {
                            host.local_bind_host.trim()
                        };
                        let (status_label, status_bg, status_fg) = if is_testing {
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
                                Hsla::from(theme.bg_subtle),
                                theme.text_muted,
                            )
                        };
                        let copy_btn_id = SharedString::from(format!("batch-copy-code-{}", id));
                        let remove_btn_id = SharedString::from(format!("batch-remove-{}", id));
                        let row_codename_copy = host.codename.clone();
                        div()
                            .px_3p5()
                            .py_2p5()
                            .rounded(px(8.))
                            .bg(theme.bg_elevated)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap_2p5()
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
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap_0p5()
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .truncate()
                                                            .text_size(px(13.))
                                                            .font_weight(gpui::FontWeight::BOLD)
                                                            .text_color(theme.text_primary)
                                                            .child(format!("[{}]", host.codename)),
                                                    )
                                                    .when(!host.group.is_empty(), |el| {
                                                        el.child(
                                                            div()
                                                                .flex_shrink_0()
                                                                .max_w(px(140.))
                                                                .truncate()
                                                                .px_1p5()
                                                                .py(px(1.))
                                                                .rounded(px(3.))
                                                                .bg(theme.accent_soft)
                                                                .text_size(px(10.5))
                                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                                .text_color(accent_fg)
                                                                .child(host.group.clone()),
                                                        )
                                                    })
                                                    .when(
                                                        Self::should_show_host_label(
                                                            &host.label,
                                                            &host.codename,
                                                            &host.group,
                                                        ),
                                                        |el| {
                                                            el.child(
                                                                div()
                                                                    .min_w_0()
                                                                    .truncate()
                                                                    .text_size(px(11.5))
                                                                    .text_color(theme.text_muted)
                                                                    .child(host.label.clone()),
                                                            )
                                                        },
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_secondary)
                                                    .child(format!(
                                                        "{} · {} · {}{}",
                                                        format_host_port(bind, port),
                                                        host.proxy.badge_text(),
                                                        host.agent_auth_mode.label(),
                                                        if host.pinned_host_key_openssh.is_some() {
                                                            " · TOFU 已绑定"
                                                        } else {
                                                            ""
                                                        }
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .px_2()
                                            .py_0p5()
                                            .rounded(px(4.))
                                            .bg(status_bg)
                                            .text_size(px(11.))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(status_fg)
                                            .child(status_label),
                                    )
                                    .child(
                                        action_button(copy_btn_id, "复制代号", theme, true, false)
                                            .h(px(24.))
                                            .px_2()
                                            .text_size(px(11.))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.copy_codename_to_clipboard(
                                                    &row_codename_copy,
                                                    cx,
                                                );
                                            })),
                                    )
                                    .child(
                                        action_button(remove_btn_id, "移除", theme, true, false)
                                            .h(px(24.))
                                            .px_2()
                                            .text_size(px(11.))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.batch_selected_ids.remove(&id);
                                                cx.notify();
                                            })),
                                    ),
                            )
                    })),
            )
    }

    /// 独立「MCP 接入」视图：零监听端口 stdio MCP 配置导出与工具能力总览
    pub(super) fn render_mcp_view(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let exe_path = resolve_agentgate_executable();
        let snippet = render_mcp_config(McpConfigFormat::All, Some(&exe_path));
        let snippet_for_copy = snippet.clone();
        let exe_for_copy = exe_path.clone();
        let pinned_count = self
            .hosts
            .iter()
            .filter(|h| h.pinned_host_key_openssh.is_some())
            .count();

        div()
            .id("mcp-view-scroll")
            .size_full()
            .overflow_y_scroll()
            .p(px(22.))
            .flex()
            .flex_col()
            .gap_4()
            // Hero 卡片
            .child(
                div()
                    .p(px(20.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(16.))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(theme.text_primary)
                                            .child("零监听端口原生 stdio MCP Server"),
                                    )
                                    .child(
                                        div()
                                            .px_2()
                                            .py_0p5()
                                            .rounded(px(4.))
                                            .bg(theme.success_soft)
                                            .text_size(px(11.))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.success)
                                            .child("0 本地端口 · 纯出站"),
                                    ),
                            )
                            .child(
                                div()
                                    .whitespace_normal()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_secondary)
                                    .child("由 AI Agent 通过 stdin/stdout 直接拉起 `agent-gate mcp`，热读取加密仓库 vault.enc 并发起纯出站 SSH / SFTP，所有输出与报错全链路脱敏，无需开启本地监听端口。"),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(stat_chip("托管主机", format!("{} 台", self.hosts.len()), theme))
                            .child(stat_chip(
                                "TOFU 已绑定",
                                format!("{} 台", pinned_count),
                                theme,
                            )),
                    ),
            )
            // 客户端配置卡片
            .child(
                div()
                    .p(px(20.))
                    .rounded(px(12.))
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
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(14.))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(theme.text_primary)
                                            .child("全部客户端接入指引"),
                                    )
                                    .child(
                                        div()
                                            .px_2()
                                            .py_0p5()
                                            .rounded(px(4.))
                                            .bg(theme.bg_elevated)
                                            .border_1()
                                            .border_color(theme.border)
                                            .text_size(px(11.))
                                            .text_color(theme.text_secondary)
                                            .child("Antigravity · Claude Code · Codex"),
                                    ),
                            )
                            .child(
                                action_button(
                                    "mcp-view-copy-snippet",
                                    "一键复制全部指引",
                                    theme,
                                    true,
                                    false,
                                )
                                .bg(theme.accent)
                                .border_color(theme.accent)
                                .text_color(rgb(0xffffff))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                        snippet_for_copy.clone(),
                                    ));
                                    this.push_toast("已复制全部客户端 MCP 接入指引到剪贴板", false, cx);
                                    cx.notify();
                                })),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .p_4()
                            .rounded(px(8.))
                            .bg(theme.bg_code)
                            .border_1()
                            .border_color(theme.border)
                            .text_size(px(12.))
                            .text_color(theme.text_primary)
                            .flex()
                            .flex_col()
                            .gap_1()
                            .children(snippet.lines().map(|line| {
                                div()
                                    .whitespace_normal()
                                    .child(if line.is_empty() {
                                        " ".to_string()
                                    } else {
                                        line.to_string()
                                    })
                            })),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .px_3()
                            .py_2()
                            .rounded(px(7.))
                            .bg(theme.bg_elevated)
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!("二进制路径: {}", exe_path)),
                            )
                            .child(
                                action_button("mcp-copy-exe-path", "复制路径", theme, true, false)
                                    .h(px(24.))
                                    .px_2p5()
                                    .flex_shrink_0()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            exe_for_copy.clone(),
                                        ));
                                        this.push_toast("已复制 agent-gate 绝对路径", false, cx);
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            // 暴露的 4 个 MCP Tools 网格
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2p5()
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text_secondary)
                            .child("对外暴露的 MCP Tools（全部输出严格脱敏）"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(mcp_tool_card(
                                "list_hosts",
                                "查询可用机器代号",
                                "返回 codename、脱敏备注、代理模式、认证方式与 TOFU 绑定状态，绝不暴露真实 IP/端口/密文。",
                                "参数: 无",
                                theme,
                            ))
                            .child(mcp_tool_card(
                                "ssh_exec",
                                "纯出站执行远端命令",
                                "复用短空闲连接池与瞬断退避重试执行非交互命令，返回脱敏后的 exit_code、stdout、stderr。",
                                "参数: codename, command, stdin?, timeout_secs?",
                                theme,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(mcp_tool_card(
                                "ssh_upload",
                                "SFTP 文件与内容上传",
                                "支持上传本地文件、内联 UTF-8 文本或 Base64 二进制内容，并可设置远端 POSIX 文件权限。",
                                "参数: codename, remote_path, local_path | content | content_base64",
                                theme,
                            ))
                            .child(mcp_tool_card(
                                "ssh_download",
                                "SFTP 文件与内容下载",
                                "支持直接保存至本地路径，或返回严格脱敏的 UTF-8 文本 / Base64 内容（内置传输体积上限）。",
                                "参数: codename, remote_path, local_path?, encoding?",
                                theme,
                            )),
                    ),
            )
            // 托管主机代号速查卡片（方便在 MCP 模式下直接点击复制 codename 发给 Agent）
            .when(!self.hosts.is_empty(), |view| {
                let all_codes: Vec<String> = self.hosts.iter().map(|h| h.codename.clone()).collect();
                let all_codes_for_btn = all_codes.clone();
                view.child(
                    div()
                        .p(px(18.))
                        .rounded(px(12.))
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(
                                            div()
                                                .text_size(px(13.5))
                                                .font_weight(gpui::FontWeight::BOLD)
                                                .text_color(theme.text_primary)
                                                .child("托管机器代号速查（点击一键复制发给 Agent）"),
                                        )
                                        .child(
                                            div()
                                                .px_2()
                                                .py_0p5()
                                                .rounded(px(4.))
                                                .bg(theme.bg_elevated)
                                                .text_size(px(11.))
                                                .text_color(theme.text_secondary)
                                                .child(format!("{} 台", all_codes.len())),
                                        ),
                                )
                                .child(
                                    action_button(
                                        "mcp-copy-all-codenames",
                                        "复制全部代号",
                                        theme,
                                        !all_codes_for_btn.is_empty(),
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.copy_codenames_batch_to_clipboard(
                                            &all_codes_for_btn,
                                            cx,
                                        );
                                    })),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .children(all_codes.into_iter().enumerate().map(|(idx, code)| {
                                    let code_click = code.clone();
                                    div()
                                        .id(("mcp-codename-chip", idx))
                                        .h(px(26.))
                                        .px_2p5()
                                        .rounded(px(6.))
                                        .bg(theme.bg_elevated)
                                        .border_1()
                                        .border_color(theme.border)
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .gap_1p5()
                                        .hover(move |s| {
                                            s.bg(theme.accent_soft).border_color(theme.accent)
                                        })
                                        .child(copy_icon(theme.text_muted, 11.5))
                                        .child(
                                            div()
                                                .text_size(px(12.))
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(theme.text_primary)
                                                .child(code),
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.copy_codename_to_clipboard(&code_click, cx);
                                        }))
                                })),
                        ),
                )
            })
    }

    /// 独立「审计日志」全屏视图
    pub(super) fn render_logs_view(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let all_logs = self.collect_audit_logs(self.logs_only_errors);
        let total_log_count = all_logs.len();
        let all_logs_for_copy = all_logs.clone();
        let is_cur_scope = self.log_scope == LogScope::SelectedHost;

        div()
            .size_full()
            .p(px(22.))
            .flex()
            .flex_col()
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .p(px(18.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .flex_shrink_0()
                            .pb_3()
                            .border_b_1()
                            .border_color(theme.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_size(px(15.))
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(theme.text_primary)
                                            .child("安全审计与连接日志"),
                                    )
                                    .child(
                                        div()
                                            .px_2()
                                            .py_0p5()
                                            .rounded(px(4.))
                                            .bg(theme.bg_elevated)
                                            .text_size(px(11.))
                                            .text_color(theme.text_secondary)
                                            .child(format!("{} 条", all_logs.len())),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        action_button(
                                            "logs-view-only-err",
                                            if self.logs_only_errors {
                                                "仅看错误 ✓"
                                            } else {
                                                "仅看错误"
                                            },
                                            theme,
                                            true,
                                            self.logs_only_errors,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.logs_only_errors = !this.logs_only_errors;
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "logs-view-scope-all",
                                            "全部主机",
                                            theme,
                                            is_cur_scope,
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .when(!is_cur_scope, |b| {
                                            b.bg(theme.accent)
                                                .border_color(theme.accent)
                                                .text_color(rgb(0xffffff))
                                                .opacity(1.0)
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.log_scope = LogScope::AllHosts;
                                            this.save_ui_prefs();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "logs-view-scope-cur",
                                            "当前主机",
                                            theme,
                                            !is_cur_scope,
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .when(is_cur_scope, |b| {
                                            b.bg(theme.accent)
                                                .border_color(theme.accent)
                                                .text_color(rgb(0xffffff))
                                                .opacity(1.0)
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.log_scope = LogScope::SelectedHost;
                                            this.save_ui_prefs();
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "logs-view-copy-all",
                                            "复制全部",
                                            theme,
                                            !all_logs_for_copy.is_empty(),
                                            false,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if !all_logs_for_copy.is_empty() {
                                                let text = all_logs_for_copy
                                                    .iter()
                                                    .map(|l| {
                                                        format!(
                                                            "[{}] [{}] {} — {}",
                                                            l.timestamp,
                                                            l.codename,
                                                            l.event,
                                                            l.detail
                                                        )
                                                    })
                                                    .collect::<Vec<_>>()
                                                    .join("\n");
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    text,
                                                ));
                                                this.push_toast(
                                                    format!(
                                                        "已复制 {} 条审计日志到剪贴板",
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
                                            "logs-view-clear",
                                            "清空日志",
                                            theme,
                                            !all_logs.is_empty(),
                                            true,
                                        )
                                        .h(px(28.))
                                        .px_2p5()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if total_log_count > 0 {
                                                this.request_confirmation(
                                                    PendingAction::ClearAuditLogs {
                                                        log_count: total_log_count,
                                                    },
                                                    cx,
                                                );
                                            }
                                        })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("full-audit-log-scroll")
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
                                        .p_6()
                                        .rounded(px(8.))
                                        .bg(theme.bg_code)
                                        .border_1()
                                        .border_color(theme.border)
                                        .text_size(px(12.5))
                                        .text_color(theme.text_muted)
                                        .child("当前筛选条件下暂无审计日志。所有日志均已自动脱敏真实远端地址、端口与凭据。"),
                                )
                            })
                            .children(all_logs.into_iter().take(200).enumerate().map(
                                |(idx, entry)| {
                                    let copy_line = format!(
                                        "[{}] [{}] {} — {}",
                                        entry.timestamp, entry.codename, entry.event, entry.detail
                                    );
                                    div()
                                        .px_3p5()
                                        .py_2p5()
                                        .rounded(px(7.))
                                        .bg(theme.bg_code)
                                        .border_1()
                                        .border_color(if entry.is_error {
                                            theme.danger
                                        } else {
                                            theme.border
                                        })
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_3()
                                        .text_size(px(12.))
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .items_center()
                                                .gap_2p5()
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_color(theme.text_muted)
                                                        .child(entry.timestamp),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .px_2()
                                                        .py_0p5()
                                                        .rounded(px(4.))
                                                        .bg(theme.accent_soft)
                                                        .text_size(px(11.))
                                                        .text_color(theme.accent_hover)
                                                        .child(format!("[{}]", entry.codename)),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .font_weight(gpui::FontWeight::BOLD)
                                                        .text_color(if entry.is_error {
                                                            theme.danger_hover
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
                                            action_button(
                                                ("full-log-copy", idx),
                                                "复制",
                                                theme,
                                                true,
                                                false,
                                            )
                                            .h(px(24.))
                                            .px_2()
                                            .flex_shrink_0()
                                            .text_size(px(11.))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    copy_line.clone(),
                                                ));
                                                this.push_toast("已复制该条日志", false, cx);
                                                cx.notify();
                                            })),
                                        )
                                },
                            ))
                            .when(total_log_count > 200, |d| {
                                d.child(
                                    div()
                                        .py_2()
                                        .text_center()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(format!(
                                            "仅展示最新 200 条，共 {} 条（点击右上角「复制全部」可导出完整审计记录）",
                                            total_log_count
                                        )),
                                )
                            }),
                    ),
            )
    }

    /// 全新 Termius 风格双栏「设置」页面（左侧 4 大设置分组 + 右侧结构化偏好卡片）
    pub(super) fn render_settings_view(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let tabs: [(SettingsTab, &'static str, &'static str, &'static str); 4] = [
            (
                SettingsTab::General,
                "settings-tab-general",
                "通用与外观",
                "主题配色、开机自启与托盘行为",
            ),
            (
                SettingsTab::Security,
                "settings-tab-security",
                "安全与加密仓库",
                "二次确认、本地密钥库与 TOFU 管理",
            ),
            (
                SettingsTab::Network,
                "settings-tab-network",
                "中转与网络重试",
                "默认监听、认证模式与瞬断退避策略",
            ),
            (
                SettingsTab::McpAndImport,
                "settings-tab-mcp-import",
                "MCP 与批量导入",
                "Termius 离线导入、ssh_config 与 MCP",
            ),
        ];

        div()
            .size_full()
            .p(px(22.))
            .flex()
            .flex_row()
            .gap(px(18.))
            // 左侧设置分类菜单
            .child(
                div()
                    .w(px(228.))
                    .flex_shrink_0()
                    .h_full()
                    .p_3()
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(
                        div()
                            .px_2p5()
                            .py_2()
                            .text_size(px(14.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(theme.text_primary)
                            .child("偏好设置"),
                    )
                    .children(tabs.into_iter().map(|(tab, id, title, desc)| {
                        let active = self.settings_tab == tab;
                        let accent_edge = if theme.is_dark {
                            theme.accent_hover
                        } else {
                            theme.accent
                        };
                        div()
                            .id(id)
                            .w_full()
                            .px_3()
                            .py_2p5()
                            .rounded(px(8.))
                            .cursor_pointer()
                            .flex()
                            .flex_col()
                            .gap_0p5()
                            .when(active, |d| {
                                d.bg(theme.bg_elevated)
                                    .border_1()
                                    .border_color(accent_edge)
                            })
                            .when(!active, |d| {
                                d.border_1()
                                    .border_color(theme.bg_surface)
                                    .hover(move |s| s.bg(theme.bg_subtle))
                            })
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(if active {
                                        gpui::FontWeight::BOLD
                                    } else {
                                        gpui::FontWeight::MEDIUM
                                    })
                                    .text_color(if active {
                                        accent_edge
                                    } else {
                                        theme.text_primary
                                    })
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .text_color(theme.text_muted)
                                    .child(desc),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.settings_tab = tab;
                                if tab == SettingsTab::McpAndImport {
                                    this.refresh_detected_termius_dir(cx);
                                }
                                cx.notify();
                            }))
                    })),
            )
            // 右侧设置详情内容区
            .child(
                div()
                    .id("settings-detail-scroll")
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_y_scroll()
                    .pr_1()
                    .child(match self.settings_tab {
                        SettingsTab::General => {
                            self.render_settings_general(theme, cx).into_any_element()
                        }
                        SettingsTab::Security => {
                            self.render_settings_security(theme, cx).into_any_element()
                        }
                        SettingsTab::Network => {
                            self.render_settings_network(theme, cx).into_any_element()
                        }
                        SettingsTab::McpAndImport => self
                            .render_settings_mcp_import(theme, cx)
                            .into_any_element(),
                    }),
            )
    }

    fn render_settings_general(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .w_full()
            .max_w(px(760.))
            .flex()
            .flex_col()
            .gap_4()
            // 主题视觉双选卡片
            .child(
                settings_section_card(
                    "界面主题",
                    "切换深海岩蓝暗色或清爽浅色工作台，所有输入框与预览区即时同步。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .gap_3()
                        .child(
                            theme_preview_card(
                                "settings-theme-dark",
                                "Termius Night (深色)",
                                "深海岩蓝侧栏 + 祖母绿高亮",
                                true,
                                self.is_dark,
                                theme,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.is_dark {
                                    this.is_dark = true;
                                    this.sync_inputs_theme(cx);
                                    this.save_ui_prefs();
                                    this.push_toast("已切换为深色外观 (Termius Night)", false, cx);
                                    cx.notify();
                                }
                            })),
                        )
                        .child(
                            theme_preview_card(
                                "settings-theme-light",
                                "Termius Daylight (浅色)",
                                "冷灰侧栏 + 纯白高对比卡片",
                                false,
                                !self.is_dark,
                                theme,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.is_dark {
                                    this.is_dark = false;
                                    this.sync_inputs_theme(cx);
                                    this.save_ui_prefs();
                                    this.push_toast(
                                        "已切换为浅色外观 (Termius Daylight)",
                                        false,
                                        cx,
                                    );
                                    cx.notify();
                                }
                            })),
                        ),
                ),
            )
            // 启动与窗口行为
            .child(
                settings_section_card(
                    "启动与托盘行为",
                    "配置开机自启动、应用重启后的中转恢复策略及关闭主窗口时的默认动作。",
                    theme,
                )
                .child(settings_toggle_row(
                    "开机自动启动 AgentGate",
                    platform_autostart_hint(),
                    termius_toggle_switch(
                        "toggle-launch-at-login",
                        self.launch_at_login,
                        theme,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        let next = !this.launch_at_login;
                        let mode = this.autostart_launch_mode;
                        match set_autostart_enabled_with_mode(next, mode) {
                            Ok(()) => {
                                this.launch_at_login = next;
                                this.save_ui_prefs();
                                this.push_toast(
                                    if next {
                                        format!(
                                            "已开启：登录系统时自动启动 AgentGate（{}）",
                                            mode.label()
                                        )
                                    } else {
                                        "已关闭：不再随系统开机自动启动".to_string()
                                    },
                                    false,
                                    cx,
                                );
                            }
                            Err(err) => {
                                this.launch_at_login = is_autostart_enabled();
                                this.push_toast(
                                    format!("设置开机自启动失败: {}", err),
                                    true,
                                    cx,
                                );
                            }
                        }
                        cx.notify();
                    })),
                    theme,
                ))
                .child(div().h(px(1.)).bg(theme.border))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .text_size(px(13.))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("开机自启启动方式"),
                                )
                                .child(
                                    div()
                                        .whitespace_normal()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child("控制开机自动启动时静默驻留顶部菜单栏 / 系统托盘，或直接弹出主窗口（默认最小化到菜单栏）。"),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    format_tab_btn(
                                        "settings-autostart-minimized",
                                        if cfg!(target_os = "macos") {
                                            "最小化到菜单栏 (默认)"
                                        } else {
                                            "最小化到托盘 (默认)"
                                        },
                                        self.autostart_launch_mode
                                            == AutostartLaunchMode::MinimizedToTray,
                                        theme,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.autostart_launch_mode
                                            == AutostartLaunchMode::MinimizedToTray
                                        {
                                            return;
                                        }
                                        this.autostart_launch_mode =
                                            AutostartLaunchMode::MinimizedToTray;
                                        this.save_ui_prefs();
                                        if this.launch_at_login {
                                            match set_autostart_enabled_with_mode(
                                                true,
                                                AutostartLaunchMode::MinimizedToTray,
                                            ) {
                                                Ok(()) => this.push_toast(
                                                    format!(
                                                        "已更新开机自启方式：{}（已同步启动项）",
                                                        AutostartLaunchMode::MinimizedToTray
                                                            .label()
                                                    ),
                                                    false,
                                                    cx,
                                                ),
                                                Err(err) => this.push_toast(
                                                    format!("更新开机启动项失败: {}", err),
                                                    true,
                                                    cx,
                                                ),
                                            }
                                        } else {
                                            this.push_toast(
                                                format!(
                                                    "已设为：开机自启时{}",
                                                    AutostartLaunchMode::MinimizedToTray.label()
                                                ),
                                                false,
                                                cx,
                                            );
                                        }
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    format_tab_btn(
                                        "settings-autostart-window",
                                        "打开主窗口",
                                        self.autostart_launch_mode
                                            == AutostartLaunchMode::ShowWindow,
                                        theme,
                                    )
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.autostart_launch_mode
                                            == AutostartLaunchMode::ShowWindow
                                        {
                                            return;
                                        }
                                        this.autostart_launch_mode =
                                            AutostartLaunchMode::ShowWindow;
                                        this.save_ui_prefs();
                                        if this.launch_at_login {
                                            match set_autostart_enabled_with_mode(
                                                true,
                                                AutostartLaunchMode::ShowWindow,
                                            ) {
                                                Ok(()) => this.push_toast(
                                                    "已更新开机自启方式：打开主窗口（已同步启动项）",
                                                    false,
                                                    cx,
                                                ),
                                                Err(err) => this.push_toast(
                                                    format!("更新开机启动项失败: {}", err),
                                                    true,
                                                    cx,
                                                ),
                                            }
                                        } else {
                                            this.push_toast(
                                                "已设为：开机自启时打开主窗口",
                                                false,
                                                cx,
                                            );
                                        }
                                        cx.notify();
                                    })),
                                ),
                        ),
                )
                .child(div().h(px(1.)).bg(theme.border))
                .child(settings_toggle_row(
                    "启动时自动恢复上次运行中的中转",
                    "重新打开 AgentGate 时按原固定端口与本地密码自动恢复之前开启的中转监听。",
                    termius_toggle_switch(
                        "toggle-auto-restore",
                        self.auto_restore_relays,
                        theme,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.auto_restore_relays = !this.auto_restore_relays;
                        this.save_ui_prefs();
                        this.push_toast(
                            if this.auto_restore_relays {
                                "已开启：启动时自动恢复上次运行中的中转"
                            } else {
                                "已关闭：启动后保持中转停止状态"
                            },
                            false,
                            cx,
                        );
                        cx.notify();
                    })),
                    theme,
                ))
                .child(div().h(px(1.)).bg(theme.border))
                .child(settings_toggle_row(
                    "关闭主窗口时收起到菜单栏 / 系统托盘",
                    "保持后台 SSH 中转持续运行；关闭后点击窗口关闭按钮将直接退出应用。",
                    termius_toggle_switch("toggle-close-to-tray", self.close_to_tray, theme)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.close_to_tray = !this.close_to_tray;
                            set_close_to_tray(this.close_to_tray);
                            this.save_ui_prefs();
                            this.push_toast(
                                if this.close_to_tray {
                                    "已开启：关闭窗口时收起到系统菜单栏"
                                } else {
                                    "已关闭：关闭窗口时直接退出程序"
                                },
                                false,
                                cx,
                            );
                            cx.notify();
                        })),
                    theme,
                )),
            )
            // 默认日志范围
            .child(
                settings_section_card(
                    "默认日志视图范围",
                    "控制主机详情与审计日志页默认展示的日志范围。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(format_tab_btn(
                            "settings-log-selected",
                            "当前选中主机",
                            self.log_scope == LogScope::SelectedHost,
                            theme,
                        ).on_click(cx.listener(|this, _, _, cx| {
                            this.log_scope = LogScope::SelectedHost;
                            this.save_ui_prefs();
                            cx.notify();
                        })))
                        .child(format_tab_btn(
                            "settings-log-all",
                            "全部主机汇总",
                            self.log_scope == LogScope::AllHosts,
                            theme,
                        ).on_click(cx.listener(|this, _, _, cx| {
                            this.log_scope = LogScope::AllHosts;
                            this.save_ui_prefs();
                            cx.notify();
                        }))),
                ),
            )
    }

    fn render_settings_security(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let data_dir_str = self.storage.base_dir().to_string_lossy().to_string();
        let data_dir_copy = data_dir_str.clone();
        let data_dir_open = self.storage.base_dir().to_path_buf();
        let pinned_count = self
            .hosts
            .iter()
            .filter(|h| h.pinned_host_key_openssh.is_some())
            .count();

        div()
            .w_full()
            .max_w(px(760.))
            .flex()
            .flex_col()
            .gap_4()
            // 操作确认与敏感显示
            .child(
                settings_section_card(
                    "交互安全护栏",
                    "控制快捷操作是否弹出确认框。删除主机、停止中转、清除 TOFU 指纹等破坏性操作始终强制二次确认。",
                    theme,
                )
                .child(settings_toggle_row(
                    "快捷操作启用二次确认弹窗",
                    "关闭后，启动中转、复制配置卡片/命令、切换认证方式将直接生效，减少重复点击。",
                    termius_toggle_switch(
                        "toggle-confirm-non-destructive",
                        self.require_confirm_non_destructive,
                        theme,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.require_confirm_non_destructive =
                            !this.require_confirm_non_destructive;
                        this.save_ui_prefs();
                        this.push_toast(
                            if this.require_confirm_non_destructive {
                                "已开启：全部操作均需二次确认"
                            } else {
                                "已精简：仅破坏性操作弹出二次确认"
                            },
                            false,
                            cx,
                        );
                        cx.notify();
                    })),
                    theme,
                ))
                .child(div().h(px(1.)).bg(theme.border))
                .child(settings_toggle_row(
                    "默认明文显示本地连接密码",
                    "开启后在主机详情页默认直接展示 24 位本地连接密码（仍仅含本地中转密码，非真实远端密码）。",
                    termius_toggle_switch(
                        "toggle-default-show-pwd",
                        self.default_show_local_pwd,
                        theme,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.default_show_local_pwd = !this.default_show_local_pwd;
                        this.show_local_pwd = this.default_show_local_pwd;
                        this.save_ui_prefs();
                        cx.notify();
                    })),
                    theme,
                )),
            )
            // 本机加密仓库与目录
            .child(
                settings_section_card(
                    "本机加密仓库 (Vault)",
                    "真实远端地址、端口、用户名、真实密码/私钥与代理凭据全部加密存储在本地，永不上传云端。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(info_pill("AES-256-GCM 认证加密", theme.success_soft, theme.success))
                        .child(info_pill(
                            "PBKDF2-HMAC-SHA256 (100k)",
                            theme.brand_blue_soft,
                            theme.brand_blue,
                        ))
                        .when(cfg!(target_os = "macos"), |d| {
                            d.child(info_pill(
                                "macOS Keychain 托管",
                                theme.accent_soft,
                                theme.accent_hover,
                            ))
                        }),
                )
                .child(
                    div()
                        .px_3()
                        .py_2p5()
                        .rounded(px(8.))
                        .bg(theme.bg_code)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.))
                                .text_color(theme.text_primary)
                                .child(data_dir_str),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(
                                    action_button(
                                        "settings-copy-vault-dir",
                                        "复制路径",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            data_dir_copy.clone(),
                                        ));
                                        this.push_toast("已复制加密仓库目录路径", false, cx);
                                        cx.notify();
                                    })),
                                )
                                .child(
                                    action_button(
                                        "settings-open-vault-dir",
                                        "打开目录",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        match open_directory_in_file_manager(&data_dir_open) {
                                            Ok(()) => this.push_toast(
                                                "已在系统文件管理器中打开数据目录",
                                                false,
                                                cx,
                                            ),
                                            Err(err) => this.push_toast(
                                                format!("打开目录失败: {}", err),
                                                true,
                                                cx,
                                            ),
                                        }
                                        cx.notify();
                                    })),
                                ),
                        ),
                ),
            )
            // TOFU 主机密钥指纹管理
            .child(
                settings_section_card(
                    "上游主机公钥 TOFU 指纹管理",
                    "首次连接自动记录远端 SSH 主机公钥并恒定时间校验，若远端重装系统导致 HostKey 变更可在此重置。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.text_secondary)
                                .child(format!(
                                    "当前已绑定远端主机公钥：{} / {} 台",
                                    pinned_count,
                                    self.hosts.len()
                                )),
                        )
                        .child(
                            action_button(
                                "settings-clear-all-tofu",
                                "清除全部 TOFU 指纹",
                                theme,
                                pinned_count > 0,
                                true,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if pinned_count > 0 {
                                    this.request_confirmation(
                                        PendingAction::ClearAllTofuKeys { pinned_count },
                                        cx,
                                    );
                                }
                            })),
                        ),
                ),
            )
    }

    fn render_settings_network(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_ipv4 = self.default_local_bind_host == "127.0.0.1";
        let is_pwd_default = self.default_agent_auth_mode == AgentAuthMode::EphemeralPassword;

        div()
            .w_full()
            .max_w(px(760.))
            .flex()
            .flex_col()
            .gap_4()
            // 新建主机默认中转参数
            .child(
                settings_section_card(
                    "新建主机默认中转配置",
                    "新建主机或批量导入时自动预填的本机回环监听地址与 Agent 认证方式（严禁非回环地址）。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child("默认本机回环监听地址"),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(format_tab_btn(
                                    "settings-bind-ipv4",
                                    "127.0.0.1 (IPv4 推荐)",
                                    is_ipv4,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.default_local_bind_host = "127.0.0.1".to_string();
                                    this.save_ui_prefs();
                                    cx.notify();
                                })))
                                .child(format_tab_btn(
                                    "settings-bind-ipv6",
                                    "::1 (IPv6 回环)",
                                    !is_ipv4,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.default_local_bind_host = "::1".to_string();
                                    this.save_ui_prefs();
                                    cx.notify();
                                }))),
                        ),
                )
                .child(div().h(px(1.)).bg(theme.border))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child("默认 Agent 本地认证方式"),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .child(format_tab_btn(
                                    "settings-auth-pwd",
                                    "本地固定密码 (24位)",
                                    is_pwd_default,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.default_agent_auth_mode = AgentAuthMode::EphemeralPassword;
                                    this.save_ui_prefs();
                                    cx.notify();
                                })))
                                .child(format_tab_btn(
                                    "settings-auth-key",
                                    "专用本地密钥 (Ed25519)",
                                    !is_pwd_default,
                                    theme,
                                ).on_click(cx.listener(|this, _, _, cx| {
                                    this.default_agent_auth_mode = AgentAuthMode::DedicatedKey;
                                    this.save_ui_prefs();
                                    cx.notify();
                                }))),
                        ),
                ),
            )
            // 上游瞬断自动退避重试策略
            .child(
                settings_section_card(
                    "上游瞬断自动退避重试",
                    "应对公网抖动、代理闪断或 SSH 握手瞬时超时；修改后对后续新会话立即生效。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .children(
                            [
                                (
                                    UpstreamRetryProfile::Off,
                                    "settings-retry-off",
                                    "关闭 (0 次)",
                                ),
                                (
                                    UpstreamRetryProfile::Standard,
                                    "settings-retry-std",
                                    "标准 (2 次 · 300ms / 800ms)",
                                ),
                                (
                                    UpstreamRetryProfile::Aggressive,
                                    "settings-retry-agg",
                                    "增强 (3 次 · 300 / 800 / 1500ms)",
                                ),
                            ]
                            .into_iter()
                            .map(|(prof, id, label)| {
                                format_tab_btn(
                                    id,
                                    label,
                                    self.upstream_retry_profile == prof,
                                    theme,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.upstream_retry_profile = prof;
                                    set_runtime_retry_profile(prof);
                                    this.save_ui_prefs();
                                    this.push_toast(
                                        format!("已更新上游瞬断重试策略：{}", prof.label()),
                                        false,
                                        cx,
                                    );
                                    cx.notify();
                                }))
                            }),
                        ),
                )
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(7.))
                        .bg(theme.warning_soft)
                        .text_size(px(11.5))
                        .text_color(theme.warning)
                        .child("安全红线：若发生 TOFU 主机公钥指纹不匹配，或真实密码 / 私钥 / 代理认证被拒绝，系统始终立即中止报错，绝不触发重试。"),
                ),
            )
    }

    fn render_settings_mcp_import(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let exe_path = resolve_agentgate_executable();
        let termius_cli_cmd = format!("\"{}\" import-termius", exe_path);
        let termius_cli_copy = termius_cli_cmd.clone();
        let detected_termius_dir = self.detected_termius_dir.as_ref();
        let cli_import_cmd = format!("\"{}\" import-ssh-config ~/.ssh/config", exe_path);
        let cli_import_copy = cli_import_cmd.clone();

        div()
            .w_full()
            .max_w(px(760.))
            .flex()
            .flex_col()
            .gap_4()
            .child(
                settings_section_card(
                    "Termius 本地离线全量同步（原生 Rust · 去重且以 Termius 为准）",
                    "无需运行 Termius，直接只读解密本地 IndexedDB（含共享身份表），全量迁移主机、密码、私钥/口令、SOCKS5/HTTP 代理、嵌套分组与 known_hosts TOFU 指纹。已存在主机以 Termius 上游配置覆盖更新（保留本机代号/固定端口/Agent 凭据），自动清理已在 Termius 中删除的历史同步条目，且保留不同代理线路的纯手动主机（同端点同代理的历史重复项会自动去重）。",
                    theme,
                )
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(7.))
                        .bg(if detected_termius_dir.is_some() {
                            theme.success_soft
                        } else {
                            Hsla::from(theme.bg_elevated)
                        })
                        .border_1()
                        .border_color(theme.border)
                        .text_size(px(11.5))
                        .text_color(if detected_termius_dir.is_some() {
                            theme.success
                        } else {
                            theme.text_muted
                        })
                        .child(match detected_termius_dir {
                            Some(p) => format!("已检测到本机 Termius 数据目录：{}", p.display()),
                            None => "未自动检测到默认 Termius 数据目录，可点击下方按钮手动选择 Termius 备份目录。".to_string(),
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap_2p5()
                        .child(
                            action_button(
                                "settings-btn-import-termius-auto",
                                if self.importing_termius {
                                    "正在读取与同步..."
                                } else {
                                    "全量同步本机 Termius"
                                },
                                theme,
                                !self.importing_termius,
                                false,
                            )
                            .bg(theme.accent)
                            .border_color(theme.accent)
                            .text_color(rgb(0xffffff))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.importing_termius {
                                    this.spawn_import_termius_local(None, cx);
                                }
                            })),
                        )
                        .child(
                            action_button(
                                "settings-btn-import-termius-dir",
                                "选择 Termius 备份目录",
                                theme,
                                !self.importing_termius,
                                false,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.spawn_import_termius_dir_dialog(cx);
                            })),
                        )
                        .child(
                            action_button(
                                "settings-copy-termius-cli",
                                "复制 CLI 命令",
                                theme,
                                true,
                                false,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    termius_cli_copy.clone(),
                                ));
                                this.push_toast("已复制 Termius 离线导入 CLI 命令", false, cx);
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(7.))
                        .bg(theme.bg_code)
                        .border_1()
                        .border_color(theme.border)
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(termius_cli_cmd),
                ),
            )
            .child(
                settings_section_card(
                    "OpenSSH ssh_config 批量导入",
                    "从本机 ~/.ssh/config 或标准 OpenSSH 配置文件一键导入主机，自动规范化去重代号、避开 codename == real_user 约束，并自动导入可读 IdentityFile 私钥。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2p5()
                        .child(
                            action_button(
                                "settings-btn-import-ssh",
                                if self.importing_ssh_config {
                                    "导入 ssh_config 中..."
                                } else {
                                    "选择 ssh_config 文件导入"
                                },
                                theme,
                                !self.importing_ssh_config,
                                false,
                            )
                            .bg(theme.accent)
                            .border_color(theme.accent)
                            .text_color(rgb(0xffffff))
                            .on_click(cx.listener(|this, _, _, cx| {
                                if !this.importing_ssh_config {
                                    this.spawn_import_ssh_config_dialog(cx);
                                }
                            })),
                        )
                        .child(
                            action_button(
                                "settings-copy-import-cli",
                                "复制 CLI 导入命令",
                                theme,
                                true,
                                false,
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    cli_import_copy.clone(),
                                ));
                                this.push_toast("已复制 CLI 批量导入命令", false, cx);
                                cx.notify();
                            })),
                        ),
                )
                .child(
                    div()
                        .px_3()
                        .py_2()
                        .rounded(px(7.))
                        .bg(theme.bg_code)
                        .border_1()
                        .border_color(theme.border)
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(cli_import_cmd),
                ),
            )
            .child(
                settings_section_card(
                    "零端口 stdio MCP 快捷接入",
                    "兼容 Antigravity (~/.gemini/config/mcp_config.json)、Claude Code 与 Codex，支持 list_hosts / ssh_exec / ssh_upload / ssh_download。",
                    theme,
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            action_button(
                                "settings-copy-mcp-all",
                                "复制全部客户端指引",
                                theme,
                                true,
                                false,
                            )
                            .bg(theme.accent)
                            .border_color(theme.accent)
                            .text_color(rgb(0xffffff))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let text = render_mcp_config(McpConfigFormat::All, None);
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                                this.push_toast("已复制全部客户端 MCP 接入指引", false, cx);
                                cx.notify();
                            })),
                        )
                        .child(
                            action_button(
                                "settings-goto-mcp-view",
                                "打开 MCP 接入中心 →",
                                theme,
                                true,
                                false,
                            )
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.nav_section = NavSection::Mcp;
                                cx.notify();
                            })),
                        ),
                ),
            )
    }

    /// 独立顶层「关于软件」页面（含应用内真实检查更新、构建信息、路径与快捷键速查）
    pub(super) fn render_about_view(
        &self,
        theme: WorkbenchTheme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let exe_path = resolve_agentgate_executable();
        let exe_copy = exe_path.clone();
        let data_dir_str = self.storage.base_dir().to_string_lossy().to_string();
        let data_dir_open = self.storage.base_dir().to_path_buf();
        let running_count = self
            .runtimes
            .values()
            .filter(|r| r.status.is_running())
            .count();
        let total_conns: u64 = self.runtimes.values().map(|r| r.total_connections).sum();
        let pinned_count = self
            .hosts
            .iter()
            .filter(|h| h.pinned_host_key_openssh.is_some())
            .count();

        let os_label = match std::env::consts::OS {
            "macos" => "macOS",
            "windows" => "Windows",
            "linux" => "Linux",
            other => other,
        };
        let build_profile = if cfg!(debug_assertions) {
            "Debug"
        } else {
            "Release"
        };
        let platform_summary = format!(
            "{} / {} ({})",
            os_label,
            std::env::consts::ARCH,
            build_profile
        );
        let accent_fg = if theme.is_dark {
            theme.accent_hover
        } else {
            theme.accent
        };
        let is_checking = self.update_state.is_checking();

        // 脱敏诊断摘要（绝不包含真实主机、用户名、密码/私钥、代理地址或本机用户名路径）
        let diag_summary = format!(
            "AgentGate v{}\nPlatform: {} / {} ({})\nHosts: {} total, {} running, {} TOFU pinned\nTotal Relay Sessions: {}\nAutostart: {} ({})\nRetry Profile: {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            build_profile,
            self.hosts.len(),
            running_count,
            pinned_count,
            total_conns,
            if self.launch_at_login {
                "enabled"
            } else {
                "disabled"
            },
            self.autostart_launch_mode.label(),
            self.upstream_retry_profile.label(),
        );

        let update_panel = match &self.update_state {
            UpdateCheckState::Idle => None,
            UpdateCheckState::Checking => Some(
                div()
                    .w_full()
                    .p(px(16.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
                    .border_1()
                    .border_color(theme.border_focus)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(info_pill("检查中", theme.accent_soft, accent_fg))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .text_color(theme.text_primary)
                                    .child("正在连接 GitHub Releases API 查询最新版本..."),
                            ),
                    )
                    .into_any_element(),
            ),
            UpdateCheckState::UpToDate {
                current,
                latest,
                checked_at,
            } => {
                let release_url = latest.html_url.clone();
                let date_hint = if latest.published_date.is_empty() {
                    String::new()
                } else {
                    format!(" · 发布于 {}", latest.published_date)
                };
                Some(
                    div()
                        .w_full()
                        .p(px(16.))
                        .rounded(px(12.))
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_3()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap_2()
                                .child(info_pill("已是最新", theme.success_soft, theme.success))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .text_color(theme.text_primary)
                                        .child(format!(
                                            "当前 v{} 已是最新版本（远端最新 {}{}）",
                                            current, latest.tag_name, date_hint
                                        )),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(format!("检查时间 {}", checked_at)),
                                ),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(
                                    action_button(
                                        "about-view-current-release",
                                        "查看发行说明",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(28.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        match open_url_in_browser(&release_url) {
                                            Ok(()) => this.push_toast(
                                                "已在浏览器中打开发行说明",
                                                false,
                                                cx,
                                            ),
                                            Err(err) => this.push_toast(
                                                format!("打开链接失败: {}", err),
                                                true,
                                                cx,
                                            ),
                                        }
                                        cx.notify();
                                    })),
                                ),
                        )
                        .into_any_element(),
                )
            }
            UpdateCheckState::UpdateAvailable {
                current,
                latest,
                checked_at,
            } => {
                let release_url = latest.html_url.clone();
                let asset_info = latest
                    .platform_asset_name
                    .clone()
                    .zip(latest.platform_asset_url.clone());
                let notes = latest.notes_preview.clone();
                let date_suffix = if latest.published_date.is_empty() {
                    String::new()
                } else {
                    format!(" · 发布于 {}", latest.published_date)
                };
                Some(
                    div()
                        .w_full()
                        .p(px(18.))
                        .rounded(px(12.))
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(accent_fg)
                        .flex()
                        .flex_col()
                        .gap_3()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(info_pill("发现新版本", theme.accent_soft, accent_fg))
                                        .child(
                                            div()
                                                .text_size(px(13.5))
                                                .font_weight(gpui::FontWeight::BOLD)
                                                .text_color(theme.text_primary)
                                                .child(format!(
                                                    "v{} → {}{}",
                                                    current, latest.tag_name, date_suffix
                                                )),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(format!("检查时间 {}", checked_at)),
                                ),
                        )
                        .when(!notes.is_empty(), |card| {
                            card.child(
                                div()
                                    .w_full()
                                    .px_3()
                                    .py_2p5()
                                    .rounded(px(8.))
                                    .bg(theme.bg_code)
                                    .border_1()
                                    .border_color(theme.border)
                                    .whitespace_normal()
                                    .text_size(px(12.))
                                    .text_color(theme.text_secondary)
                                    .child(notes),
                            )
                        })
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_2()
                                .when_some(asset_info, |row, (asset_name, asset_url)| {
                                    row.child(
                                        action_button(
                                            "about-download-platform-asset",
                                            "下载当前平台安装包",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .bg(theme.accent)
                                        .border_color(theme.accent)
                                        .text_color(rgb(0xffffff))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            match open_url_in_browser(&asset_url) {
                                                Ok(()) => this.push_toast(
                                                    format!("正在浏览器下载 {}", asset_name),
                                                    false,
                                                    cx,
                                                ),
                                                Err(err) => this.push_toast(
                                                    format!("打开下载链接失败: {}", err),
                                                    true,
                                                    cx,
                                                ),
                                            }
                                            cx.notify();
                                        })),
                                    )
                                })
                                .child(
                                    action_button(
                                        "about-open-new-release-page",
                                        "查看完整 Release 页面",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        match open_url_in_browser(&release_url) {
                                            Ok(()) => this.push_toast(
                                                "已在浏览器中打开新版本 Release 页面",
                                                false,
                                                cx,
                                            ),
                                            Err(err) => this.push_toast(
                                                format!("打开链接失败: {}", err),
                                                true,
                                                cx,
                                            ),
                                        }
                                        cx.notify();
                                    })),
                                ),
                        )
                        .into_any_element(),
                )
            }
            UpdateCheckState::Error {
                message,
                checked_at,
            } => Some(
                div()
                    .w_full()
                    .p(px(16.))
                    .rounded(px(12.))
                    .bg(theme.bg_surface)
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
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(info_pill("检查失败", theme.danger_soft, theme.danger))
                                    .child(
                                        div()
                                            .text_size(px(11.5))
                                            .text_color(theme.text_muted)
                                            .child(format!("检查时间 {}", checked_at)),
                                    ),
                            )
                            .child(
                                div()
                                    .whitespace_normal()
                                    .text_size(px(12.))
                                    .text_color(theme.text_secondary)
                                    .child(message.clone()),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                action_button(
                                    "about-retry-update-check",
                                    "重试",
                                    theme,
                                    true,
                                    false,
                                )
                                .h(px(28.))
                                .px_2p5()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.spawn_check_for_updates(cx);
                                })),
                            )
                            .child(
                                action_button(
                                    "about-open-releases-fallback",
                                    "打开 Releases",
                                    theme,
                                    true,
                                    false,
                                )
                                .h(px(28.))
                                .px_2p5()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    match open_url_in_browser(RELEASES_URL) {
                                        Ok(()) => this.push_toast(
                                            "已在浏览器中打开 Releases 页面",
                                            false,
                                            cx,
                                        ),
                                        Err(err) => this.push_toast(
                                            format!("打开链接失败: {}", err),
                                            true,
                                            cx,
                                        ),
                                    }
                                    cx.notify();
                                })),
                            ),
                    )
                    .into_any_element(),
            ),
        };

        div()
            .id("about-page-scroll")
            .size_full()
            .overflow_y_scroll()
            .p(px(24.))
            .flex()
            .flex_col()
            .items_center()
            .child(
                div()
                    .w_full()
                    .max_w(px(780.))
                    .flex()
                    .flex_col()
                    .gap_4()
                    // 1. 软件品牌与检查更新 Hero 卡片
                    .child(
                        div()
                            .p(px(22.))
                            .rounded(px(12.))
                            .bg(theme.bg_surface)
                            .border_1()
                            .border_color(theme.border)
                            .flex()
                            .flex_col()
                            .gap_4()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_3p5()
                                    .child(brand_emblem(theme))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .text_size(px(17.))
                                                            .font_weight(gpui::FontWeight::BOLD)
                                                            .text_color(theme.text_primary)
                                                            .child("AgentGate"),
                                                    )
                                                    .child(info_pill(
                                                        concat!("v", env!("CARGO_PKG_VERSION")),
                                                        theme.accent_soft,
                                                        accent_fg,
                                                    ))
                                                    .child(info_pill(
                                                        "MIT License",
                                                        theme.success_soft,
                                                        theme.success,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .whitespace_normal()
                                                    .text_size(px(12.5))
                                                    .text_color(theme.text_secondary)
                                                    .child("专为 AI Agent 打造的本地零凭据泄露 SSH 隔离工作台与零监听端口 stdio MCP Server。真实远端地址、认证密钥与代理凭据全程隔离在本地加密库内，不向 AI 客户端暴露任何真实凭据。"),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        action_button(
                                            "about-check-updates",
                                            if is_checking {
                                                "正在检查更新..."
                                            } else {
                                                "检查更新"
                                            },
                                            theme,
                                            !is_checking,
                                            false,
                                        )
                                        .bg(theme.accent)
                                        .border_color(theme.accent)
                                        .text_color(rgb(0xffffff))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.spawn_check_for_updates(cx);
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "about-open-repo",
                                            "GitHub 仓库",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            match open_url_in_browser(REPO_URL) {
                                                Ok(()) => this.push_toast(
                                                    "已在浏览器中打开 GitHub 仓库",
                                                    false,
                                                    cx,
                                                ),
                                                Err(err) => this.push_toast(
                                                    format!("打开链接失败: {}", err),
                                                    true,
                                                    cx,
                                                ),
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "about-open-issues",
                                            "问题反馈",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            match open_url_in_browser(ISSUES_URL) {
                                                Ok(()) => this.push_toast(
                                                    "已在浏览器中打开 Issues 反馈页",
                                                    false,
                                                    cx,
                                                ),
                                                Err(err) => this.push_toast(
                                                    format!("打开链接失败: {}", err),
                                                    true,
                                                    cx,
                                                ),
                                            }
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        action_button(
                                            "about-copy-diag",
                                            "复制脱敏诊断信息",
                                            theme,
                                            true,
                                            false,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                diag_summary.clone(),
                                            ));
                                            this.push_toast(
                                                "已复制脱敏诊断信息（不含任何主机地址或凭据）",
                                                false,
                                                cx,
                                            );
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    // 2. 应用内检查更新实时状态卡片（触发检查后展示）
                    .when_some(update_panel, |col, panel| col.child(panel))
                    // 3. 实时工作台统计
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(stat_chip("主机总数", format!("{} 台", self.hosts.len()), theme))
                            .child(stat_chip("运行中转", format!("{} 台", running_count), theme))
                            .child(stat_chip("TOFU 绑定", format!("{} 台", pinned_count), theme))
                            .child(stat_chip("累计中转会话", format!("{} 次", total_conns), theme)),
                    )
                    // 4. 软件与构建信息卡片
                    .child(
                        settings_section_card(
                            "软件与构建信息",
                            "当前二进制构建环境、安全隔离特性、开源许可与本地运行路径。",
                            theme,
                        )
                        .child(about_meta_row(
                            "软件版本",
                            format!("AgentGate v{}", env!("CARGO_PKG_VERSION")),
                            theme,
                        ))
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(about_meta_row("运行平台", platform_summary, theme))
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(about_meta_row(
                            "核心技术栈",
                            "Rust (Edition 2024) · GPUI 0.2 · russh 0.65 · ring (AES-256-GCM)"
                                .to_string(),
                            theme,
                        ))
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(about_meta_row(
                            "安全隔离架构",
                            "零端口 stdio MCP · 回环中转隔离 · TOFU 指纹校验 · 敏感内存清零"
                                .to_string(),
                            theme,
                        ))
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(about_meta_row(
                            "开源协议",
                            "MIT License · Copyright (c) 2026 aurorax-neo".to_string(),
                            theme,
                        ))
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .py_0p5()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_muted)
                                                .child("当前可执行文件"),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(12.))
                                                .text_color(theme.text_primary)
                                                .child(exe_path),
                                        ),
                                )
                                .child(
                                    action_button(
                                        "about-copy-exe",
                                        "复制路径",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            exe_copy.clone(),
                                        ));
                                        this.push_toast("已复制当前可执行文件路径", false, cx);
                                        cx.notify();
                                    })),
                                ),
                        )
                        .child(div().h(px(1.)).bg(theme.border))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .py_0p5()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap_0p5()
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_muted)
                                                .child("本地加密仓库目录"),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_size(px(12.))
                                                .text_color(theme.text_primary)
                                                .child(data_dir_str),
                                        ),
                                )
                                .child(
                                    action_button(
                                        "about-open-vault",
                                        "打开目录",
                                        theme,
                                        true,
                                        false,
                                    )
                                    .h(px(26.))
                                    .px_2p5()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        match open_directory_in_file_manager(&data_dir_open) {
                                            Ok(()) => this.push_toast(
                                                "已在系统文件管理器中打开加密仓库目录",
                                                false,
                                                cx,
                                            ),
                                            Err(err) => this.push_toast(
                                                format!("打开目录失败: {}", err),
                                                true,
                                                cx,
                                            ),
                                        }
                                        cx.notify();
                                    })),
                                ),
                        ),
                    )
                    // 5. 常用快捷键速查
                    .child(
                        settings_section_card(
                            "常用快捷键",
                            "工作台、输入框与模态框全局快捷键速查。",
                            theme,
                        )
                        .child(shortcut_row("Cmd+F / Ctrl+F", "聚焦顶部搜索框快速筛选主机", theme))
                        .child(shortcut_row("Cmd+N / Ctrl+N", "打开新建主机弹窗", theme))
                        .child(shortcut_row("↑ / ↓", "在主机列表中切换选中节点", theme))
                        .child(shortcut_row(
                            "Enter / Cmd+Enter",
                            "确认二次弹窗或在编辑弹窗提交保存",
                            theme,
                        ))
                        .child(shortcut_row(
                            "Esc",
                            "取消确认框 / 关闭弹窗 / 退出批量 / 清空搜索",
                            theme,
                        ))
                        .child(shortcut_row(
                            "Tab / Shift+Tab",
                            "在弹窗可见输入框内循环切换焦点",
                            theme,
                        ))
                        .child(shortcut_row(
                            "Opt+←/→ / Cmd+←/→",
                            "输入框按词/行首尾跳转（配合 Shift 选区）",
                            theme,
                        ))
                        .child(shortcut_row("Cmd+W / Ctrl+W", "隐藏工作台至菜单栏 / 托盘", theme))
                        .child(shortcut_row("Cmd+Q / Ctrl+Q", "优雅停止全部中转并退出", theme)),
                    ),
            )
    }
}

fn spawn_and_reap(mut cmd: std::process::Command) -> std::io::Result<()> {
    let mut child = cmd.spawn()?;
    // 后台线程回收外部拉起子进程，防止常驻菜单栏进程在 Unix 上累积 `<defunct>` 僵尸进程（修复 [LOW-04]）
    let _ = std::thread::Builder::new()
        .name("agentgate-child-reap".into())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

fn open_url_in_browser(url: &str) -> std::io::Result<()> {
    if !url.starts_with("https://")
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "仅允许打开标准 HTTPS 链接",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        cmd.arg(url);
        spawn_and_reap(cmd)
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new(crate::storage::windows_system32_exe("rundll32.exe"));
        cmd.args(["url.dll,FileProtocolHandler", url]);
        spawn_and_reap(cmd)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(url);
        spawn_and_reap(cmd)
    }
}

fn about_meta_row(label: &'static str, value: String, theme: WorkbenchTheme) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .py_0p5()
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(12.))
                .text_color(theme.text_muted)
                .child(label),
        )
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_size(px(12.))
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(theme.text_primary)
                .child(value),
        )
}

fn open_directory_in_file_manager(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("open");
        cmd.arg(path);
        spawn_and_reap(cmd)
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new(crate::storage::windows_system_root_exe("explorer.exe"));
        cmd.arg(path);
        spawn_and_reap(cmd)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let mut cmd = std::process::Command::new("xdg-open");
        cmd.arg(path);
        spawn_and_reap(cmd)
    }
}

fn filter_pill(
    id: &'static str,
    label: &'static str,
    active: bool,
    theme: WorkbenchTheme,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .h(px(26.))
        .px_2p5()
        .rounded(px(5.))
        .cursor_pointer()
        .flex()
        .items_center()
        .text_size(px(11.5))
        .font_weight(if active {
            gpui::FontWeight::SEMIBOLD
        } else {
            gpui::FontWeight::MEDIUM
        })
        .when(active, |d| d.bg(theme.bg_elevated).text_color(theme.text_primary))
        .when(!active, |d| {
            d.text_color(theme.text_muted)
                .hover(move |s| s.text_color(theme.text_secondary))
        })
        .child(label)
}

fn format_tab_btn(
    id: &'static str,
    label: &'static str,
    active: bool,
    theme: WorkbenchTheme,
) -> gpui::Stateful<gpui::Div> {
    let accent_fg = if theme.is_dark {
        theme.accent_hover
    } else {
        theme.accent
    };
    div()
        .id(id)
        .h(px(30.))
        .px_3()
        .rounded(px(6.))
        .border_1()
        .border_color(if active { accent_fg } else { theme.border })
        .bg(if active {
            theme.accent_soft
        } else {
            Hsla::from(theme.bg_elevated)
        })
        .text_size(px(12.))
        .font_weight(if active {
            gpui::FontWeight::SEMIBOLD
        } else {
            gpui::FontWeight::MEDIUM
        })
        .text_color(if active {
            accent_fg
        } else {
            theme.text_secondary
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .when(!active, |d| d.hover(move |s| s.bg(theme.bg_subtle)))
        .child(label)
}

fn settings_section_card(
    title: &'static str,
    subtitle: &'static str,
    theme: WorkbenchTheme,
) -> gpui::Div {
    div()
        .w_full()
        .p(px(18.))
        .rounded(px(12.))
        .bg(theme.bg_surface)
        .border_1()
        .border_color(theme.border)
        .flex()
        .flex_col()
        .gap_3p5()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_size(px(14.))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(theme.text_primary)
                        .child(title),
                )
                .child(
                    div()
                        .whitespace_normal()
                        .text_size(px(12.))
                        .text_color(theme.text_muted)
                        .child(subtitle),
                ),
        )
}

fn settings_toggle_row(
    title: &'static str,
    desc: &'static str,
    control: impl IntoElement,
    theme: WorkbenchTheme,
) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .child(title),
                )
                .child(
                    div()
                        .whitespace_normal()
                        .text_size(px(11.5))
                        .text_color(theme.text_muted)
                        .child(desc),
                ),
        )
        .child(control)
}

fn theme_preview_card(
    id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    preview_dark: bool,
    selected: bool,
    theme: WorkbenchTheme,
) -> gpui::Stateful<gpui::Div> {
    let preview = if preview_dark {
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
        .id(id)
        .flex_1()
        .p_3()
        .rounded(px(10.))
        .border_1()
        .border_color(if selected { accent_edge } else { theme.border })
        .bg(if selected {
            theme.bg_elevated
        } else {
            theme.bg_app
        })
        .cursor_pointer()
        .hover(move |s| s.bg(theme.bg_subtle))
        .flex()
        .flex_col()
        .gap_2p5()
        // 迷你 Termius 界面色板缩略预览
        .child(
            div()
                .h(px(62.))
                .w_full()
                .rounded(px(7.))
                .overflow_hidden()
                .border_1()
                .border_color(preview.border)
                .bg(preview.bg_app)
                .flex()
                .child(
                    div()
                        .w(px(34.))
                        .h_full()
                        .bg(preview.bg_sidebar)
                        .border_r_1()
                        .border_color(preview.border)
                        .p_1p5()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .child(div().h(px(6.)).w(px(18.)).rounded(px(2.)).bg(preview.accent))
                        .child(
                            div()
                                .h(px(4.))
                                .w(px(20.))
                                .rounded(px(2.))
                                .bg(preview.bg_elevated),
                        )
                        .child(
                            div()
                                .h(px(4.))
                                .w(px(14.))
                                .rounded(px(2.))
                                .bg(preview.bg_subtle),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .p_2()
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .h(px(14.))
                                .w_full()
                                .rounded(px(4.))
                                .bg(preview.bg_surface)
                                .border_1()
                                .border_color(preview.border),
                        )
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .gap_1p5()
                                .child(
                                    div()
                                        .flex_1()
                                        .rounded(px(4.))
                                        .bg(preview.bg_surface)
                                        .border_1()
                                        .border_color(preview.border),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .rounded(px(4.))
                                        .bg(preview.bg_code)
                                        .border_1()
                                        .border_color(preview.border),
                                ),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(theme.text_primary)
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(11.))
                                .text_color(theme.text_muted)
                                .child(subtitle),
                        ),
                )
                .when(selected, |d| {
                    d.child(
                        div()
                            .px_1p5()
                            .py_0p5()
                            .rounded(px(4.))
                            .bg(theme.accent)
                            .text_size(px(10.))
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(rgb(0xffffff))
                            .child("使用中"),
                    )
                }),
        )
}

fn info_pill(label: &'static str, bg: gpui::Hsla, fg: gpui::Rgba) -> impl IntoElement {
    div()
        .px_2p5()
        .py_1()
        .rounded(px(5.))
        .bg(bg)
        .text_size(px(11.))
        .font_weight(gpui::FontWeight::MEDIUM)
        .text_color(fg)
        .child(label)
}

fn stat_chip(label: &'static str, value: String, theme: WorkbenchTheme) -> impl IntoElement {
    div()
        .flex_1()
        .min_w(px(110.))
        .px_3p5()
        .py_2p5()
        .rounded(px(9.))
        .bg(theme.bg_elevated)
        .border_1()
        .border_color(theme.border)
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .text_size(px(11.))
                .text_color(theme.text_muted)
                .child(label),
        )
        .child(
            div()
                .text_size(px(14.5))
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(theme.text_primary)
                .child(value),
        )
}

fn mcp_tool_card(
    name: &'static str,
    title: &'static str,
    desc: &'static str,
    params: &'static str,
    theme: WorkbenchTheme,
) -> impl IntoElement {
    let accent_fg = if theme.is_dark {
        theme.accent_hover
    } else {
        theme.accent
    };
    div()
        .flex_1()
        .min_w_0()
        .p(px(16.))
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
                .items_center()
                .gap_2()
                .child(
                    div()
                        .px_2()
                        .py_0p5()
                        .rounded(px(4.))
                        .bg(theme.accent_soft)
                        .text_size(px(11.5))
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(accent_fg)
                        .child(name),
                )
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child(title),
                ),
        )
        .child(
            div()
                .whitespace_normal()
                .text_size(px(12.))
                .text_color(theme.text_secondary)
                .child(desc),
        )
        .child(
            div()
                .pt_1()
                .text_size(px(11.))
                .text_color(theme.text_muted)
                .child(params),
        )
}

fn shortcut_row(key: &'static str, desc: &'static str, theme: WorkbenchTheme) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .py_1()
        .child(
            div()
                .text_size(px(12.5))
                .text_color(theme.text_secondary)
                .child(desc),
        )
        .child(
            div()
                .px_2()
                .py_0p5()
                .rounded(px(5.))
                .bg(theme.bg_elevated)
                .border_1()
                .border_color(theme.border)
                .text_size(px(11.5))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_primary)
                .child(key),
        )
}

#[cfg(test)]
mod tests {
    use super::open_url_in_browser;

    #[test]
    fn test_open_url_in_browser_rejects_non_https_and_control_chars() {
        for bad in [
            "",
            "http://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://example.com/path with space",
            "https://example.com/a\nb",
            "https://example.com/a\rb",
        ] {
            assert!(
                open_url_in_browser(bad).is_err(),
                "must reject unsafe URL `{}`",
                bad
            );
        }
    }
}
