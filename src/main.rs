#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

pub mod autostart;
pub mod mcp;
pub mod models;
pub mod prompt_tpl;
pub mod proxy;
pub mod sftp;
pub mod ssh_config;
pub mod ssh_relay;
pub mod storage;
pub mod termius_import;
pub mod tray;
pub mod ui;
pub mod updater;

use std::sync::{Arc, Mutex};

use gpui::{
    App, Application, Bounds, TitlebarOptions, WeakEntity, WindowBounds, WindowKind, WindowOptions,
    prelude::*, px, size,
};
use ui::{AgentGateWorkbench, QuitApp, register_workbench_keys};

fn print_cli_usage() {
    println!(
        "AgentGate v{ver} — Zero-leak SSH isolation workbench & stdio MCP server\n\n\
         USAGE:\n\
           agent-gate [--minimized]                    Launch desktop GPUI workbench (or start minimized to tray/menu bar)\n\
           agent-gate mcp | --mcp                      Run zero-port stdio MCP server (JSON-RPC 2.0)\n\
           agent-gate import-termius [--data-dir <path>] [--local-key-file <path>] [--dry-run] [--stats]\n\
                                                       Decrypt & batch-import local Termius vault offline (native Rust)\n\
           agent-gate import-ssh-config <path> [--dry-run]\n\
                                                       Batch-import OpenSSH / Termius ssh_config into vault.enc\n\
           agent-gate mcp-config [--format json|codex-toml|all]\n\
                                                       Print stdio MCP client configuration\n\
           agent-gate --version | --help               Print version or usage",
        ver = env!("CARGO_PKG_VERSION")
    );
}

enum CliDispatch {
    RunDesktop { start_minimized: bool },
    Exit(i32),
}

/// Windows Release 构建使用 `windows_subsystem = "windows"` 隐藏 GUI 控制台；
/// 当用户在终端交互式执行 CLI 子命令且 stdout 未重定向时，自动附加到父控制台恢复终端回显（修复 [MED-02]）。
#[cfg(target_os = "windows")]
fn attach_parent_console_if_needed() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> isize;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const INVALID_HANDLE_VALUE: isize = -1;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == INVALID_HANDLE_VALUE {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// 在初始化 GPUI 窗口之前识别 CLI 无头子命令或桌面静默启动参数
fn try_handle_cli_args() -> CliDispatch {
    // 过滤 macOS Finder 启动 `.app` 时附带的 `-psn_*` 进程序号参数
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("-psn_"))
        .collect();
    if args.is_empty() {
        return CliDispatch::RunDesktop {
            start_minimized: false,
        };
    }

    if args
        .iter()
        .all(|a| a == autostart::AUTOSTART_MINIMIZED_ARG || a == "--start-minimized")
    {
        return CliDispatch::RunDesktop {
            start_minimized: true,
        };
    }

    if args[0] != "mcp" && args[0] != "--mcp" {
        #[cfg(target_os = "windows")]
        attach_parent_console_if_needed();
    }

    let exit_code = match args[0].as_str() {
        "mcp" | "--mcp" => {
            if let Err(err) = mcp::run_stdio_mcp_server() {
                eprintln!("AgentGate MCP server exited with error: {}", err);
                return CliDispatch::Exit(1);
            }
            0
        }
        "import-termius" => {
            let mut data_dir: Option<std::path::PathBuf> = None;
            let mut local_key_file: Option<std::path::PathBuf> = None;
            let mut dry_run = false;
            let mut stats_only = false;
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--data-dir" => {
                        let Some(val) = args.get(idx + 1) else {
                            eprintln!("--data-dir 需要指定 Termius 数据目录路径");
                            return CliDispatch::Exit(2);
                        };
                        data_dir = Some(std::path::PathBuf::from(val));
                        idx += 2;
                    }
                    "--local-key-file" => {
                        let Some(val) = args.get(idx + 1) else {
                            eprintln!("--local-key-file 需要指定 base64 localKey 文件路径");
                            return CliDispatch::Exit(2);
                        };
                        local_key_file = Some(std::path::PathBuf::from(val));
                        idx += 2;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        idx += 1;
                    }
                    "--stats" => {
                        stats_only = true;
                        idx += 1;
                    }
                    "-h" | "--help" => {
                        print_cli_usage();
                        return CliDispatch::Exit(0);
                    }
                    other => {
                        eprintln!("未知参数: {}", other);
                        return CliDispatch::Exit(2);
                    }
                }
            }
            if stats_only {
                return CliDispatch::Exit(
                    match termius_import::inspect_termius_db_stats(data_dir.as_deref()) {
                        Ok(st) => {
                            println!(
                                "LevelDB: {}",
                                termius_import::redact_home_prefix(&st.leveldb_path)
                            );
                            println!(
                                "Databases ({}): {:?}",
                                st.available_databases.len(),
                                st.available_databases
                            );
                            println!("Raw counts: {:?}", st.raw_counts);
                            println!("Dedup counts: {:?}", st.dedup_counts);
                            println!("Decode errors: {:?}", st.decode_errors);
                            0
                        }
                        Err(err) => {
                            eprintln!("检查 Termius IndexedDB 失败: {}", err);
                            1
                        }
                    },
                );
            }
            let storage = match storage::EncryptedStorage::new_default() {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("初始化加密仓库失败: {}", err);
                    return CliDispatch::Exit(1);
                }
            };
            match termius_import::import_termius_local(
                data_dir.as_deref(),
                local_key_file.as_deref(),
                &storage,
                dry_run,
            ) {
                Ok(report) => {
                    println!("{}", termius_import::format_termius_import_report(&report));
                    0
                }
                Err(err) => {
                    eprintln!("从 Termius 导入失败: {}", err);
                    1
                }
            }
        }
        "import-ssh-config" => {
            let mut path_arg: Option<&str> = None;
            let mut dry_run = false;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--dry-run" => dry_run = true,
                    "-h" | "--help" => {
                        print_cli_usage();
                        return CliDispatch::Exit(0);
                    }
                    other if other.starts_with('-') => {
                        eprintln!("未知参数: {}", other);
                        return CliDispatch::Exit(2);
                    }
                    other => {
                        if path_arg.is_none() {
                            path_arg = Some(other);
                        } else {
                            eprintln!("多余的位置参数: {}", other);
                            return CliDispatch::Exit(2);
                        }
                    }
                }
            }
            let Some(path_str) = path_arg else {
                eprintln!("用法: agent-gate import-ssh-config <path> [--dry-run]");
                return CliDispatch::Exit(2);
            };
            let path = std::path::Path::new(path_str);
            if let Err(err) = ssh_config::validate_import_path(path) {
                eprintln!("{}", err);
                return CliDispatch::Exit(1);
            }
            let storage = match storage::EncryptedStorage::new_default() {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("初始化加密仓库失败: {}", err);
                    return CliDispatch::Exit(1);
                }
            };
            match ssh_config::import_ssh_config_file(path, &storage, dry_run) {
                Ok(report) => {
                    println!("{}", ssh_config::format_import_report(&report));
                    0
                }
                Err(err) => {
                    eprintln!("导入 ssh_config 失败: {}", err);
                    1
                }
            }
        }
        "mcp-config" => {
            let mut format = prompt_tpl::McpConfigFormat::Json;
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--format" => {
                        let Some(val) = args.get(idx + 1) else {
                            eprintln!("--format 需要指定 json | codex-toml | all");
                            return CliDispatch::Exit(2);
                        };
                        format = match val.as_str() {
                            "json" => prompt_tpl::McpConfigFormat::Json,
                            "codex-toml" | "toml" => prompt_tpl::McpConfigFormat::CodexToml,
                            "all" => prompt_tpl::McpConfigFormat::All,
                            other => {
                                eprintln!(
                                    "不支持的配置格式: {}（可选: json | codex-toml | all）",
                                    other
                                );
                                return CliDispatch::Exit(2);
                            }
                        };
                        idx += 2;
                    }
                    "-h" | "--help" => {
                        print_cli_usage();
                        return CliDispatch::Exit(0);
                    }
                    other => {
                        eprintln!("未知参数: {}", other);
                        return CliDispatch::Exit(2);
                    }
                }
            }
            println!("{}", prompt_tpl::render_mcp_config(format, None));
            0
        }
        "-h" | "--help" | "help" => {
            print_cli_usage();
            0
        }
        "-V" | "--version" => {
            println!("agent-gate {}", env!("CARGO_PKG_VERSION"));
            0
        }
        other => {
            eprintln!("未知子命令或参数: {}\n", other);
            print_cli_usage();
            2
        }
    };
    CliDispatch::Exit(exit_code)
}

fn main() {
    let start_minimized = match try_handle_cli_args() {
        CliDispatch::Exit(code) => std::process::exit(code),
        CliDispatch::RunDesktop { start_minimized } => start_minimized,
    };

    #[cfg(debug_assertions)]
    {
        if std::env::var("AGENTGATE_LIVE_SELFTEST").as_deref() == Ok("1") {
            ui::live_selftest::run_live_workbench_selftest();
            return;
        }
        // 开发期图标资产导出钩子仅在 Debug 构建开放，防止生产构建受环境变量影响覆写磁盘或早退（修复 [LOW-02]）
        if let Ok(showcase_path) = std::env::var("AGENTGATE_EXPORT_ICON_SHOWCASE")
            && !showcase_path.trim().is_empty()
        {
            tray::export_icon_design_showcase(std::path::Path::new(&showcase_path))
                .expect("导出菜单栏图标设计预览失败");
            return;
        }
        if let Ok(assets_dir) = std::env::var("AGENTGATE_EXPORT_APP_ICONS_DIR")
            && !assets_dir.trim().is_empty()
        {
            let base = std::path::Path::new(&assets_dir);
            tray::export_app_icon_ico(&base.join("AppIcon.ico")).expect("导出 AppIcon.ico 失败");
            tray::export_app_icon_png(256, &base.join("AppIcon-256.png"))
                .expect("导出 AppIcon-256.png 失败");
            tray::export_app_icon_png(512, &base.join("AppIcon-512.png"))
                .expect("导出 AppIcon-512.png 失败");
            let iconset = base.join("AppIcon.iconset");
            for (name, sz) in [
                ("icon_16x16.png", 16u32),
                ("icon_16x16@2x.png", 32),
                ("icon_32x32.png", 32),
                ("icon_32x32@2x.png", 64),
                ("icon_128x128.png", 128),
                ("icon_128x128@2x.png", 256),
                ("icon_256x256.png", 256),
                ("icon_256x256@2x.png", 512),
                ("icon_512x512.png", 512),
                ("icon_512x512@2x.png", 1024),
            ] {
                tray::export_app_icon_png(sz, &iconset.join(name)).expect("导出 iconset 帧失败");
            }
            return;
        }
    }

    // 预热后台 Tokio SSH 运行时
    let _ = ssh_relay::global_tokio_runtime();

    let app = Application::new();
    app.on_reopen(|cx| {
        tray::platform_set_window_visible(true);
        cx.activate(true);
        for handle in cx.windows() {
            let _ = handle.update(cx, |_, window, _| {
                window.activate_window();
            });
        }
        tray::restore_normal_window_level();
    });
    app.run(move |cx: &mut App| {
        // 初始化菜单栏/系统托盘图标，并隐藏 Dock / 任务栏图标
        tray::init_platform_tray_and_hide_dock();

        register_workbench_keys(cx);
        let workbench_slot: Arc<Mutex<Option<WeakEntity<AgentGateWorkbench>>>> =
            Arc::new(Mutex::new(None));
        let quit_slot = workbench_slot.clone();
        cx.on_action(move |_: &QuitApp, cx| {
            if let Some(wb) = quit_slot
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
            {
                wb.update(cx, |this, cx| this.shutdown_all_and_quit(cx));
            } else {
                tray::cleanup_platform_tray();
                cx.quit();
            }
        });

        let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);

        let close_slot = workbench_slot.clone();
        let store_slot = workbench_slot.clone();
        let win_handle = cx
            .open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(1040.0), px(680.0))),
                    titlebar: Some(TitlebarOptions {
                        title: Some("AgentGate".into()),
                        appears_transparent: cfg!(not(target_os = "macos")),
                        traffic_light_position: None,
                    }),
                    focus: !start_minimized,
                    show: !start_minimized,
                    kind: WindowKind::Normal,
                    is_movable: true,
                    is_resizable: true,
                    is_minimizable: true,
                    ..Default::default()
                },
                move |window, cx| {
                    // 根据设置项决定点击窗口关闭按钮时收起到菜单栏还是优雅持久化并退出程序
                    let close_ref = close_slot.clone();
                    window.on_window_should_close(cx, move |win, cx| {
                        if ui::should_close_to_tray() {
                            tray::platform_set_window_visible(false);
                            // Linux/FreeBSD Wayland 会话下 xdotool 无法隐藏原生窗口，需同步最小化收起（修复 [MED-08]）
                            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
                            win.minimize_window();
                            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
                            let _ = win;
                            false
                        } else {
                            if let Some(wb) = close_ref
                                .lock()
                                .ok()
                                .and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
                            {
                                wb.update(cx, |this, cx| this.shutdown_all_and_quit(cx));
                            } else {
                                tray::cleanup_platform_tray();
                                cx.quit();
                            }
                            true
                        }
                    });
                    let entity = cx.new(|cx| AgentGateWorkbench::new(window, cx));
                    if let Ok(mut guard) = store_slot.lock() {
                        *guard = Some(entity.downgrade());
                    }
                    entity
                },
            )
            .expect("打开 AgentGate GPUI 主窗口失败");

        if start_minimized {
            // 静默驻留顶部菜单栏 / 系统托盘，不抢占前台焦点
            tray::platform_set_window_visible(false);
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            let _ = win_handle.update(cx, |_, window, _| {
                window.minimize_window();
            });
            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            let _ = win_handle;
        } else {
            let _ = win_handle;
            cx.activate(true);
            tray::platform_set_window_visible(true);
        }
    });
}
