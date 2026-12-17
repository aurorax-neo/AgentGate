use std::io::Cursor;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};

use anyhow::{Context, Result};
use image::{ ImageBuffer, ImageFormat, Rgba };

/// 菜单栏 / 系统托盘向 GPUI 主线程发送的控制指令
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ToggleWindow,
    ShowWindow,
    HideWindow,
    /// 原生层已完成窗口显示与置顶，仅需 GPUI 激活内部焦点并延时恢复普通窗口层级
    ActivateWindowOnly,
    /// 拉起窗口并直接打开设置页面
    OpenSettings,
    /// 拉起窗口并直接打开“关于软件”页面
    OpenAbout,
    QuitApp,
}

static TRAY_TX: OnceLock<Mutex<mpsc::Sender<TrayCommand>>> = OnceLock::new();
static TRAY_RX: OnceLock<Mutex<mpsc::Receiver<TrayCommand>>> = OnceLock::new();
static WINDOW_VISIBLE: AtomicBool = AtomicBool::new(true);

fn ensure_tray_channel() -> &'static Mutex<mpsc::Sender<TrayCommand>> {
    TRAY_TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel();
        let _ = TRAY_RX.set(Mutex::new(rx));
        Mutex::new(tx)
    })
}

pub fn send_tray_command(cmd: TrayCommand) {
    if let Ok(guard) = ensure_tray_channel().lock() {
        let _ = guard.send(cmd);
    }
}

pub fn poll_tray_command() -> Option<TrayCommand> {
    #[cfg(target_os = "macos")]
    macos_tray::log_status_bar_frame_once();

    let rx_lock = TRAY_RX.get()?;
    let guard = rx_lock.lock().ok()?;
    guard.try_recv().ok()
}

pub fn is_window_visible() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_tray::is_window_actually_front_and_visible()
    }
    #[cfg(target_os = "windows")]
    {
        windows_tray::is_window_actually_front_and_visible()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        WINDOW_VISIBLE.load(Ordering::SeqCst)
    }
}

pub fn set_window_visible_flag(visible: bool) {
    WINDOW_VISIBLE.store(visible, Ordering::SeqCst);
}

/// 计算 AgentGate 专属图标（双弧对向隔离环 + 中心安全中转核）在归一化坐标 `[-1.0, 1.0]` 下的有符号距离覆盖度
///
/// 设计语言：
/// - 外层为粗壮圆环（`0.44 <= r <= 0.82`），被 45° 斜向隔离气隙切割为左上（Agent 侧）与右下（Host 侧）两段对称圆弧，直接呼应参考截图风格；
/// - 圆环中心悬浮一枚圆润菱形/圆形安全中转核（`r <= 0.16`），象征 `127.0.0.1` 凭证隔离中转节点。
#[inline]
fn sample_gate_icon_point(nx: f32, ny: f32) -> bool {
    let r = (nx * nx + ny * ny).sqrt();

    // 中心隔离核（带轻微八角/圆融感，保证在 18x18pt 小尺寸下依然清晰醒目）
    if r <= 0.155 {
        return true;
    }

    // 外层双弧隔离环
    if (0.435..=0.825).contains(&r) {
        // 45° 对角线气隙：|(nx - ny)| / sqrt(2) 控制左下到右上切口（与参考截图一致的 45° 斜切缺口）
        let diag_dist = ((nx - ny) * std::f32::consts::FRAC_1_SQRT_2).abs();
        if diag_dist >= 0.175 {
            return true;
        }
    }
    false
}

/// 使用 4x4 超采样抗锯齿计算单个像素的不透明度 (0.0 ~ 1.0)
pub fn sample_gate_icon_alpha(px_x: u32, px_y: u32, size: u32) -> f32 {
    let mut hits = 0u32;
    let inv_size = 1.0 / (size as f32);
    for sy in 0..4 {
        for sx in 0..4 {
            let u = (px_x as f32 + (sx as f32 + 0.5) * 0.25) * inv_size;
            let v = (px_y as f32 + (sy as f32 + 0.5) * 0.25) * inv_size;
            let nx = u * 2.0 - 1.0;
            let ny = 1.0 - v * 2.0;
            if sample_gate_icon_point(nx, ny) {
                hits += 1;
            }
        }
    }
    (hits as f32) / 16.0
}

/// 生成单色模版图标 RGBA 像素（macOS Template Image 使用黑色 + Alpha，系统自动适配深浅色菜单栏为纯白或深灰）
pub fn generate_template_icon_rgba(size: u32, rgb_color: [u8; 3]) -> Vec<u8> {
    let mut buf = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let alpha = (sample_gate_icon_alpha(x, y, size) * 255.0).round() as u8;
            buf.push(rgb_color[0]);
            buf.push(rgb_color[1]);
            buf.push(rgb_color[2]);
            buf.push(alpha);
        }
    }
    buf
}

/// 生成 PNG 字节流（用于 macOS `NSStatusItem` `@2x` 模版图标及跨平台图标加载）
pub fn generate_template_icon_png(size: u32, rgb_color: [u8; 3]) -> Vec<u8> {
    let raw = generate_template_icon_rgba(size, rgb_color);
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> =
        ImageBuffer::from_raw(size, size, raw).expect("构建菜单栏图标缓冲区失败");
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::Png)
        .expect("编码菜单栏 PNG 图标失败");
    out.into_inner()
}

/// 导出图标设计预览图（包含高分辨率品牌图标、深蓝色菜单栏实机效果对比与浅色菜单栏效果对比）
pub fn export_icon_design_showcase(output_path: &Path) -> Result<()> {
    let width = 840u32;
    let height = 280u32;
    let mut img = ImageBuffer::from_pixel(width, height, Rgba([13, 17, 23, 255]));

    // 1. 左侧：绘制 180x180 高清品牌图标（深青蓝圆角底座 + 纯白双弧隔离环）
    let card_x0 = 40i32;
    let card_y0 = 50i32;
    let card_size = 180i32;
    for py in 0..card_size {
        for px in 0..card_size {
            let cx = (px as f32 - 90.0).abs() - 54.0;
            let cy = (py as f32 - 90.0).abs() - 54.0;
            let dist = (cx.max(0.0).powi(2) + cy.max(0.0).powi(2)).sqrt() + cx.max(cy).min(0.0) - 34.0;
            if dist <= 1.0 {
                let edge_alpha = (0.5 - dist * 0.5).clamp(0.0, 1.0);
                let grad_t = (py as f32) / (card_size as f32);
                let bg_r = (14.0 * (1.0 - grad_t) + 9.0 * grad_t) as u8;
                let bg_g = (116.0 * (1.0 - grad_t) + 72.0 * grad_t) as u8;
                let bg_b = (168.0 * (1.0 - grad_t) + 125.0 * grad_t) as u8;

                let icon_a = if (24..156).contains(&px) && (24..156).contains(&py) {
                    sample_gate_icon_alpha((px - 24) as u32, (py - 24) as u32, 132)
                } else {
                    0.0
                };

                let r = (bg_r as f32 * (1.0 - icon_a) + 245.0 * icon_a) as u8;
                let g = (bg_g as f32 * (1.0 - icon_a) + 250.0 * icon_a) as u8;
                let b = (bg_b as f32 * (1.0 - icon_a) + 255.0 * icon_a) as u8;
                let out_x = (card_x0 + px) as u32;
                let out_y = (card_y0 + py) as u32;
                let base = img.get_pixel(out_x, out_y).0;
                img.put_pixel(
                    out_x,
                    out_y,
                    Rgba([
                        (base[0] as f32 * (1.0 - edge_alpha) + r as f32 * edge_alpha) as u8,
                        (base[1] as f32 * (1.0 - edge_alpha) + g as f32 * edge_alpha) as u8,
                        (base[2] as f32 * (1.0 - edge_alpha) + b as f32 * edge_alpha) as u8,
                        255,
                    ]),
                );
            }
        }
    }

    // 2. 右上：模拟用户截图同款深蓝背景菜单栏 (1:1 还原截图配色 #0069B4 + 纯白菜单栏图标)
    let bar1_x0 = 270u32;
    let bar1_y0 = 48u32;
    let bar_w = 520u32;
    let bar_h = 82u32;
    for y in 0..bar_h {
        for x in 0..bar_w {
            let color = if y < 62 {
                Rgba([0, 106, 182, 255])
            } else if y == 62 {
                Rgba([0, 62, 112, 255])
            } else {
                Rgba([235, 237, 239, 255])
            };
            img.put_pixel(bar1_x0 + x, bar1_y0 + y, color);
        }
    }
    let icon_sz = 38u32;
    let ic1_x = bar1_x0 + 240;
    let ic1_y = bar1_y0 + 12;
    for iy in 0..icon_sz {
        for ix in 0..icon_sz {
            let a = sample_gate_icon_alpha(ix, iy, icon_sz);
            if a > 0.0 {
                let p = img.get_pixel(ic1_x + ix, ic1_y + iy).0;
                img.put_pixel(
                    ic1_x + ix,
                    ic1_y + iy,
                    Rgba([
                        (p[0] as f32 * (1.0 - a) + 242.0 * a) as u8,
                        (p[1] as f32 * (1.0 - a) + 246.0 * a) as u8,
                        (p[2] as f32 * (1.0 - a) + 250.0 * a) as u8,
                        255,
                    ]),
                );
            }
        }
    }

    // 3. 右下：模拟浅色壁纸菜单栏 (#E8ECEF + 深炭灰菜单栏图标)
    let bar2_x0 = 270u32;
    let bar2_y0 = 152u32;
    for y in 0..bar_h {
        for x in 0..bar_w {
            let color = if y < 62 {
                Rgba([232, 236, 242, 255])
            } else if y == 62 {
                Rgba([198, 205, 214, 255])
            } else {
                Rgba([24, 29, 38, 255])
            };
            img.put_pixel(bar2_x0 + x, bar2_y0 + y, color);
        }
    }
    let ic2_x = bar2_x0 + 240;
    let ic2_y = bar2_y0 + 12;
    for iy in 0..icon_sz {
        for ix in 0..icon_sz {
            let a = sample_gate_icon_alpha(ix, iy, icon_sz);
            if a > 0.0 {
                let p = img.get_pixel(ic2_x + ix, ic2_y + iy).0;
                img.put_pixel(
                    ic2_x + ix,
                    ic2_y + iy,
                    Rgba([
                        (p[0] as f32 * (1.0 - a) + 28.0 * a) as u8,
                        (p[1] as f32 * (1.0 - a) + 33.0 * a) as u8,
                        (p[2] as f32 * (1.0 - a) + 43.0 * a) as u8,
                        255,
                    ]),
                );
            }
        }
    }

    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    img.save(output_path)
        .with_context(|| format!("保存图标预览图失败: {}", output_path.display()))
}

/// 生成指定尺寸 (如 16..=1024) 的桌面应用圆角图标 RGBA 缓冲区（透明圆角外框 + 深青蓝渐变底座 + 纯白双弧隔离核）
pub fn render_app_icon_image(size: u32) -> ImageBuffer<Rgba<u8>, Vec<u8>> {
    let mut img = ImageBuffer::from_pixel(size, size, Rgba([0, 0, 0, 0]));
    let fsize = size as f32;
    let half = fsize * 0.5;
    let pad = fsize * 0.06;
    let inner_half = half - pad;
    let corner_r = fsize * 0.21;
    let box_extent = inner_half - corner_r;
    let aa_width = 0.85_f32;

    let glyph_pad = fsize * 0.18;
    let glyph_span = (fsize - glyph_pad * 2.0).max(1.0);

    for py in 0..size {
        for px in 0..size {
            let dx = (px as f32 + 0.5 - half).abs() - box_extent;
            let dy = (py as f32 + 0.5 - half).abs() - box_extent;
            let sdf = (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - corner_r;
            if sdf <= aa_width {
                let mask_a = ((aa_width - sdf) / (2.0 * aa_width)).clamp(0.0, 1.0);
                let grad_t = (py as f32) / fsize;
                let bg_r = 14.0 * (1.0 - grad_t) + 8.0 * grad_t;
                let bg_g = 118.0 * (1.0 - grad_t) + 68.0 * grad_t;
                let bg_b = 172.0 * (1.0 - grad_t) + 122.0 * grad_t;

                let mut hits = 0u32;
                for sy in 0..4 {
                    for sx in 0..4 {
                        let gx = (px as f32 + (sx as f32 + 0.5) * 0.25 - glyph_pad) / glyph_span;
                        let gy = (py as f32 + (sy as f32 + 0.5) * 0.25 - glyph_pad) / glyph_span;
                        if (0.0..=1.0).contains(&gx) && (0.0..=1.0).contains(&gy) {
                            let nx = gx * 2.0 - 1.0;
                            let ny = 1.0 - gy * 2.0;
                            if sample_gate_icon_point(nx, ny) {
                                hits += 1;
                            }
                        }
                    }
                }
                let icon_a = (hits as f32) / 16.0;
                let r = (bg_r * (1.0 - icon_a) + 246.0 * icon_a).round() as u8;
                let g = (bg_g * (1.0 - icon_a) + 250.0 * icon_a).round() as u8;
                let b = (bg_b * (1.0 - icon_a) + 255.0 * icon_a).round() as u8;
                let a = (mask_a * 255.0).round() as u8;
                img.put_pixel(px, py, Rgba([r, g, b, a]));
            }
        }
    }
    img
}

/// 导出指定尺寸的桌面应用图标 PNG
pub fn export_app_icon_png(size: u32, output_path: &Path) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let img = render_app_icon_image(size);
    img.save(output_path)
        .with_context(|| format!("导出应用图标失败: {}", output_path.display()))
}

/// 导出包含 256/64/32/16 多分辨率 PNG 帧的 Windows `.ico` 图标文件
pub fn export_app_icon_ico(output_path: &Path) -> Result<()> {
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let sizes = [256u32, 64, 32, 16];
    let mut png_blobs = Vec::with_capacity(sizes.len());
    for &sz in &sizes {
        let img = render_app_icon_image(sz);
        let mut cur = Cursor::new(Vec::new());
        img.write_to(&mut cur, ImageFormat::Png)?;
        png_blobs.push((sz, cur.into_inner()));
    }

    let count = png_blobs.len() as u16;
    let mut ico = Vec::new();
    // ICONDIR header (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // Type = 1 (ICON)
    ico.extend_from_slice(&count.to_le_bytes());

    let mut data_offset = 6u32 + (count as u32) * 16;
    for (sz, blob) in &png_blobs {
        let dim_byte = if *sz >= 256 { 0u8 } else { *sz as u8 };
        ico.push(dim_byte); // bWidth
        ico.push(dim_byte); // bHeight
        ico.push(0);        // bColorCount
        ico.push(0);        // bReserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        ico.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        ico.extend_from_slice(&(blob.len() as u32).to_le_bytes()); // dwBytesInRes
        ico.extend_from_slice(&data_offset.to_le_bytes()); // dwImageOffset
        data_offset += blob.len() as u32;
    }
    for (_, blob) in &png_blobs {
        ico.extend_from_slice(blob);
    }
    std::fs::write(output_path, ico)
        .with_context(|| format!("写入 Windows ICO 图标失败: {}", output_path.display()))
}

/// 初始化当前平台的菜单栏/系统托盘图标，并隐藏 Dock / 任务栏图标
pub fn init_platform_tray_and_hide_dock() {
    let _ = ensure_tray_channel();

    #[cfg(target_os = "macos")]
    macos_tray::install();

    #[cfg(target_os = "windows")]
    windows_tray::install();

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    linux_tray::install();
}

/// 在系统层面切换应用主窗口的显示与隐藏（保持后台 SSH 中转持续运行）
pub fn platform_set_window_visible(visible: bool) {
    set_window_visible_flag(visible);

    #[cfg(target_os = "macos")]
    macos_tray::set_visible(visible);

    #[cfg(target_os = "windows")]
    windows_tray::set_visible(visible);

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    linux_tray::set_visible(visible);
}

/// 退出前清理系统菜单栏 / 托盘图标，避免残影图标
pub fn cleanup_platform_tray() {
    #[cfg(target_os = "macos")]
    macos_tray::cleanup();

    #[cfg(target_os = "windows")]
    windows_tray::cleanup();

    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    linux_tray::cleanup();
}

/// 将临时置顶的主窗口恢复为普通窗口层级（macOS 下用于跨应用激活后恢复正常 Z 序交互）
pub fn restore_normal_window_level() {
    #[cfg(target_os = "macos")]
    macos_tray::restore_normal_level();
}

/// 在系统层面切换主窗口的最大化与还原状态
pub fn platform_toggle_maximize_window(window: &gpui::Window) {
    #[cfg(target_os = "windows")]
    {
        let _ = window;
        windows_tray::toggle_maximize();
    }
    #[cfg(not(target_os = "windows"))]
    {
        window.zoom_window();
    }
}
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
mod macos_tray {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Once;

    use cocoa::appkit::{
        NSApplication, NSApplicationActivationPolicyAccessory, NSMenu, NSMenuItem,
    };
    use cocoa::base::{BOOL, NO, YES, id, nil};
    use cocoa::foundation::{NSData, NSSize, NSString};
    use objc::declare::ClassDecl;
    use objc::runtime::{Class, Object, Sel};
    use objc::{class, msg_send, sel, sel_impl};

    use super::{TrayCommand, generate_template_icon_png, send_tray_command};

    static REGISTER_TARGET: Once = Once::new();
    static STATUS_ITEM_PTR: AtomicUsize = AtomicUsize::new(0);
    static STATUS_BUTTON_PTR: AtomicUsize = AtomicUsize::new(0);
    static STATUS_MENU_PTR: AtomicUsize = AtomicUsize::new(0);
    static STATUS_TARGET_PTR: AtomicUsize = AtomicUsize::new(0);
    static TOGGLE_MENU_ITEM_PTR: AtomicUsize = AtomicUsize::new(0);
    static WAS_VISIBLE_BEFORE_MENU: AtomicBool = AtomicBool::new(true);
    static IN_POPUP_MENU: AtomicBool = AtomicBool::new(false);
    static LOGGED_FRAME: AtomicBool = AtomicBool::new(false);

    // NSSquareStatusItemLength = -2.0（原生适配 macOS 26/27 Tahoe StatusKit / Liquid Glass 菜单栏槽位）
    const NS_SQUARE_STATUS_ITEM_LENGTH: f64 = -2.0;
    // NSImageOnly = 1
    const NS_IMAGE_ONLY: u64 = 1;
    // NSEventMaskLeftMouseDown (1 << 1) | NSEventMaskRightMouseDown (1 << 3)
    // 注：在 Accessory 应用处于后台非活跃态时，NSStatusBarButton 只有 MouseDown 掩码能稳定接收右键事件
    const LEFT_AND_RIGHT_MOUSE_DOWN_MASK: u64 = (1 << 1) | (1 << 3);
    // NSEventTypeRightMouseDown = 3, NSEventTypeRightMouseUp = 4, OtherMouseDown = 25, OtherMouseUp = 26
    const EVENT_TYPE_RIGHT_MOUSE_DOWN: u64 = 3;
    const EVENT_TYPE_RIGHT_MOUSE_UP: u64 = 4;
    const EVENT_TYPE_OTHER_MOUSE_DOWN: u64 = 25;
    const EVENT_TYPE_OTHER_MOUSE_UP: u64 = 26;
    // NSEventModifierFlagControl = 1 << 18
    const MODIFIER_FLAG_CONTROL: u64 = 1 << 18;
    // NSWindowCollectionBehaviorMoveToActiveSpace = 1 << 1
    const WINDOW_COLLECTION_MOVE_TO_ACTIVE_SPACE: u64 = 1 << 1;
    // NSWindowCollectionBehaviorFullScreenNone = 1 << 9 (使 Accessory 模式下的绿色按钮执行窗口最大化/还原 zoom:，而非被系统忽略的全屏空间)
    const WINDOW_COLLECTION_FULLSCREEN_NONE: u64 = 1 << 9;
    // NSWindowZoomButton = 2
    const NS_WINDOW_ZOOM_BUTTON: u64 = 2;
    // NSApplicationActivateAllWindows (1 << 0) | NSApplicationActivateIgnoringOtherApps (1 << 1)
    const NS_APP_ACTIVATE_ALL_AND_IGNORE_OTHER: u64 = (1 << 0) | (1 << 1);
    // kCGWindowListOptionOnScreenOnly (1 << 0) | kCGWindowListExcludeDesktopElements (1 << 4)
    const CG_WINDOW_LIST_ON_SCREEN_EXCLUDE_DESKTOP: u32 = (1 << 0) | (1 << 4);

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> id;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    unsafe fn dict_f64(dict: id, key: id) -> Option<f64> {
        if dict == nil || key == nil {
            return None;
        }
        let val: id = unsafe { msg_send![dict, objectForKey: key] };
        if val == nil {
            return None;
        }
        let num: f64 = unsafe { msg_send![val, doubleValue] };
        Some(num)
    }

    /// 检查本进程主窗口在当前活跃 Space 上是否真正对用户可见（未被同屏幕更上层的其他应用窗口遮挡）
    unsafe fn is_our_window_unoccluded_on_screen() -> bool {
        let info_list = unsafe { CGWindowListCopyWindowInfo(CG_WINDOW_LIST_ON_SCREEN_EXCLUDE_DESKTOP, 0) };
        if info_list == nil {
            return false;
        }
        let key_layer = unsafe { NSString::alloc(nil).init_str("kCGWindowLayer") };
        let key_pid = unsafe { NSString::alloc(nil).init_str("kCGWindowOwnerPID") };
        let key_bounds = unsafe { NSString::alloc(nil).init_str("kCGWindowBounds") };
        let key_x = unsafe { NSString::alloc(nil).init_str("X") };
        let key_y = unsafe { NSString::alloc(nil).init_str("Y") };
        let key_w = unsafe { NSString::alloc(nil).init_str("Width") };
        let key_h = unsafe { NSString::alloc(nil).init_str("Height") };

        let count: usize = unsafe { msg_send![info_list, count] };
        let my_pid = std::process::id() as i64;
        let mut upper_rects: Vec<(f64, f64, f64, f64)> = Vec::new();
        let mut our_rect: Option<(f64, f64, f64, f64)> = None;

        for i in 0..count {
            let dict: id = unsafe { msg_send![info_list, objectAtIndex: i] };
            if dict == nil {
                continue;
            }
            let layer_obj: id = unsafe { msg_send![dict, objectForKey: key_layer] };
            if layer_obj == nil {
                continue;
            }
            let layer: i64 = unsafe { msg_send![layer_obj, integerValue] };
            if layer != 0 {
                continue;
            }
            let pid_obj: id = unsafe { msg_send![dict, objectForKey: key_pid] };
            if pid_obj == nil {
                continue;
            }
            let owner_pid: i64 = unsafe { msg_send![pid_obj, integerValue] };
            let bounds_dict: id = unsafe { msg_send![dict, objectForKey: key_bounds] };
            let Some(x) = (unsafe { dict_f64(bounds_dict, key_x) }) else {
                continue;
            };
            let Some(y) = (unsafe { dict_f64(bounds_dict, key_y) }) else {
                continue;
            };
            let Some(w) = (unsafe { dict_f64(bounds_dict, key_w) }) else {
                continue;
            };
            let Some(h) = (unsafe { dict_f64(bounds_dict, key_h) }) else {
                continue;
            };
            if w < 80.0 || h < 80.0 {
                continue;
            }
            if owner_pid == my_pid {
                our_rect = Some((x, y, w, h));
                break;
            } else {
                upper_rects.push((x, y, w, h));
            }
        }

        let _: () = unsafe { msg_send![key_layer, release] };
        let _: () = unsafe { msg_send![key_pid, release] };
        let _: () = unsafe { msg_send![key_bounds, release] };
        let _: () = unsafe { msg_send![key_x, release] };
        let _: () = unsafe { msg_send![key_y, release] };
        let _: () = unsafe { msg_send![key_w, release] };
        let _: () = unsafe { msg_send![key_h, release] };
        unsafe { CFRelease(info_list as *const c_void) };

        let Some((ax, ay, aw, ah)) = our_rect else {
            return false;
        };
        let our_area = (aw * ah).max(1.0);
        for (bx, by, bw, bh) in upper_rects {
            let ix = (ax + aw).min(bx + bw) - ax.max(bx);
            let iy = (ay + ah).min(by + bh) - ay.max(by);
            if ix > 0.0 && iy > 0.0 && (ix * iy) >= our_area * 0.15 {
                return false;
            }
        }
        true
    }

    unsafe fn is_gpui_main_window(win: id) -> bool {
        if win == nil {
            return false;
        }
        let title: id = unsafe { msg_send![win, title] };
        if title == nil {
            return false;
        }
        let c_str: *const i8 = unsafe { msg_send![title, UTF8String] };
        if c_str.is_null() {
            return false;
        }
        let title_str = unsafe { std::ffi::CStr::from_ptr(c_str) }.to_string_lossy();
        title_str == "AgentGate"
    }

    /// 配置 macOS 主窗口最大化/最小化按钮行为（确保 Accessory 模式下绿色按钮正常最大化/还原）
    unsafe fn configure_macos_window_buttons(win: id) {
        if win == nil {
            return;
        }
        let behavior: u64 = unsafe { msg_send![win, collectionBehavior] };
        let _: () = unsafe {
            msg_send![
                win,
                setCollectionBehavior: behavior
                    | WINDOW_COLLECTION_MOVE_TO_ACTIVE_SPACE
                    | WINDOW_COLLECTION_FULLSCREEN_NONE
            ]
        };
        let zoom_btn: id = unsafe { msg_send![win, standardWindowButton: NS_WINDOW_ZOOM_BUTTON] };
        if zoom_btn != nil {
            let _: () = unsafe { msg_send![zoom_btn, setEnabled: YES] };
            // 为绿色缩放按钮挂载 NSClickGestureRecognizer，绕过 macOS 15+ Accessory 模式下失效的私有 handoff 追踪
            let recognizers: id = unsafe { msg_send![zoom_btn, gestureRecognizers] };
            let count: usize = if recognizers != nil {
                unsafe { msg_send![recognizers, count] }
            } else {
                0
            };
            if count == 0 {
                let gr: id = unsafe { msg_send![class!(NSClickGestureRecognizer), alloc] };
                let gr: id = unsafe {
                    msg_send![gr, initWithTarget: win action: sel!(zoom:)]
                };
                if gr != nil {
                    let _: () = unsafe { msg_send![zoom_btn, addGestureRecognizer: gr] };
                    let _: () = unsafe { msg_send![gr, release] };
                }
            }
        }
    }

    /// 检测主窗口当前是否处于显示且未最小化状态（供右键菜单「显示 / 隐藏工作台」确定性切换）
    pub fn is_window_currently_shown() -> bool {
        unsafe {
            let app = NSApplication::sharedApplication(nil);
            let windows: id = msg_send![app, windows];
            let count: usize = msg_send![windows, count];
            for i in 0..count {
                let win: id = msg_send![windows, objectAtIndex: i];
                if !is_gpui_main_window(win) {
                    continue;
                }
                let is_vis: BOOL = msg_send![win, isVisible];
                let is_mini: BOOL = msg_send![win, isMiniaturized];
                if is_vis == YES && is_mini == NO {
                    return true;
                }
            }
            false
        }
    }

    /// 实时检测 GPUI 主窗口当前是否真正可见且未被遮挡（兼容多显示器与右键菜单）
    pub fn is_window_actually_front_and_visible() -> bool {
        unsafe {
            let app = NSApplication::sharedApplication(nil);
            let windows: id = msg_send![app, windows];
            let count: usize = msg_send![windows, count];
            for i in 0..count {
                let win: id = msg_send![windows, objectAtIndex: i];
                if !is_gpui_main_window(win) {
                    continue;
                }
                let is_vis: BOOL = msg_send![win, isVisible];
                let is_mini: BOOL = msg_send![win, isMiniaturized];
                if is_vis == NO || is_mini == YES {
                    return false;
                }
                if is_our_window_unoccluded_on_screen() {
                    return true;
                }
            }
            false
        }
    }

    extern "C" fn on_status_bar_click(_this: &Object, _cmd: Sel, _sender: id) {
        if IN_POPUP_MENU.load(Ordering::SeqCst) {
            return;
        }
        unsafe {
            let app = NSApplication::sharedApplication(nil);
            let event: id = msg_send![app, currentEvent];
            let is_right_click = if event != nil {
                let event_type: u64 = msg_send![event, type];
                let flags: u64 = msg_send![event, modifierFlags];
                event_type == EVENT_TYPE_RIGHT_MOUSE_DOWN
                    || event_type == EVENT_TYPE_RIGHT_MOUSE_UP
                    || event_type == EVENT_TYPE_OTHER_MOUSE_DOWN
                    || event_type == EVENT_TYPE_OTHER_MOUSE_UP
                    || (flags & MODIFIER_FLAG_CONTROL) != 0
            } else {
                false
            };

            let status_item_ptr = STATUS_ITEM_PTR.load(Ordering::SeqCst);
            let button_ptr = STATUS_BUTTON_PTR.load(Ordering::SeqCst);
            let menu_ptr = STATUS_MENU_PTR.load(Ordering::SeqCst);

            if is_right_click {
                if status_item_ptr != 0 && button_ptr != 0 && menu_ptr != 0 {
                    // 动态刷新菜单第一项文案，避免状态不明确
                    let was_vis = is_window_currently_shown();
                    WAS_VISIBLE_BEFORE_MENU.store(was_vis, Ordering::SeqCst);
                    let toggle_item_ptr = TOGGLE_MENU_ITEM_PTR.load(Ordering::SeqCst);
                    if toggle_item_ptr != 0 {
                        let next_label = if was_vis {
                            "隐藏工作台"
                        } else {
                            "显示工作台"
                        };
                        let ns_title = NSString::alloc(nil).init_str(next_label);
                        let _: () = msg_send![toggle_item_ptr as id, setTitle: ns_title];
                        let _: () = msg_send![ns_title, release];
                    }

                    // macOS 26/27 (Tahoe NSSceneStatusItem) 标准做法：
                    // 临时将 NSMenu 绑定到 statusItem 并由原生 performClick: 触发系统级定位，
                    // 关闭后在 NSMenuDelegate::menuDidClose: 中立即解绑，避免 popUpMenuPositioningItem 坐标偏移或失效。
                    let status_item = status_item_ptr as id;
                    let button = button_ptr as id;
                    let menu = menu_ptr as id;
                    IN_POPUP_MENU.store(true, Ordering::SeqCst);
                    let _: () = msg_send![status_item, setMenu: menu];
                    let _: () = msg_send![button, performClick: nil];
                    IN_POPUP_MENU.store(false, Ordering::SeqCst);
                }
            } else {
                if status_item_ptr != 0 {
                    let _: () = msg_send![status_item_ptr as id, setMenu: nil];
                }
                // 在 AppKit 鼠标点击事件主线程内立即同步执行窗口拉起/隐藏，确保拥有系统焦点令牌
                let should_show = !is_window_actually_front_and_visible();
                super::set_window_visible_flag(should_show);
                set_visible(should_show);
                if should_show {
                    send_tray_command(TrayCommand::ActivateWindowOnly);
                }
            }
        }
    }

    extern "C" fn on_menu_toggle_window(_this: &Object, _cmd: Sel, _sender: id) {
        let should_show = !WAS_VISIBLE_BEFORE_MENU.load(Ordering::SeqCst);
        super::set_window_visible_flag(should_show);
        set_visible(should_show);
        if should_show {
            send_tray_command(TrayCommand::ActivateWindowOnly);
        }
    }

    extern "C" fn on_menu_open_settings(_this: &Object, _cmd: Sel, _sender: id) {
        super::set_window_visible_flag(true);
        set_visible(true);
        send_tray_command(TrayCommand::OpenSettings);
    }

    extern "C" fn on_menu_open_about(_this: &Object, _cmd: Sel, _sender: id) {
        super::set_window_visible_flag(true);
        set_visible(true);
        send_tray_command(TrayCommand::OpenAbout);
    }

    extern "C" fn on_menu_quit_app(_this: &Object, _cmd: Sel, _sender: id) {
        send_tray_command(TrayCommand::QuitApp);
    }

    extern "C" fn menu_did_close(_this: &Object, _cmd: Sel, _menu: id) {
        let status_item_ptr = STATUS_ITEM_PTR.load(Ordering::SeqCst);
        if status_item_ptr != 0 {
            unsafe {
                let _: () = msg_send![status_item_ptr as id, setMenu: nil];
            }
        }
    }

    fn target_class() -> &'static Class {
        REGISTER_TARGET.call_once(|| unsafe {
            let superclass = class!(NSObject);
            if let Some(mut decl) = ClassDecl::new("AgentGateStatusBarTarget", superclass) {
                decl.add_method(
                    sel!(onStatusBarClick:),
                    on_status_bar_click as extern "C" fn(&Object, Sel, id),
                );
                decl.add_method(
                    sel!(onMenuToggleWindow:),
                    on_menu_toggle_window as extern "C" fn(&Object, Sel, id),
                );
                decl.add_method(
                    sel!(onMenuOpenSettings:),
                    on_menu_open_settings as extern "C" fn(&Object, Sel, id),
                );
                decl.add_method(
                    sel!(onMenuOpenAbout:),
                    on_menu_open_about as extern "C" fn(&Object, Sel, id),
                );
                decl.add_method(
                    sel!(onMenuQuitApp:),
                    on_menu_quit_app as extern "C" fn(&Object, Sel, id),
                );
                decl.add_method(
                    sel!(menuDidClose:),
                    menu_did_close as extern "C" fn(&Object, Sel, id),
                );
                decl.register();
            }
        });
        class!(AgentGateStatusBarTarget)
    }

    pub fn install() {
        unsafe {
            // 1. 切换为 Accessory 模式：不显示 Dock 图标，仅驻留系统右上角菜单栏
            let app = NSApplication::sharedApplication(nil);
            app.setActivationPolicy_(NSApplicationActivationPolicyAccessory);

            // 2. 创建系统菜单栏 NSStatusItem（使用原生 NSSquareStatusItemLength 兼容 macOS 26/27 Liquid Glass）
            let status_bar: id = msg_send![class!(NSStatusBar), systemStatusBar];
            let status_item: id =
                msg_send![status_bar, statusItemWithLength: NS_SQUARE_STATUS_ITEM_LENGTH];
            let _: id = msg_send![status_item, retain];
            let _: () = msg_send![status_item, setVisible: YES];
            STATUS_ITEM_PTR.store(status_item as usize, Ordering::SeqCst);

            // 3. 生成 36x36 (@2x Retina 对应 18x18pt) 专属双弧隔离环模版图标
            let png_bytes = generate_template_icon_png(36, [0, 0, 0]);
            let ns_data: id = NSData::dataWithBytes_length_(
                nil,
                png_bytes.as_ptr() as *const c_void,
                png_bytes.len() as u64,
            );
            let ns_image: id = msg_send![class!(NSImage), alloc];
            let ns_image: id = msg_send![ns_image, initWithData: ns_data];
            let _: () = msg_send![ns_image, setSize: NSSize::new(18.0, 18.0)];
            let _: () = msg_send![ns_image, setTemplate: YES];

            // 4. 构建右键上下文菜单（含显示/隐藏、打开设置、关于软件与退出按钮，绑定 NSMenuDelegate）
            let target: id = msg_send![target_class(), new];
            STATUS_TARGET_PTR.store(target as usize, Ordering::SeqCst);

            let menu = NSMenu::new(nil);
            let _: () = msg_send![menu, setDelegate: target];
            let empty_key = NSString::alloc(nil).init_str("");

            let toggle_title = NSString::alloc(nil).init_str("隐藏工作台");
            let toggle_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                toggle_title,
                sel!(onMenuToggleWindow:),
                empty_key,
            );
            let _: () = msg_send![toggle_title, release];
            let _: () = msg_send![toggle_item, setTarget: target];
            menu.addItem_(toggle_item);
            let _: () = msg_send![toggle_item, release];
            TOGGLE_MENU_ITEM_PTR.store(toggle_item as usize, Ordering::SeqCst);

            let settings_title = NSString::alloc(nil).init_str("打开设置...");
            let settings_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                settings_title,
                sel!(onMenuOpenSettings:),
                empty_key,
            );
            let _: () = msg_send![settings_title, release];
            let _: () = msg_send![settings_item, setTarget: target];
            menu.addItem_(settings_item);
            let _: () = msg_send![settings_item, release];

            let about_title = NSString::alloc(nil).init_str("关于 AgentGate");
            let about_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                about_title,
                sel!(onMenuOpenAbout:),
                empty_key,
            );
            let _: () = msg_send![about_title, release];
            let _: () = msg_send![about_item, setTarget: target];
            menu.addItem_(about_item);
            let _: () = msg_send![about_item, release];

            let sep = NSMenuItem::separatorItem(nil);
            menu.addItem_(sep);

            let quit_title = NSString::alloc(nil).init_str("退出 AgentGate");
            let quit_key = NSString::alloc(nil).init_str("q");
            let quit_item = NSMenuItem::alloc(nil).initWithTitle_action_keyEquivalent_(
                quit_title,
                sel!(onMenuQuitApp:),
                quit_key,
            );
            let _: () = msg_send![quit_title, release];
            let _: () = msg_send![quit_key, release];
            let _: () = msg_send![empty_key, release];
            let _: () = msg_send![quit_item, setTarget: target];
            menu.addItem_(quit_item);
            let _: () = msg_send![quit_item, release];
            STATUS_MENU_PTR.store(menu as usize, Ordering::SeqCst);

            // 5. 绑定图标与左/右键点击事件到 NSStatusBarButton
            let button: id = msg_send![status_item, button];
            if button != nil {
                let _: () = msg_send![button, setImage: ns_image];
                let _: () = msg_send![button, setImagePosition: NS_IMAGE_ONLY];
                let tooltip =
                    NSString::alloc(nil).init_str("AgentGate (左键显示/隐藏，右键打开菜单)");
                let _: () = msg_send![button, setToolTip: tooltip];
                let _: () = msg_send![tooltip, release];

                let _: () = msg_send![button, setTarget: target];
                let _: () = msg_send![button, setAction: sel!(onStatusBarClick:)];
                let _: i64 = msg_send![button, sendActionOn: LEFT_AND_RIGHT_MOUSE_DOWN_MASK];
                STATUS_BUTTON_PTR.store(button as usize, Ordering::SeqCst);
            }
            let _: () = msg_send![ns_image, release];
        }
    }

    pub fn cleanup() {
        let status_item_ptr = STATUS_ITEM_PTR.swap(0, Ordering::SeqCst);
        let button_ptr = STATUS_BUTTON_PTR.swap(0, Ordering::SeqCst);
        let menu_ptr = STATUS_MENU_PTR.swap(0, Ordering::SeqCst);
        let target_ptr = STATUS_TARGET_PTR.swap(0, Ordering::SeqCst);
        TOGGLE_MENU_ITEM_PTR.store(0, Ordering::SeqCst);
        unsafe {
            if button_ptr != 0 {
                let button = button_ptr as id;
                let _: () = msg_send![button, setTarget: nil];
            }
            if status_item_ptr != 0 {
                let status_item = status_item_ptr as id;
                let _: () = msg_send![status_item, setMenu: nil];
                let status_bar: id = msg_send![class!(NSStatusBar), systemStatusBar];
                let _: () = msg_send![status_bar, removeStatusItem: status_item];
                let _: () = msg_send![status_item, release];
            }
            if menu_ptr != 0 {
                let menu = menu_ptr as id;
                let _: () = msg_send![menu, setDelegate: nil];
                let _: () = msg_send![menu, release];
            }
            if target_ptr != 0 {
                let _: () = msg_send![target_ptr as id, release];
            }
        }
    }

    pub fn log_status_bar_frame_once() {
        static DEBUG_TRAY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if LOGGED_FRAME.load(Ordering::Relaxed)
            || !*DEBUG_TRAY
                .get_or_init(|| std::env::var("AGENTGATE_DEBUG_TRAY").as_deref() == Ok("1"))
        {
            return;
        }
        let ptr = STATUS_BUTTON_PTR.load(Ordering::SeqCst);
        if ptr == 0 {
            return;
        }
        unsafe {
            let button = ptr as id;
            let btn_win: id = msg_send![button, window];
            if btn_win != nil {
                let frame: cocoa::foundation::NSRect = msg_send![btn_win, frame];
                if frame.size.height > 0.0 && !LOGGED_FRAME.swap(true, Ordering::SeqCst) {
                    println!(
                        "TRAY_BAR_FRAME X={} Y={} W={} H={}",
                        frame.origin.x, frame.origin.y, frame.size.width, frame.size.height
                    );
                }
            }
        }
    }

    pub fn set_visible(visible: bool) {
        unsafe {
            let app = NSApplication::sharedApplication(nil);
            let windows: id = msg_send![app, windows];
            let count: usize = msg_send![windows, count];
            for i in 0..count {
                let win: id = msg_send![windows, objectAtIndex: i];
                if !is_gpui_main_window(win) {
                    continue;
                }
                configure_macos_window_buttons(win);
                if visible {
                    let is_mini: BOOL = msg_send![win, isMiniaturized];
                    if is_mini == YES {
                        let _: () = msg_send![win, deminiaturize: nil];
                    }
                    // 临时提升到 NSFloatingWindowLevel (3)，突破 macOS 14+ 对非活跃 Accessory 应用的置顶拦截
                    let _: () = msg_send![win, setLevel: 3_i64];
                    let _: () = msg_send![win, makeKeyAndOrderFront: nil];
                    let _: () = msg_send![win, orderFrontRegardless];
                } else {
                    let _: () = msg_send![win, orderOut: nil];
                }
            }
            if visible {
                let _: () = msg_send![app, unhideWithoutActivation];
                let running_app: id =
                    msg_send![class!(NSRunningApplication), currentApplication];
                if running_app != nil {
                    let _: BOOL = msg_send![
                        running_app,
                        activateWithOptions: NS_APP_ACTIVATE_ALL_AND_IGNORE_OTHER
                    ];
                }
                let has_activate: BOOL = msg_send![app, respondsToSelector: sel!(activate)];
                if has_activate == YES {
                    let _: () = msg_send![app, activate];
                }
                let _: () = msg_send![app, activateIgnoringOtherApps: YES];
            }
            let _ = NO;
        }
    }

    pub fn restore_normal_level() {
        unsafe {
            let app = NSApplication::sharedApplication(nil);
            let windows: id = msg_send![app, windows];
            let count: usize = msg_send![windows, count];
            for i in 0..count {
                let win: id = msg_send![windows, objectAtIndex: i];
                if !is_gpui_main_window(win) {
                    continue;
                }
                let _: () = msg_send![win, setLevel: 0_i64];
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_tray {
    use std::mem::size_of;
    use std::sync::atomic::{AtomicIsize, Ordering};

    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DispatchMessageW, FindWindowExW, GWL_EXSTYLE, GWLP_HWNDPARENT, GetCursorPos,
        GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, HICON,
        IsIconic, IsWindow, IsWindowVisible, IsZoomed, MF_SEPARATOR,
        MF_STRING, MSG, PostMessageW, RegisterClassW, SW_HIDE, SW_MAXIMIZE, SW_NORMAL, SW_RESTORE,
        SW_SHOW, SetForegroundWindow, SetWindowLongPtrW, ShowWindowAsync, TPM_NONOTIFY,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WINDOW_EX_STYLE,
        WINDOW_STYLE, WM_APP, WM_CLOSE, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
        WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, WS_POPUP,
    };
    use windows::core::PCWSTR;

    use super::{
        TrayCommand, generate_template_icon_rgba, send_tray_command, set_window_visible_flag,
    };

    const WM_TRAYICON: u32 = WM_APP + 0x47;
    const IDM_TOGGLE_WINDOW: usize = 1001;
    const IDM_OPEN_SETTINGS: usize = 1002;
    const IDM_QUIT_APP: usize = 1003;
    const IDM_OPEN_ABOUT: usize = 1004;
    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
    static TRAY_HICON: AtomicIsize = AtomicIsize::new(0);
    static HIDDEN_OWNER_HWND: AtomicIsize = AtomicIsize::new(0);

    /// 精确按 GPUI 注册的窗口类名 `Zed::Window` 与标题 `AgentGate` 查找主窗口，绝不误匹配系统内置 `Default IME` 窗口
    unsafe fn find_process_main_window() -> Option<HWND> {
        let cached = MAIN_HWND.load(Ordering::SeqCst);
        if cached != 0 {
            let hwnd = HWND(cached as *mut _);
            if unsafe { IsWindow(Some(hwnd)).as_bool() } {
                return Some(hwnd);
            }
            MAIN_HWND.store(0, Ordering::SeqCst);
        }

        let current_pid = std::process::id();
        let class_name: Vec<u16> = "Zed::Window\0".encode_utf16().collect();
        let win_name: Vec<u16> = "AgentGate\0".encode_utf16().collect();
        for class_ptr in [PCWSTR(class_name.as_ptr()), PCWSTR::null()] {
            let mut cursor = HWND::default();
            while let Ok(found) = unsafe {
                FindWindowExW(
                    None,
                    Some(cursor),
                    class_ptr,
                    PCWSTR(win_name.as_ptr()),
                )
            } {
                if found.0.is_null() {
                    break;
                }
                cursor = found;
                let mut win_pid = 0u32;
                unsafe {
                    GetWindowThreadProcessId(found, Some(&mut win_pid));
                }
                if win_pid == current_pid {
                    let raw = found.0 as isize;
                    MAIN_HWND.store(raw, Ordering::SeqCst);
                    // 使用同线程隐藏 Owner 窗口移除任务栏图标，避免 WS_EX_TOOLWINDOW 导致最大化遮挡任务栏
                    let ex = unsafe { GetWindowLongPtrW(found, GWL_EXSTYLE) };
                    let new_ex =
                        ex & !(WS_EX_APPWINDOW.0 as isize) & !(WS_EX_TOOLWINDOW.0 as isize);
                    let _ = unsafe { SetWindowLongPtrW(found, GWL_EXSTYLE, new_ex) };
                    let owner_raw = HIDDEN_OWNER_HWND.load(Ordering::SeqCst);
                    if owner_raw != 0 {
                        let _ = unsafe { SetWindowLongPtrW(found, GWLP_HWNDPARENT, owner_raw) };
                    }
                    return Some(found);
                }
            }
        }
        None
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_CLOSE {
            // 供 NSIS 安装/卸载脚本向 GUI 托盘窗口发送优雅退出信号，而不波及无头 MCP 子进程（修复 [MED-07]）
            send_tray_command(TrayCommand::QuitApp);
            return LRESULT(0);
        }
        if msg == WM_TRAYICON {
            let event = (lparam.0 & 0xffff) as u32;
            if event == WM_LBUTTONUP {
                let should_show = !is_window_currently_shown();
                set_window_visible_flag(should_show);
                set_visible(should_show);
                if should_show {
                    send_tray_command(TrayCommand::ActivateWindowOnly);
                }
            } else if event == WM_RBUTTONUP {
                unsafe {
                    if let Ok(hmenu) = CreatePopupMenu() {
                        let shown = is_window_currently_shown();
                        let toggle_text: Vec<u16> = if shown {
                            "隐藏工作台\0"
                        } else {
                            "显示工作台\0"
                        }
                        .encode_utf16()
                        .collect();
                        let settings_text: Vec<u16> = "打开设置...\0".encode_utf16().collect();
                        let about_text: Vec<u16> = "关于 AgentGate\0".encode_utf16().collect();
                        let quit_text: Vec<u16> = "退出 AgentGate\0".encode_utf16().collect();
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            IDM_TOGGLE_WINDOW,
                            PCWSTR(toggle_text.as_ptr()),
                        );
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            IDM_OPEN_SETTINGS,
                            PCWSTR(settings_text.as_ptr()),
                        );
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            IDM_OPEN_ABOUT,
                            PCWSTR(about_text.as_ptr()),
                        );
                        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            IDM_QUIT_APP,
                            PCWSTR(quit_text.as_ptr()),
                        );
                        let mut pt = POINT::default();
                        let _ = GetCursorPos(&mut pt);
                        let _ = SetForegroundWindow(hwnd);
                        let selected = TrackPopupMenu(
                            hmenu,
                            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                            pt.x,
                            pt.y,
                            Some(0),
                            hwnd,
                            None,
                        );
                        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
                        let _ = DestroyMenu(hmenu);
                        match selected.0 as usize {
                            IDM_TOGGLE_WINDOW => {
                                let should_show = !shown;
                                set_window_visible_flag(should_show);
                                set_visible(should_show);
                                if should_show {
                                    send_tray_command(TrayCommand::ActivateWindowOnly);
                                }
                            }
                            IDM_OPEN_SETTINGS => {
                                set_window_visible_flag(true);
                                set_visible(true);
                                send_tray_command(TrayCommand::OpenSettings);
                            }
                            IDM_OPEN_ABOUT => {
                                set_window_visible_flag(true);
                                set_visible(true);
                                send_tray_command(TrayCommand::OpenAbout);
                            }
                            IDM_QUIT_APP => send_tray_command(TrayCommand::QuitApp),
                            _ => {}
                        }
                    }
                }
            }
            return LRESULT(0);
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn install() {
        // 在主线程创建 0x0 隐藏 Owner 窗口，用于无副作用隐藏主窗口的任务栏图标
        unsafe {
            let instance = GetModuleHandleW(None).unwrap_or_default();
            let static_class: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let empty_title: Vec<u16> = "\0".encode_utf16().collect();
            if let Ok(owner) = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                PCWSTR(static_class.as_ptr()),
                PCWSTR(empty_title.as_ptr()),
                WS_POPUP,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            ) {
                HIDDEN_OWNER_HWND.store(owner.0 as isize, Ordering::SeqCst);
            }
        }

        std::thread::spawn(|| unsafe {
            let instance = GetModuleHandleW(None).unwrap_or_default();
            let class_name: Vec<u16> = "AgentGateTrayHostClass\0".encode_utf16().collect();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(tray_wnd_proc),
                hInstance: instance.into(),
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(class_name.as_ptr()),
                WINDOW_STYLE::default(),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            )
            .unwrap_or_default();
            TRAY_HWND.store(hwnd.0 as isize, Ordering::SeqCst);

            let size = 32u32;
            let rgba = generate_template_icon_rgba(size, [245, 250, 255]);
            let mut bgra = vec![0u8; rgba.len()];
            for (dst, src) in bgra
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(rgba.as_chunks::<4>().0.iter())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = src[3];
            }
            let and_mask = vec![0u8; ((size * size) / 8) as usize];
            let hicon = CreateIcon(
                Some(instance.into()),
                size as i32,
                size as i32,
                1,
                32,
                and_mask.as_ptr(),
                bgra.as_ptr(),
            )
            .unwrap_or_default();
            TRAY_HICON.store(hicon.0 as isize, Ordering::SeqCst);

            let mut nid = NOTIFYICONDATAW {
                cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
                uCallbackMessage: WM_TRAYICON,
                hIcon: hicon,
                ..Default::default()
            };
            let tip: Vec<u16> = "AgentGate — 本地 SSH 隔离中转台\0"
                .encode_utf16()
                .collect();
            let copy_len = tip.len().min(nid.szTip.len());
            nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
    }

    pub fn cleanup() {
        let raw = TRAY_HWND.swap(0, Ordering::SeqCst);
        let hicon_raw = TRAY_HICON.swap(0, Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                let nid = NOTIFYICONDATAW {
                    cbSize: size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: HWND(raw as *mut _),
                    uID: 1,
                    ..Default::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
        if hicon_raw != 0 {
            unsafe {
                let _ = DestroyIcon(HICON(hicon_raw as *mut _));
            }
        }
    }

    pub fn set_visible(visible: bool) {
        unsafe {
            if let Some(hwnd) = find_process_main_window() {
                // 统一使用 ShowWindowAsync 异步投递，避免在 GPUI on_input 回调持有 Window 借用期间同步触发 WM_SIZE 导致重入借用失败
                if visible {
                    if IsIconic(hwnd).as_bool() {
                        let _ = ShowWindowAsync(hwnd, SW_RESTORE);
                    } else {
                        let _ = ShowWindowAsync(hwnd, SW_SHOW);
                    }
                    let _ = SetForegroundWindow(hwnd);
                } else {
                    let _ = ShowWindowAsync(hwnd, SW_HIDE);
                }
            }
        }
    }

    pub fn toggle_maximize() {
        unsafe {
            if let Some(hwnd) = find_process_main_window() {
                if IsZoomed(hwnd).as_bool() {
                    let _ = ShowWindowAsync(hwnd, SW_NORMAL);
                } else {
                    let _ = ShowWindowAsync(hwnd, SW_MAXIMIZE);
                }
            }
        }
    }

    pub fn is_window_actually_front_and_visible() -> bool {
        is_window_currently_shown()
    }

    pub fn is_window_currently_shown() -> bool {
        unsafe {
            let Some(hwnd) = find_process_main_window() else {
                return false;
            };
            IsWindowVisible(hwnd).as_bool() && !IsIconic(hwnd).as_bool()
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod linux_tray {
    use ksni::TrayMethods;

    use super::{TrayCommand, generate_template_icon_rgba, send_tray_command};

    struct AgentGateLinuxTray;

    impl ksni::Tray for AgentGateLinuxTray {
        fn id(&self) -> String {
            "agent-gate-ssh-relay".into()
        }

        fn title(&self) -> String {
            "AgentGate".into()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let size = 32u32;
            let rgba = generate_template_icon_rgba(size, [245, 250, 255]);
            let mut argb = Vec::with_capacity(rgba.len());
            for px in rgba.as_chunks::<4>().0 {
                argb.push(px[3]);
                argb.push(px[0]);
                argb.push(px[1]);
                argb.push(px[2]);
            }
            vec![ksni::Icon {
                width: size as i32,
                height: size as i32,
                data: argb,
            }]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            send_tray_command(TrayCommand::ToggleWindow);
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::*;
            vec![
                StandardItem {
                    label: "显示 / 隐藏 AgentGate 工作台".into(),
                    activate: Box::new(|_| send_tray_command(TrayCommand::ToggleWindow)),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "打开设置...".into(),
                    activate: Box::new(|_| send_tray_command(TrayCommand::OpenSettings)),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "关于 AgentGate".into(),
                    activate: Box::new(|_| send_tray_command(TrayCommand::OpenAbout)),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: "退出 AgentGate".into(),
                    activate: Box::new(|_| send_tray_command(TrayCommand::QuitApp)),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    static LINUX_TRAY_HANDLE: std::sync::OnceLock<
        std::sync::Mutex<Option<ksni::Handle<AgentGateLinuxTray>>>,
    > = std::sync::OnceLock::new();

    pub fn install() {
        crate::ssh_relay::global_tokio_runtime().spawn(async {
            if let Ok(handle) = AgentGateLinuxTray.spawn().await {
                let slot = LINUX_TRAY_HANDLE.get_or_init(|| std::sync::Mutex::new(None));
                if let Ok(mut guard) = slot.lock() {
                    *guard = Some(handle);
                }
            }
        });
    }

    pub fn cleanup() {
        if let Some(slot) = LINUX_TRAY_HANDLE.get()
            && let Ok(mut guard) = slot.lock()
            && let Some(handle) = guard.take()
        {
            crate::ssh_relay::global_tokio_runtime().spawn(async move {
                let _ = handle.shutdown().await;
            });
        }
    }

    pub fn set_visible(visible: bool) {
        let pid = std::process::id().to_string();
        let action = if visible { "windowmap" } else { "windowunmap" };
        // 放入后台线程执行外部 xdotool，避免 X11 Display 响应迟缓时阻塞 GPUI 主线程（修复 [LOW-02]）
        let _ = std::thread::Builder::new()
            .name("agentgate-linux-xdotool".into())
            .spawn(move || {
                if let Err(err) = std::process::Command::new("xdotool")
                    .args(["search", "--pid", &pid, action, "%@"])
                    .status()
                {
                    log::debug!(
                        "Linux xdotool 窗口切换未生效（Wayland 会话由 GPUI 内部窗口激活接管）: {}",
                        err
                    );
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_menubar_icon_generation_and_showcase_export() {
        // 1. 验证 36x36 (@2x Retina) 菜单栏图标包含透明背景与非空双弧前景
        let rgba = generate_template_icon_rgba(36, [255, 255, 255]);
        assert_eq!(rgba.len(), 36 * 36 * 4);
        let opaque_pixels = rgba.as_chunks::<4>().0.iter().filter(|px| px[3] > 180).count();
        let transparent_pixels = rgba.as_chunks::<4>().0.iter().filter(|px| px[3] == 0).count();
        assert!(opaque_pixels > 150, "icon foreground pixels too few");
        assert!(transparent_pixels > 400, "icon background should be transparent");

        // 2. 验证 PNG 编码头正确
        let png = generate_template_icon_png(36, [0, 0, 0]);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

        // 3. 验证托盘命令通道收发正常（含 OpenAbout）
        send_tray_command(TrayCommand::ToggleWindow);
        assert_eq!(poll_tray_command(), Some(TrayCommand::ToggleWindow));
        send_tray_command(TrayCommand::OpenAbout);
        assert_eq!(poll_tray_command(), Some(TrayCommand::OpenAbout));

        // 4. 验证导出高清图标设计预览图
        let tmp = tempfile::tempdir().expect("tempdir");
        let out_path = tmp.path().join("icon-showcase.png");
        export_icon_design_showcase(&out_path).expect("export showcase");
        assert!(out_path.exists());
    }
}
