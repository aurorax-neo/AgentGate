use gpui::{
    ElementId, Hsla, PathBuilder, Rgba, SharedString, Stateful, canvas, div, hsla, point,
    prelude::*, px, rgb,
};

use crate::ui::theme::WorkbenchTheme;

/// Termius 风格品牌徽章（祖母绿圆角方块 + 极简网关终端符号）
pub fn brand_emblem(theme: WorkbenchTheme) -> impl IntoElement {
    div()
        .size(px(30.))
        .flex_shrink_0()
        .rounded(px(8.))
        .bg(theme.accent)
        .flex()
        .items_center()
        .justify_center()
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let c = bounds.center();
                    let stroke = rgb(0xffffff);
                    let mut chevron = PathBuilder::stroke(px(2.0));
                    chevron.move_to(point(c.x - px(5.5), c.y - px(4.2)));
                    chevron.line_to(point(c.x - px(0.5), c.y));
                    chevron.line_to(point(c.x - px(5.5), c.y + px(4.2)));
                    if let Ok(path) = chevron.build() {
                        window.paint_path(path, stroke);
                    }
                    let mut bar = PathBuilder::stroke(px(2.0));
                    bar.move_to(point(c.x + px(1.0), c.y + px(4.0)));
                    bar.line_to(point(c.x + px(6.2), c.y + px(4.0)));
                    if let Ok(path) = bar.build() {
                        window.paint_path(path, stroke);
                    }
                },
            )
            .size(px(18.)),
        )
}

/// 侧边栏与分组头矢量图标：文件夹 (Folder)
pub fn folder_icon(color: Rgba, size_px: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let s = size_px / 16.0;
            let sw = px(1.35);
            let mut p = PathBuilder::stroke(sw);
            p.move_to(point(c.x - px(6.0 * s), c.y - px(4.5 * s)));
            p.line_to(point(c.x - px(1.4 * s), c.y - px(4.5 * s)));
            p.line_to(point(c.x + px(0.4 * s), c.y - px(2.5 * s)));
            p.line_to(point(c.x + px(6.0 * s), c.y - px(2.5 * s)));
            p.line_to(point(c.x + px(6.0 * s), c.y + px(4.8 * s)));
            p.line_to(point(c.x - px(6.0 * s), c.y + px(4.8 * s)));
            p.line_to(point(c.x - px(6.0 * s), c.y - px(4.5 * s)));
            if let Ok(path) = p.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size(px(size_px))
    .flex_shrink_0()
}

/// 快捷操作矢量图标：双层剪贴板复制文档 (Copy)
pub fn copy_icon(color: Rgba, size_px: f32) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let s = size_px / 16.0;
            let sw = px(1.35);
            // 后层偏移页角（L 型不与前层相交）
            let mut back = PathBuilder::stroke(sw);
            back.move_to(point(c.x - px(2.2 * s), c.y - px(3.2 * s)));
            back.line_to(point(c.x - px(2.2 * s), c.y - px(5.4 * s)));
            back.line_to(point(c.x + px(5.2 * s), c.y - px(5.4 * s)));
            back.line_to(point(c.x + px(5.2 * s), c.y + px(2.2 * s)));
            back.line_to(point(c.x + px(3.0 * s), c.y + px(2.2 * s)));
            if let Ok(path) = back.build() {
                window.paint_path(path, color);
            }
            // 前层完整文档页矩形
            let mut front = PathBuilder::stroke(sw);
            front.move_to(point(c.x - px(5.2 * s), c.y - px(2.6 * s)));
            front.line_to(point(c.x + px(2.4 * s), c.y - px(2.6 * s)));
            front.line_to(point(c.x + px(2.4 * s), c.y + px(5.4 * s)));
            front.line_to(point(c.x - px(5.2 * s), c.y + px(5.4 * s)));
            front.line_to(point(c.x - px(5.2 * s), c.y - px(2.6 * s)));
            if let Ok(path) = front.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size(px(size_px))
    .flex_shrink_0()
}

/// 折叠/展开小箭头矢量图标 (Chevron)
pub fn chevron_icon(expanded: bool, color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let mut p = PathBuilder::stroke(px(1.4));
            if expanded {
                // 向下展开 ▾
                p.move_to(point(c.x - px(3.2), c.y - px(1.6)));
                p.line_to(point(c.x, c.y + px(2.0)));
                p.line_to(point(c.x + px(3.2), c.y - px(1.6)));
            } else {
                // 向右折叠 ▸
                p.move_to(point(c.x - px(1.6), c.y - px(3.2)));
                p.line_to(point(c.x + px(2.0), c.y));
                p.line_to(point(c.x - px(1.6), c.y + px(3.2)));
            }
            if let Ok(path) = p.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size(px(12.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：主机机架 (Hosts)
pub fn nav_hosts_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.45);
            for dy in [-3.8_f32, 3.2_f32] {
                let mut rect = PathBuilder::stroke(sw);
                rect.move_to(point(c.x - px(6.2), c.y + px(dy - 2.3)));
                rect.line_to(point(c.x + px(6.2), c.y + px(dy - 2.3)));
                rect.line_to(point(c.x + px(6.2), c.y + px(dy + 2.3)));
                rect.line_to(point(c.x - px(6.2), c.y + px(dy + 2.3)));
                rect.line_to(point(c.x - px(6.2), c.y + px(dy - 2.3)));
                if let Ok(p) = rect.build() {
                    window.paint_path(p, color);
                }
                let mut led = PathBuilder::stroke(px(1.8));
                led.move_to(point(c.x - px(3.6), c.y + px(dy)));
                led.line_to(point(c.x - px(2.2), c.y + px(dy)));
                if let Ok(p) = led.build() {
                    window.paint_path(p, color);
                }
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：MCP 零端口桥接节点 (MCP)
pub fn nav_mcp_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.5);
            // 三个互联节点三角形 + 连线
            let nodes = [(-4.8_f32, 3.6_f32), (0.0, -4.8), (4.8, 3.6)];
            let mut lines = PathBuilder::stroke(sw);
            lines.move_to(point(c.x + px(nodes[0].0), c.y + px(nodes[0].1)));
            lines.line_to(point(c.x + px(nodes[1].0), c.y + px(nodes[1].1)));
            lines.line_to(point(c.x + px(nodes[2].0), c.y + px(nodes[2].1)));
            lines.line_to(point(c.x + px(nodes[0].0), c.y + px(nodes[0].1)));
            if let Ok(p) = lines.build() {
                window.paint_path(p, color);
            }
            for (nx, ny) in nodes {
                let mut dot = PathBuilder::stroke(px(2.4));
                dot.move_to(point(c.x + px(nx - 0.5), c.y + px(ny)));
                dot.line_to(point(c.x + px(nx + 0.5), c.y + px(ny)));
                if let Ok(p) = dot.build() {
                    window.paint_path(p, color);
                }
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：审计日志终端流 (Logs)
pub fn nav_logs_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.45);
            let mut box_path = PathBuilder::stroke(sw);
            box_path.move_to(point(c.x - px(6.2), c.y - px(5.0)));
            box_path.line_to(point(c.x + px(6.2), c.y - px(5.0)));
            box_path.line_to(point(c.x + px(6.2), c.y + px(5.0)));
            box_path.line_to(point(c.x - px(6.2), c.y + px(5.0)));
            box_path.line_to(point(c.x - px(6.2), c.y - px(5.0)));
            if let Ok(p) = box_path.build() {
                window.paint_path(p, color);
            }
            let mut prompt = PathBuilder::stroke(sw);
            prompt.move_to(point(c.x - px(3.4), c.y - px(2.0)));
            prompt.line_to(point(c.x - px(1.0), c.y));
            prompt.line_to(point(c.x - px(3.4), c.y + px(2.0)));
            if let Ok(p) = prompt.build() {
                window.paint_path(p, color);
            }
            let mut line = PathBuilder::stroke(sw);
            line.move_to(point(c.x + px(0.6), c.y + px(2.0)));
            line.line_to(point(c.x + px(3.8), c.y + px(2.0)));
            if let Ok(p) = line.build() {
                window.paint_path(p, color);
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：设置滑块 (Settings)
pub fn nav_settings_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.45);
            for (dy, knob_x) in [(-4.2_f32, -2.0_f32), (0.0, 2.5), (4.2, -1.2)] {
                let mut track = PathBuilder::stroke(sw);
                track.move_to(point(c.x - px(6.0), c.y + px(dy)));
                track.line_to(point(c.x + px(6.0), c.y + px(dy)));
                if let Ok(p) = track.build() {
                    window.paint_path(p, color);
                }
                let mut knob = PathBuilder::stroke(px(3.2));
                knob.move_to(point(c.x + px(knob_x - 0.6), c.y + px(dy)));
                knob.line_to(point(c.x + px(knob_x + 0.6), c.y + px(dy)));
                if let Ok(p) = knob.build() {
                    window.paint_path(p, color);
                }
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：太阳（浅色外观）
pub fn nav_sun_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.4);
            let r = 2.85_f32;
            let steps = 24usize;
            let mut ring = PathBuilder::stroke(sw);
            for i in 0..=steps {
                let ang = (i as f32) * std::f32::consts::TAU / (steps as f32);
                let pt = point(c.x + px(r * ang.cos()), c.y + px(r * ang.sin()));
                if i == 0 {
                    ring.move_to(pt);
                } else {
                    ring.line_to(pt);
                }
            }
            if let Ok(p) = ring.build() {
                window.paint_path(p, color);
            }
            let r_in = 4.9_f32;
            let r_out = 6.4_f32;
            for i in 0..8 {
                let ang = (i as f32) * std::f32::consts::FRAC_PI_4;
                let mut ray = PathBuilder::stroke(sw);
                ray.move_to(point(c.x + px(r_in * ang.cos()), c.y + px(r_in * ang.sin())));
                ray.line_to(point(
                    c.x + px(r_out * ang.cos()),
                    c.y + px(r_out * ang.sin()),
                ));
                if let Ok(p) = ray.build() {
                    window.paint_path(p, color);
                }
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：新月（深色外观，纯几何闭环路径，不依赖背景遮罩）
pub fn nav_moon_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let r1 = 5.6_f32;
            let cx2 = 3.2_f32;
            let cy2 = -2.6_f32;
            let r2 = 4.4_f32;
            let d = cx2.hypot(cy2);
            let theta0 = cy2.atan2(cx2);
            let alpha = ((r1 * r1 + d * d - r2 * r2) / (2.0 * r1 * d))
                .clamp(-1.0, 1.0)
                .acos();
            let t_start = theta0 + alpha;
            let t_end = theta0 - alpha + std::f32::consts::TAU;

            let p_start = (r1 * t_start.cos(), r1 * t_start.sin());
            let p_end = (r1 * t_end.cos(), r1 * t_end.sin());
            let norm_pos = |a: f32| {
                if a < 0.0 {
                    a + std::f32::consts::TAU
                } else {
                    a
                }
            };
            let phi_end = norm_pos((p_end.1 - cy2).atan2(p_end.0 - cx2));
            let phi_start = norm_pos((p_start.1 - cy2).atan2(p_start.0 - cx2));

            let mut path = PathBuilder::stroke(px(1.45));
            let outer_steps = 28usize;
            for i in 0..=outer_steps {
                let t = t_start + (t_end - t_start) * (i as f32 / outer_steps as f32);
                let pt = point(c.x + px(r1 * t.cos()), c.y + px(r1 * t.sin()));
                if i == 0 {
                    path.move_to(pt);
                } else {
                    path.line_to(pt);
                }
            }
            let inner_steps = 20usize;
            for i in 1..=inner_steps {
                let phi = phi_end + (phi_start - phi_end) * (i as f32 / inner_steps as f32);
                let pt = point(
                    c.x + px(cx2 + r2 * phi.cos()),
                    c.y + px(cy2 + r2 * phi.sin()),
                );
                path.line_to(pt);
            }
            path.close();
            if let Ok(p) = path.build() {
                window.paint_path(p, color);
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 侧边栏矢量图标：关于信息圆环 (About)
pub fn nav_about_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let sw = px(1.45);
            let r = 6.0_f32;
            let steps = 28usize;
            let mut ring = PathBuilder::stroke(sw);
            for i in 0..=steps {
                let ang = (i as f32) * std::f32::consts::TAU / (steps as f32);
                let pt = point(c.x + px(r * ang.cos()), c.y + px(r * ang.sin()));
                if i == 0 {
                    ring.move_to(pt);
                } else {
                    ring.line_to(pt);
                }
            }
            if let Ok(p) = ring.build() {
                window.paint_path(p, color);
            }
            // 信息点 (i 上方圆点)
            let mut dot = PathBuilder::stroke(px(1.8));
            dot.move_to(point(c.x, c.y - px(3.0)));
            dot.line_to(point(c.x, c.y - px(2.5)));
            if let Ok(p) = dot.build() {
                window.paint_path(p, color);
            }
            // 信息竖杠 (i 下方竖线)
            let mut stem = PathBuilder::stroke(sw);
            stem.move_to(point(c.x, c.y - px(0.5)));
            stem.line_to(point(c.x, c.y + px(3.3)));
            if let Ok(p) = stem.build() {
                window.paint_path(p, color);
            }
        },
    )
    .size(px(16.))
    .flex_shrink_0()
}

/// 顶栏搜索框矢量放大镜图标
pub fn search_magnifier_icon(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let c = bounds.center();
            let cx_off = c.x - px(1.2);
            let cy_off = c.y - px(1.2);
            let r = 4.2_f32;
            let steps = 28usize;
            let mut ring = PathBuilder::stroke(px(1.45));
            for i in 0..=steps {
                let ang = (i as f32) * std::f32::consts::TAU / (steps as f32);
                let pt = point(cx_off + px(r * ang.cos()), cy_off + px(r * ang.sin()));
                if i == 0 {
                    ring.move_to(pt);
                } else {
                    ring.line_to(pt);
                }
            }
            if let Ok(p) = ring.build() {
                window.paint_path(p, color);
            }
            let mut handle = PathBuilder::stroke(px(1.55));
            handle.move_to(point(cx_off + px(3.0), cy_off + px(3.0)));
            handle.line_to(point(cx_off + px(6.2), cy_off + px(6.2)));
            if let Ok(p) = handle.build() {
                window.paint_path(p, color);
            }
        },
    )
    .size(px(15.))
    .flex_shrink_0()
}

/// Termius 标志性圆角方形主机图标徽章（运行中祖母绿，异常玫红，停止态按代号哈希区分色相）
pub fn host_avatar_badge(
    codename: &str,
    is_running: bool,
    is_starting: bool,
    is_error: bool,
    size_px: f32,
    theme: WorkbenchTheme,
) -> impl IntoElement {
    let (bg, fg, border): (Hsla, Rgba, Hsla) = if is_running {
        (
            theme.success_soft,
            theme.success,
            hsla(0.44, 0.82, 0.46, 0.45),
        )
    } else if is_starting {
        (
            theme.warning_soft,
            theme.warning,
            hsla(0.10, 0.90, 0.50, 0.45),
        )
    } else if is_error {
        (
            theme.danger_soft,
            theme.danger_hover,
            hsla(0.96, 0.84, 0.54, 0.45),
        )
    } else {
        let hash = codename
            .bytes()
            .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
        match hash % 4 {
            0 => (
                theme.brand_blue_soft,
                theme.brand_blue,
                hsla(0.60, 0.85, 0.58, 0.30),
            ),
            1 => (
                hsla(0.74, 0.72, 0.60, if theme.is_dark { 0.16 } else { 0.12 }),
                if theme.is_dark {
                    rgb(0xa78bfa)
                } else {
                    rgb(0x6d28d9)
                },
                hsla(0.74, 0.72, 0.60, 0.30),
            ),
            2 => (
                hsla(0.54, 0.78, 0.48, if theme.is_dark { 0.16 } else { 0.12 }),
                if theme.is_dark {
                    rgb(0x38bdf8)
                } else {
                    rgb(0x0284c7)
                },
                hsla(0.54, 0.78, 0.48, 0.30),
            ),
            _ => (
                hsla(0.10, 0.75, 0.52, if theme.is_dark { 0.15 } else { 0.11 }),
                if theme.is_dark {
                    rgb(0xfbbf24)
                } else {
                    rgb(0xb45309)
                },
                hsla(0.10, 0.75, 0.52, 0.30),
            ),
        }
    };

    let glyph_size = (size_px * 0.50).max(14.0);
    let corner = (size_px * 0.24).max(7.0);

    div()
        .relative()
        .size(px(size_px))
        .flex_shrink_0()
        .rounded(px(corner))
        .bg(bg)
        .border_1()
        .border_color(border)
        .flex()
        .items_center()
        .justify_center()
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let c = bounds.center();
                    let s = glyph_size / 16.0;
                    let sw = px(1.45 * s.min(1.2));
                    let mut p = PathBuilder::stroke(sw);
                    p.move_to(point(c.x - px(4.5 * s), c.y - px(3.2 * s)));
                    p.line_to(point(c.x - px(0.8 * s), c.y));
                    p.line_to(point(c.x - px(4.5 * s), c.y + px(3.2 * s)));
                    if let Ok(path) = p.build() {
                        window.paint_path(path, fg);
                    }
                    let mut u = PathBuilder::stroke(sw);
                    u.move_to(point(c.x + px(0.6 * s), c.y + px(3.1 * s)));
                    u.line_to(point(c.x + px(5.0 * s), c.y + px(3.1 * s)));
                    if let Ok(path) = u.build() {
                        window.paint_path(path, fg);
                    }
                },
            )
            .size(px(glyph_size)),
        )
        .when(is_running, |el| {
            el.child(
                div()
                    .absolute()
                    .bottom(px(-2.))
                    .right(px(-2.))
                    .size(px(9.))
                    .rounded(px(4.5))
                    .bg(theme.success)
                    .border_2()
                    .border_color(theme.bg_surface),
            )
        })
}

/// Termius 风格胶囊开关控件（用于设置页面）
pub fn termius_toggle_switch(
    id: impl Into<ElementId>,
    checked: bool,
    theme: WorkbenchTheme,
) -> Stateful<gpui::Div> {
    div()
        .id(id)
        .w(px(40.))
        .h(px(22.))
        .flex_shrink_0()
        .px(px(3.))
        .rounded(px(11.))
        .bg(if checked {
            theme.accent
        } else {
            theme.bg_subtle
        })
        .border_1()
        .border_color(if checked {
            theme.accent_hover
        } else {
            theme.border
        })
        .cursor_pointer()
        .flex()
        .items_center()
        .when(checked, |d| d.justify_end())
        .when(!checked, |d| d.justify_start())
        .child(
            div()
                .size(px(15.))
                .rounded(px(7.5))
                .bg(rgb(0xffffff))
                .shadow_sm(),
        )
}

/// Termius 左侧导航栏菜单项（含激活态祖母绿左侧竖条与右侧微章）
pub fn sidebar_nav_item(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    badge: Option<String>,
    badge_is_accent: bool,
    icon: impl IntoElement,
    theme: WorkbenchTheme,
) -> Stateful<gpui::Div> {
    let accent_fg = if theme.is_dark {
        theme.accent_hover
    } else {
        theme.accent
    };
    div()
        .id(id)
        .relative()
        .w_full()
        .h(px(36.))
        .px_3()
        .rounded(px(8.))
        .cursor_pointer()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .when(active, |d| {
            d.bg(theme.bg_elevated)
                .border_1()
                .border_color(theme.border)
        })
        .when(!active, |d| d.hover(move |s| s.bg(theme.bg_subtle)))
        .when(active, |d| {
            d.child(
                div()
                    .absolute()
                    .left(px(0.))
                    .top(px(8.))
                    .bottom(px(8.))
                    .w(px(3.))
                    .rounded_r(px(2.))
                    .bg(accent_fg),
            )
        })
        .child(
            div()
                .flex()
                .items_center()
                .gap_2p5()
                .min_w_0()
                .child(icon)
                .child(
                    div()
                        .truncate()
                        .text_size(px(13.))
                        .font_weight(if active {
                            gpui::FontWeight::SEMIBOLD
                        } else {
                            gpui::FontWeight::MEDIUM
                        })
                        .text_color(if active {
                            theme.text_primary
                        } else {
                            theme.text_secondary
                        })
                        .child(label.into()),
                ),
        )
        .when_some(badge, |d, b| {
            d.child(
                div()
                    .flex_shrink_0()
                    .px_1p5()
                    .py_0p5()
                    .rounded(px(4.))
                    .bg(if badge_is_accent {
                        theme.accent_soft
                    } else {
                        Hsla::from(theme.bg_subtle)
                    })
                    .text_size(px(10.5))
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(if badge_is_accent {
                        accent_fg
                    } else {
                        theme.text_secondary
                    })
                    .child(b),
            )
        })
}
