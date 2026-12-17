use gpui::{Hsla, Rgba, hsla, rgb};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorkbenchTheme {
    pub is_dark: bool,
    pub bg_sidebar: Rgba,
    pub bg_app: Rgba,
    pub bg_surface: Rgba,
    pub bg_elevated: Rgba,
    pub bg_subtle: Rgba,
    pub bg_code: Rgba,
    pub border: Rgba,
    pub border_focus: Rgba,
    pub text_primary: Rgba,
    pub text_secondary: Rgba,
    pub text_muted: Rgba,
    pub accent: Rgba,
    pub accent_hover: Rgba,
    pub accent_soft: Hsla,
    pub brand_blue: Rgba,
    pub brand_blue_soft: Hsla,
    pub success: Rgba,
    pub success_soft: Hsla,
    pub warning: Rgba,
    pub warning_soft: Hsla,
    pub danger: Rgba,
    pub danger_hover: Rgba,
    pub danger_soft: Hsla,
}

impl WorkbenchTheme {
    /// Termius Night — 深海岩蓝侧栏 + 高对比暗夜工作台 + 祖母绿核心强调色
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            bg_sidebar: rgb(0x111521),
            bg_app: rgb(0x151a27),
            bg_surface: rgb(0x1b2131),
            bg_elevated: rgb(0x22293d),
            bg_subtle: rgb(0x2a334b),
            bg_code: rgb(0x0e121c),
            border: rgb(0x29324a),
            border_focus: rgb(0x00c888),
            text_primary: rgb(0xf0f4ff),
            text_secondary: rgb(0x9ca8c8),
            text_muted: rgb(0x697698),
            accent: rgb(0x00b67a),
            accent_hover: rgb(0x14d898),
            accent_soft: hsla(0.45, 0.85, 0.42, 0.16),
            brand_blue: rgb(0x4e8cff),
            brand_blue_soft: hsla(0.60, 0.90, 0.62, 0.16),
            success: rgb(0x12d896),
            success_soft: hsla(0.44, 0.84, 0.44, 0.16),
            warning: rgb(0xf59e0b),
            warning_soft: hsla(0.10, 0.92, 0.50, 0.16),
            danger: rgb(0xe11d48),
            danger_hover: rgb(0xfb5675),
            danger_soft: hsla(0.96, 0.84, 0.54, 0.16),
        }
    }

    /// Termius Daylight — 清爽冷灰侧栏 + 纯白卡片层级 + 祖母绿强调色
    pub fn light() -> Self {
        Self {
            is_dark: false,
            bg_sidebar: rgb(0xedf1f7),
            bg_app: rgb(0xf5f7fb),
            bg_surface: rgb(0xffffff),
            bg_elevated: rgb(0xf1f4fa),
            bg_subtle: rgb(0xe4eaf4),
            bg_code: rgb(0xf3f6fc),
            border: rgb(0xd8e0ee),
            border_focus: rgb(0x00a46e),
            text_primary: rgb(0x111827),
            text_secondary: rgb(0x475569),
            text_muted: rgb(0x7c8aa1),
            accent: rgb(0x009e6a),
            accent_hover: rgb(0x00b67a),
            accent_soft: hsla(0.45, 0.82, 0.34, 0.12),
            brand_blue: rgb(0x2f6fed),
            brand_blue_soft: hsla(0.61, 0.85, 0.55, 0.12),
            success: rgb(0x059669),
            success_soft: hsla(0.44, 0.85, 0.35, 0.12),
            warning: rgb(0xd97706),
            warning_soft: hsla(0.10, 0.90, 0.45, 0.12),
            danger: rgb(0xbe123c),
            danger_hover: rgb(0xe11d48),
            danger_soft: hsla(0.96, 0.80, 0.45, 0.10),
        }
    }
}
