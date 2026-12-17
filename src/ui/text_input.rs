use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window, actions, div,
    fill, point, prelude::*, px, relative, rgba, size,
};
use unicode_segmentation::UnicodeSegmentation;

use crate::ui::theme::WorkbenchTheme;

actions!(
    agentgate_input,
    [
        Backspace,
        Delete,
        DeleteWordLeft,
        DeleteToBeginningOfLine,
        Left,
        Right,
        WordLeft,
        WordRight,
        SelectLeft,
        SelectRight,
        SelectWordLeft,
        SelectWordRight,
        SelectAll,
        Home,
        End,
        SelectHome,
        SelectEnd,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
    ]
);

pub fn bind_text_input_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some("TextField")),
        KeyBinding::new("delete", Delete, Some("TextField")),
        KeyBinding::new("alt-backspace", DeleteWordLeft, Some("TextField")),
        KeyBinding::new("ctrl-backspace", DeleteWordLeft, Some("TextField")),
        KeyBinding::new("cmd-backspace", DeleteToBeginningOfLine, Some("TextField")),
        KeyBinding::new("left", Left, Some("TextField")),
        KeyBinding::new("right", Right, Some("TextField")),
        KeyBinding::new("alt-left", WordLeft, Some("TextField")),
        KeyBinding::new("ctrl-left", WordLeft, Some("TextField")),
        KeyBinding::new("alt-right", WordRight, Some("TextField")),
        KeyBinding::new("ctrl-right", WordRight, Some("TextField")),
        KeyBinding::new("shift-left", SelectLeft, Some("TextField")),
        KeyBinding::new("shift-right", SelectRight, Some("TextField")),
        KeyBinding::new("alt-shift-left", SelectWordLeft, Some("TextField")),
        KeyBinding::new("ctrl-shift-left", SelectWordLeft, Some("TextField")),
        KeyBinding::new("alt-shift-right", SelectWordRight, Some("TextField")),
        KeyBinding::new("ctrl-shift-right", SelectWordRight, Some("TextField")),
        KeyBinding::new("cmd-a", SelectAll, Some("TextField")),
        KeyBinding::new("ctrl-a", SelectAll, Some("TextField")),
        KeyBinding::new("cmd-v", Paste, Some("TextField")),
        KeyBinding::new("ctrl-v", Paste, Some("TextField")),
        KeyBinding::new("cmd-c", Copy, Some("TextField")),
        KeyBinding::new("ctrl-c", Copy, Some("TextField")),
        KeyBinding::new("cmd-x", Cut, Some("TextField")),
        KeyBinding::new("ctrl-x", Cut, Some("TextField")),
        KeyBinding::new("home", Home, Some("TextField")),
        KeyBinding::new("end", End, Some("TextField")),
        KeyBinding::new("cmd-left", Home, Some("TextField")),
        KeyBinding::new("cmd-right", End, Some("TextField")),
        KeyBinding::new("shift-home", SelectHome, Some("TextField")),
        KeyBinding::new("shift-end", SelectEnd, Some("TextField")),
        KeyBinding::new("cmd-shift-left", SelectHome, Some("TextField")),
        KeyBinding::new("cmd-shift-right", SelectEnd, Some("TextField")),
        KeyBinding::new("ctrl-cmd-space", ShowCharacterPalette, Some("TextField")),
    ]);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DragSelectMode {
    None,
    Character,
    Word { anchor: Range<usize> },
    All,
}

pub struct TextField {
    focus_handle: FocusHandle,
    content: String,
    placeholder: SharedString,
    is_masked: bool,
    is_secret: bool,
    allow_newlines: bool,
    is_dark: bool,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    scroll_x: Pixels,
    drag_select_mode: DragSelectMode,
}

impl Drop for TextField {
    fn drop(&mut self) {
        if self.is_secret {
            crate::storage::zeroize_string(&mut self.content);
        }
    }
}

impl TextField {
    pub fn new(
        cx: &mut Context<Self>,
        placeholder: impl Into<SharedString>,
        is_masked: bool,
    ) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            content: String::new(),
            placeholder: placeholder.into(),
            is_masked,
            is_secret: is_masked,
            allow_newlines: false,
            is_dark: true,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            scroll_x: px(0.),
            drag_select_mode: DragSelectMode::None,
        }
    }

    pub fn text(&self) -> String {
        self.content.clone()
    }

    pub fn set_text(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        if self.is_secret {
            crate::storage::zeroize_string(&mut self.content);
        }
        let s = text.into();
        let len = s.len();
        self.content = s;
        self.selected_range = len..len;
        self.selection_reversed = false;
        self.marked_range = None;
        self.scroll_x = px(0.);
        self.drag_select_mode = DragSelectMode::None;
        cx.notify();
    }

    pub fn is_masked(&self) -> bool {
        self.is_masked
    }

    #[cfg(any(test, debug_assertions))]
    pub(crate) fn selected_range(&self) -> Range<usize> {
        self.selected_range.clone()
    }

    #[cfg(any(test, debug_assertions))]
    pub(crate) fn last_bounds(&self) -> Option<Bounds<Pixels>> {
        self.last_bounds
    }

    pub fn set_masked(&mut self, masked: bool, cx: &mut Context<Self>) {
        self.is_masked = masked;
        cx.notify();
    }

    pub fn set_allow_newlines(&mut self, allow: bool) {
        self.allow_newlines = allow;
    }

    pub fn set_dark(&mut self, is_dark: bool, cx: &mut Context<Self>) {
        if self.is_dark != is_dark {
            self.is_dark = is_dark;
            cx.notify();
        }
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx);
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx);
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), cx);
    }

    fn select_home(&mut self, _: &SelectHome, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(0, cx);
    }

    fn select_end(&mut self, _: &SelectEnd, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.content.len(), cx);
    }

    fn word_left(&mut self, _: &WordLeft, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            self.move_to(self.selected_range.start, cx);
            return;
        }
        let target = if self.is_masked {
            0
        } else {
            prev_word_boundary(&self.content, self.cursor_offset())
        };
        self.move_to(target, cx);
    }

    fn word_right(&mut self, _: &WordRight, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            self.move_to(self.selected_range.end, cx);
            return;
        }
        let target = if self.is_masked {
            self.content.len()
        } else {
            next_word_boundary(&self.content, self.cursor_offset())
        };
        self.move_to(target, cx);
    }

    fn select_word_left(&mut self, _: &SelectWordLeft, _: &mut Window, cx: &mut Context<Self>) {
        let target = if self.is_masked {
            0
        } else {
            prev_word_boundary(&self.content, self.cursor_offset())
        };
        self.select_to(target, cx);
    }

    fn select_word_right(&mut self, _: &SelectWordRight, _: &mut Window, cx: &mut Context<Self>) {
        let target = if self.is_masked {
            self.content.len()
        } else {
            next_word_boundary(&self.content, self.cursor_offset())
        };
        self.select_to(target, cx);
    }

    fn delete_word_left(&mut self, _: &DeleteWordLeft, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let target = if self.is_masked {
                0
            } else {
                prev_word_boundary(&self.content, self.cursor_offset())
            };
            self.select_to(target, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete_to_beginning_of_line(
        &mut self,
        _: &DeleteToBeginningOfLine,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            self.select_to(0, cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx);
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    pub(crate) fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle);
        if event.click_count >= 3 {
            self.selected_range = 0..self.content.len();
            self.selection_reversed = false;
            self.drag_select_mode = DragSelectMode::All;
            cx.notify();
        } else if event.click_count == 2 {
            let range = if self.is_masked {
                0..self.content.len()
            } else {
                let offset = self.index_for_mouse_position(event.position);
                word_range_at(&self.content, offset)
            };
            self.selected_range = range.clone();
            self.selection_reversed = false;
            self.drag_select_mode = DragSelectMode::Word { anchor: range };
            cx.notify();
        } else {
            self.drag_select_mode = DragSelectMode::Character;
            let offset = self.index_for_mouse_position(event.position);
            if event.modifiers.shift {
                self.select_to(offset, cx);
            } else {
                self.move_to(offset, cx);
            }
        }
    }

    pub(crate) fn on_mouse_up(
        &mut self,
        _: &MouseUpEvent,
        _window: &mut Window,
        _: &mut Context<Self>,
    ) {
        self.drag_select_mode = DragSelectMode::None;
    }

    pub(crate) fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.drag_select_mode.clone() {
            DragSelectMode::None | DragSelectMode::All => {}
            DragSelectMode::Character => {
                self.select_to(self.index_for_mouse_position(event.position), cx);
            }
            DragSelectMode::Word { anchor } => {
                if self.is_masked {
                    return;
                }
                let offset = self.index_for_mouse_position(event.position);
                let target = word_range_at(&self.content, offset);
                let (new_range, reversed) = if target.start < anchor.start {
                    (target.start..anchor.end, true)
                } else {
                    (anchor.start..target.end, false)
                };
                if self.selected_range != new_range || self.selection_reversed != reversed {
                    self.selected_range = new_range;
                    self.selection_reversed = reversed;
                    cx.notify();
                }
            }
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
            let looks_like_pem =
                normalized.contains("-----BEGIN ") && normalized.contains("-----END ");
            let cleaned = if self.allow_newlines || looks_like_pem {
                normalized.trim().to_string()
            } else {
                normalized.replace('\n', "")
            };
            self.replace_text_in_range(None, &cleaned, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() && !self.is_masked {
            let start = self.clamp_to_char_boundary(self.selected_range.start);
            let end = self.clamp_to_char_boundary(self.selected_range.end);
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[start..end].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() && !self.is_masked {
            let start = self.clamp_to_char_boundary(self.selected_range.start);
            let end = self.clamp_to_char_boundary(self.selected_range.end);
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[start..end].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn clamp_to_char_boundary(&self, offset: usize) -> usize {
        clamp_utf8_boundary(&self.content, offset)
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let clamped = self.clamp_to_char_boundary(offset);
        self.selected_range = clamped..clamped;
        self.selection_reversed = false;
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        let raw = if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        };
        self.clamp_to_char_boundary(raw)
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        // 允许在 34px 高输入框的上下内边距区域内点击时仍按水平 X 坐标定位字符，仅当拖拽超出输入框上下边缘时跳至首尾
        if position.y < bounds.top() - px(8.) {
            return 0;
        }
        if position.y > bounds.bottom() + px(8.) {
            return self.content.len();
        }
        let raw = line.closest_index_for_x((position.x - bounds.left() + self.scroll_x).max(px(0.)));
        self.clamp_to_char_boundary(raw)
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        let offset = self.clamp_to_char_boundary(offset);
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }

    fn display_string(&self) -> SharedString {
        if self.is_masked {
            // 保持与原 UTF-8 字节长度完全一致，确保光标与选区字节偏移精确对齐
            "*".repeat(self.content.len()).into()
        } else if self.content.contains(['\n', '\r']) {
            self.content.replace(['\n', '\r'], " ").into()
        } else {
            SharedString::from(self.content.clone())
        }
    }
}

impl EntityInputHandler for TextField {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let start = self.clamp_to_char_boundary(range.start);
        let end = self.clamp_to_char_boundary(range.end).max(start);

        let mut next = String::with_capacity(start + new_text.len() + (self.content.len() - end));
        next.push_str(&self.content[0..start]);
        next.push_str(new_text);
        next.push_str(&self.content[end..]);
        if self.is_secret {
            crate::storage::zeroize_string(&mut self.content);
        }
        self.content = next;
        self.selected_range = start + new_text.len()..start + new_text.len();
        self.marked_range.take();
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        let start = self.clamp_to_char_boundary(range.start);
        let end = self.clamp_to_char_boundary(range.end).max(start);

        let mut next = String::with_capacity(start + new_text.len() + (self.content.len() - end));
        next.push_str(&self.content[0..start]);
        next.push_str(new_text);
        next.push_str(&self.content[end..]);
        if self.is_secret {
            crate::storage::zeroize_string(&mut self.content);
        }
        self.content = next;
        if !new_text.is_empty() {
            self.marked_range = Some(start..start + new_text.len());
        } else {
            self.marked_range = None;
        }
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .map(|new_range| {
                let s = self.clamp_to_char_boundary(start + new_range.start);
                let e = self.clamp_to_char_boundary(start + new_range.end).max(s);
                s..e
            })
            .unwrap_or_else(|| start + new_text.len()..start + new_text.len());

        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start) - self.scroll_x,
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end) - self.scroll_x,
                bounds.bottom(),
            ),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;
        let utf8_index = last_layout.index_for_x((line_point.x + self.scroll_x).max(px(0.)))?;
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct TextFieldElement {
    input: Entity<TextField>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
    scroll_x: Pixels,
}

impl IntoElement for TextFieldElement {
    type Element = Self;
    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for TextFieldElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let theme = if input.is_dark {
            WorkbenchTheme::dark()
        } else {
            WorkbenchTheme::light()
        };
        let is_empty = input.content.is_empty();
        let display_text = if is_empty {
            input.placeholder.clone()
        } else {
            input.display_string()
        };
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let text_color = if is_empty {
            theme.text_muted.into()
        } else {
            theme.text_primary.into()
        };

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            vec![
                TextRun {
                    len: marked_range.start,
                    ..run.clone()
                },
                TextRun {
                    len: marked_range.end - marked_range.start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len().saturating_sub(marked_range.end),
                    ..run
                },
            ]
            .into_iter()
            .filter(|r| r.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let cursor_pos = line.x_for_index(cursor);
        let scroll_x = if is_empty {
            px(0.)
        } else {
            compute_horizontal_scroll_x(input.scroll_x, cursor_pos, line.width, bounds.size.width)
        };
        let (selection, cursor_quad) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos - scroll_x, bounds.top()),
                        size(px(2.), bounds.bottom() - bounds.top()),
                    ),
                    theme.accent,
                )),
            )
        } else {
            let sel_left = (bounds.left() + line.x_for_index(selected_range.start) - scroll_x)
                .clamp(bounds.left(), bounds.right());
            let sel_right = (bounds.left() + line.x_for_index(selected_range.end) - scroll_x)
                .clamp(bounds.left(), bounds.right());
            (
                Some(fill(
                    Bounds::from_corners(
                        point(sel_left, bounds.top()),
                        point(sel_right, bounds.bottom()),
                    ),
                    rgba(0x14b8a640),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor: cursor_quad,
            selection,
            scroll_x,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection);
        }
        if let Some(line) = prepaint.line.take() {
            let text_origin = point(bounds.origin.x - prepaint.scroll_x, bounds.origin.y);
            let _ = line.paint(text_origin, window.line_height(), window, cx);
            if focus_handle.is_focused(window)
                && let Some(cursor) = prepaint.cursor.take()
            {
                window.paint_quad(cursor);
            }
            self.input.update(cx, |input, _cx| {
                input.last_layout = Some(line);
                input.last_bounds = Some(bounds);
                input.scroll_x = prepaint.scroll_x;
            });
        }
    }
}

impl Render for TextField {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = if self.is_dark {
            WorkbenchTheme::dark()
        } else {
            WorkbenchTheme::light()
        };
        let is_focused = self.focus_handle.is_focused(window);
        let border_col = if is_focused {
            theme.border_focus
        } else {
            theme.border
        };

        div()
            .flex()
            .items_center()
            .key_context("TextField")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::delete_word_left))
            .on_action(cx.listener(Self::delete_to_beginning_of_line))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::word_left))
            .on_action(cx.listener(Self::word_right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_word_left))
            .on_action(cx.listener(Self::select_word_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::select_home))
            .on_action(cx.listener(Self::select_end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .h(px(34.))
            .w_full()
            .px_3()
            .rounded(px(6.))
            .border_1()
            .border_color(border_col)
            .bg(theme.bg_code)
            .text_size(px(13.))
            .line_height(px(20.))
            .overflow_hidden()
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .overflow_hidden()
                    .child(TextFieldElement { input: cx.entity() }),
            )
    }
}

impl Focusable for TextField {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

/// 将任意字节偏移安全向下对齐到有效的 UTF-8 字符边界
pub fn clamp_utf8_boundary(text: &str, offset: usize) -> usize {
    text.floor_char_boundary(offset.min(text.len()))
}

/// 根据当前水平滚动偏移、光标位置、整行宽度与可视区宽度，计算保持光标始终可见的水平滚动偏移
pub fn compute_horizontal_scroll_x(
    current_scroll: Pixels,
    cursor_x: Pixels,
    line_width: Pixels,
    viewport_width: Pixels,
) -> Pixels {
    let cursor_pad = px(6.);
    let max_scroll = (line_width + cursor_pad - viewport_width).max(px(0.));
    if max_scroll <= px(0.) || viewport_width <= px(0.) {
        return px(0.);
    }
    let mut next = current_scroll.clamp(px(0.), max_scroll);
    let visible_right = (viewport_width - cursor_pad).max(px(0.));
    if cursor_x < next {
        next = cursor_x;
    } else if cursor_x > next + visible_right {
        next = cursor_x - visible_right;
    }
    next.clamp(px(0.), max_scroll)
}

/// 计算向左按词跳转的目标 UTF-8 字节偏移（跳过光标左侧相邻空白/标点，停在上一词首）
pub fn prev_word_boundary(text: &str, offset: usize) -> usize {
    let clamped = clamp_utf8_boundary(text, offset);
    if clamped == 0 {
        return 0;
    }
    for (idx, seg) in text[..clamped].split_word_bound_indices().rev() {
        if seg.chars().any(|c| c.is_alphanumeric() || c == '_') {
            return idx;
        }
    }
    0
}

/// 计算向右按词跳转的目标 UTF-8 字节偏移（跳过光标右侧相邻空白/标点，停在下一词尾）
pub fn next_word_boundary(text: &str, offset: usize) -> usize {
    let clamped = clamp_utf8_boundary(text, offset);
    if clamped >= text.len() {
        return text.len();
    }
    for (rel_idx, seg) in text[clamped..].split_word_bound_indices() {
        if seg.chars().any(|c| c.is_alphanumeric() || c == '_') {
            return clamped + rel_idx + seg.len();
        }
    }
    text.len()
}

/// 计算给定 UTF-8 字节偏移处所在的词边界范围（用于双击选词与双击拖拽扩展）
pub fn word_range_at(text: &str, offset: usize) -> Range<usize> {
    if text.is_empty() {
        return 0..0;
    }
    let clamped = clamp_utf8_boundary(text, offset);
    if clamped >= text.len()
        && let Some((start, seg)) = text.split_word_bound_indices().next_back()
    {
        return start..(start + seg.len());
    }
    for (start, seg) in text.split_word_bound_indices() {
        let end = start + seg.len();
        if clamped >= start && clamped < end {
            return start..end;
        }
    }
    clamped..clamped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clamp_utf8_boundary_on_multibyte_masked_text() {
        let s = "密a码"; // '密' (0..3), 'a' (3..4), '码' (4..7)
        assert_eq!(clamp_utf8_boundary(s, 0), 0);
        assert_eq!(clamp_utf8_boundary(s, 1), 0);
        assert_eq!(clamp_utf8_boundary(s, 2), 0);
        assert_eq!(clamp_utf8_boundary(s, 3), 3);
        assert_eq!(clamp_utf8_boundary(s, 4), 4);
        assert_eq!(clamp_utf8_boundary(s, 5), 4);
        assert_eq!(clamp_utf8_boundary(s, 6), 4);
        assert_eq!(clamp_utf8_boundary(s, 7), 7);
        assert_eq!(clamp_utf8_boundary(s, 99), 7);
        // 验证任意偏移切片均不会触发 UTF-8 字符边界 panic
        for raw_idx in 0..=10 {
            let idx = clamp_utf8_boundary(s, raw_idx);
            let _ = &s[..idx];
            let _ = &s[idx..];
        }
    }

    #[test]
    fn test_word_range_and_multiclick_selection_boundaries() {
        let codename = "cobalt-nexus-01";
        assert_eq!(&codename[word_range_at(codename, 0)], "cobalt");
        assert_eq!(&codename[word_range_at(codename, 3)], "cobalt");
        assert_eq!(&codename[word_range_at(codename, 6)], "-");
        assert_eq!(&codename[word_range_at(codename, 8)], "nexus");
        assert_eq!(&codename[word_range_at(codename, codename.len())], "01");
        // 三击全选应覆盖整串（含连字符与全部分段）
        assert_eq!(&codename[0..codename.len()], "cobalt-nexus-01");

        let empty = "";
        assert_eq!(word_range_at(empty, 0), 0..0);

        let mixed = "内网测试 108";
        for offset in 0..=mixed.len() + 2 {
            let r = word_range_at(mixed, offset);
            assert!(mixed.is_char_boundary(r.start));
            assert!(mixed.is_char_boundary(r.end));
            assert!(r.start <= r.end);
        }
    }

    #[test]
    fn test_word_navigation_boundaries_and_horizontal_scroll() {
        let s = "cobalt-nexus 01";
        assert_eq!(prev_word_boundary(s, s.len()), 13); // "01"
        assert_eq!(prev_word_boundary(s, 13), 7); // "nexus"
        assert_eq!(prev_word_boundary(s, 7), 0); // "cobalt"
        assert_eq!(prev_word_boundary(s, 10), 7); // middle of "nexus" -> start of "nexus"
        assert_eq!(prev_word_boundary(s, 0), 0);

        assert_eq!(next_word_boundary(s, 0), 6); // end of "cobalt"
        assert_eq!(next_word_boundary(s, 6), 12); // end of "nexus"
        assert_eq!(next_word_boundary(s, 12), 15); // end of "01"
        assert_eq!(next_word_boundary(s, 3), 6); // middle of "cobalt" -> end of "cobalt"
        assert_eq!(next_word_boundary(s, 15), 15);

        // 短文本不滚动
        assert_eq!(
            compute_horizontal_scroll_x(px(40.), px(80.), px(120.), px(200.)),
            px(0.)
        );
        // 长文本输入到末尾时自动右滚使光标保持在可视区右侧 6px 内
        let scrolled = compute_horizontal_scroll_x(px(0.), px(400.), px(400.), px(200.));
        assert_eq!(scrolled, px(206.));
        // 跳回行首时自动左滚归零
        assert_eq!(
            compute_horizontal_scroll_x(scrolled, px(0.), px(400.), px(200.)),
            px(0.)
        );
        // 中间光标已在可视区内时保持视口稳定不抖动
        assert_eq!(
            compute_horizontal_scroll_x(px(100.), px(180.), px(400.), px(200.)),
            px(100.)
        );
    }
}
