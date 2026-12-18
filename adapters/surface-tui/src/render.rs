//! Pure safe Rust ANSI escape cell-grid/frame renderer.

use std::fmt::Write as _;

/// Rectangular screen region in 0-based terminal coordinates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Rect {
    #[must_use]
    pub const fn new(x: u16, y: u16, width: u16, height: u16) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[must_use]
    pub const fn contains(self, col: u16, row: u16) -> bool {
        self.width > 0
            && self.height > 0
            && col >= self.x
            && col < self.x.saturating_add(self.width)
            && row >= self.y
            && row < self.y.saturating_add(self.height)
    }

    #[must_use]
    pub const fn inner(self, margin: u16) -> Self {
        let double = margin.saturating_mul(2);
        Self {
            x: self.x.saturating_add(margin),
            y: self.y.saturating_add(margin),
            width: self.width.saturating_sub(double),
            height: self.height.saturating_sub(double),
        }
    }
}

/// Layout sizing constraint for 1D axis splitting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constraint {
    Length(u16),
    Min(u16),
    Percentage(u16),
}

/// Splits `area` vertically into sub-rectangles matching `constraints`.
#[must_use]
pub fn split_vertical(area: Rect, constraints: &[Constraint]) -> Vec<Rect> {
    let sizes = allocate_sizes(area.height, constraints);
    let mut y = area.y;
    sizes
        .into_iter()
        .map(|h| {
            let rect = Rect::new(area.x, y, area.width, h);
            y = y.saturating_add(h);
            rect
        })
        .collect()
}

/// Splits `area` horizontally into sub-rectangles matching `constraints`.
#[must_use]
pub fn split_horizontal(area: Rect, constraints: &[Constraint]) -> Vec<Rect> {
    let sizes = allocate_sizes(area.width, constraints);
    let mut x = area.x;
    sizes
        .into_iter()
        .map(|w| {
            let rect = Rect::new(x, area.y, w, area.height);
            x = x.saturating_add(w);
            rect
        })
        .collect()
}

fn allocate_sizes(total: u16, constraints: &[Constraint]) -> Vec<u16> {
    let mut out = vec![0u16; constraints.len()];
    let mut remaining = total;
    let mut flex_indices = Vec::new();

    for (idx, c) in constraints.iter().enumerate() {
        match *c {
            Constraint::Length(n) => {
                let take = n.min(remaining);
                out[idx] = take;
                remaining = remaining.saturating_sub(take);
            }
            Constraint::Percentage(pct) => {
                let target = ((u32::from(total) * u32::from(pct.min(100))) / 100) as u16;
                let take = target.min(remaining);
                out[idx] = take;
                remaining = remaining.saturating_sub(take);
            }
            Constraint::Min(min_val) => {
                let take = min_val.min(remaining);
                out[idx] = take;
                remaining = remaining.saturating_sub(take);
                flex_indices.push(idx);
            }
        }
    }

    if !flex_indices.is_empty() && remaining > 0 {
        let share = remaining / flex_indices.len() as u16;
        let extra = remaining % flex_indices.len() as u16;
        for (i, &idx) in flex_indices.iter().enumerate() {
            let add = share + u16::from((i as u16) < extra);
            out[idx] = out[idx].saturating_add(add);
        }
    }
    out
}

/// Computes a centered sub-rectangle inside `area`.
#[must_use]
pub fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let side_y = 100u16.saturating_sub(percent_y) / 2;
    let vert = split_vertical(
        area,
        &[
            Constraint::Percentage(side_y),
            Constraint::Percentage(percent_y),
            Constraint::Percentage(side_y),
        ],
    );
    let side_x = 100u16.saturating_sub(percent_x) / 2;
    let horiz = split_horizontal(
        vert[1],
        &[
            Constraint::Percentage(side_x),
            Constraint::Percentage(percent_x),
            Constraint::Percentage(side_x),
        ],
    );
    horiz[1]
}

/// Terminal ANSI foreground/background color.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    #[default]
    Reset,
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    Gray,
    DarkGray,
    LightCyan,
    White,
    Rgb(u8, u8, u8),
}

impl Color {
    fn write_fg(self, out: &mut String) {
        match self {
            Self::Rgb(r, g, b) => {
                let _ = write!(out, "38;2;{r};{g};{b}");
            }
            _ => {
                let _ = write!(out, "{}", self.fg_code());
            }
        }
    }

    fn write_bg(self, out: &mut String) {
        match self {
            Self::Rgb(r, g, b) => {
                let _ = write!(out, "48;2;{r};{g};{b}");
            }
            _ => {
                let _ = write!(out, "{}", self.bg_code());
            }
        }
    }

    const fn fg_code(self) -> u8 {
        match self {
            Self::Reset | Self::Rgb(_, _, _) => 39,
            Self::Black => 30,
            Self::Red => 31,
            Self::Green => 32,
            Self::Yellow => 33,
            Self::Blue => 34,
            Self::Magenta => 35,
            Self::Cyan => 36,
            Self::Gray => 37,
            Self::DarkGray => 90,
            Self::LightCyan => 96,
            Self::White => 97,
        }
    }

    const fn bg_code(self) -> u8 {
        match self {
            Self::Reset | Self::Rgb(_, _, _) => 49,
            Self::Black => 40,
            Self::Red => 41,
            Self::Green => 42,
            Self::Yellow => 43,
            Self::Blue => 44,
            Self::Magenta => 45,
            Self::Cyan => 46,
            Self::Gray => 47,
            Self::DarkGray => 100,
            Self::LightCyan => 106,
            Self::White => 107,
        }
    }
}

/// Cell visual style (foreground, background, bold).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub bold: bool,
}

impl Style {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fg: Color::Reset,
            bg: Color::Reset,
            bold: false,
        }
    }

    #[must_use]
    pub const fn fg(mut self, fg: Color) -> Self {
        self.fg = fg;
        self
    }

    #[must_use]
    pub const fn bg(mut self, bg: Color) -> Self {
        self.bg = bg;
        self
    }

    #[must_use]
    pub const fn bold(mut self) -> Self {
        self.bold = true;
        self
    }
}

/// Single character cell inside [`FrameBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: Style,
    /// `true` when this cell is the trailing half of a 2-column wide UTF-8 character.
    pub continuation: bool,
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: Style::default(),
            continuation: false,
        }
    }
}

/// Deterministic geometry & escape-hygiene audit returned by [`FrameBuffer::audit_geometry`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GeometryAudit {
    pub cell_collisions: u64,
    pub wide_utf8_shifts: u64,
    pub orphan_ansi_escapes: u64,
}

/// Returns terminal display column width (`0`, `1`, or `2`) for `ch` (`O(1)`).
#[must_use]
pub const fn char_display_width(ch: char) -> u16 {
    let cp = ch as u32;
    if cp < 0x20 || cp == 0x7F {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x2FFFD
    ) {
        2
    } else {
        1
    }
}

/// Offscreen terminal cell grid supporting ANSI rendering and plain-text inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameBuffer {
    pub width: u16,
    pub height: u16,
    cells: Vec<Cell>,
}

impl FrameBuffer {
    #[must_use]
    pub fn new(width: u16, height: u16) -> Self {
        let len = usize::from(width) * usize::from(height);
        Self {
            width,
            height,
            cells: vec![Cell::default(); len],
        }
    }

    #[must_use]
    pub const fn area(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    #[must_use]
    pub fn cell(&self, col: u16, row: u16) -> Option<Cell> {
        if col < self.width && row < self.height {
            let idx = usize::from(row) * usize::from(self.width) + usize::from(col);
            self.cells.get(idx).copied()
        } else {
            None
        }
    }

    /// Returns a mutable reference to the cell at `(col, row)`, or `None` if out of bounds (`O(1)`).
    pub fn cell_mut(&mut self, col: u16, row: u16) -> Option<&mut Cell> {
        if col < self.width && row < self.height {
            let idx = usize::from(row) * usize::from(self.width) + usize::from(col);
            self.cells.get_mut(idx)
        } else {
            None
        }
    }

    pub fn set_cell(&mut self, col: u16, row: u16, ch: char, style: Style) {
        if col < self.width && row < self.height {
            let idx = usize::from(row) * usize::from(self.width) + usize::from(col);
            self.cells[idx] = Cell {
                ch,
                style,
                continuation: false,
            };
        }
    }

    pub fn fill_rect(&mut self, rect: Rect, style: Style) {
        let max_y = rect.y.saturating_add(rect.height).min(self.height);
        let max_x = rect.x.saturating_add(rect.width).min(self.width);
        for row in rect.y..max_y {
            for col in rect.x..max_x {
                self.set_cell(col, row, ' ', style);
            }
        }
    }

    pub fn clear_rect(&mut self, rect: Rect) {
        let max_y = rect.y.saturating_add(rect.height).min(self.height);
        let max_x = rect.x.saturating_add(rect.width).min(self.width);
        for row in rect.y..max_y {
            for col in rect.x..max_x {
                self.set_cell(col, row, ' ', Style::default());
            }
        }
    }

    /// Draws `text` starting at `(col, row)` clipped to `max_width`, returning columns written.
    pub fn draw_text(
        &mut self,
        col: u16,
        row: u16,
        max_width: u16,
        text: &str,
        style: Style,
    ) -> u16 {
        if row >= self.height || col >= self.width || max_width == 0 {
            return 0;
        }
        let limit = max_width.min(self.width.saturating_sub(col));
        let mut written = 0u16;
        for ch in text.chars() {
            if ch == '\x1b' || ch.is_control() {
                continue;
            }
            let w = char_display_width(ch);
            if w == 0 {
                continue;
            }
            if written.saturating_add(w) > limit {
                break;
            }
            self.set_cell(col + written, row, ch, style);
            if w == 2 && col + written + 1 < self.width {
                let idx =
                    usize::from(row) * usize::from(self.width) + usize::from(col + written + 1);
                self.cells[idx] = Cell {
                    ch: ' ',
                    style,
                    continuation: true,
                };
            }
            written += w;
        }
        written
    }

    /// Draws a sequence of styled spans on a single row clipped to `max_width`.
    pub fn draw_spans(&mut self, col: u16, row: u16, max_width: u16, spans: &[(&str, Style)]) {
        let mut cursor = 0u16;
        for &(text, style) in spans {
            if cursor >= max_width {
                break;
            }
            let rem = max_width.saturating_sub(cursor);
            let wrote = self.draw_text(col.saturating_add(cursor), row, rem, text, style);
            cursor = cursor.saturating_add(wrote);
        }
    }

    /// Draws a single-line Unicode box border around `rect` with an optional title.
    pub fn draw_box(&mut self, rect: Rect, title: Option<&str>, border_style: Style) {
        if rect.width < 2 || rect.height < 2 {
            return;
        }
        let x0 = rect.x;
        let y0 = rect.y;
        let x1 = rect.x.saturating_add(rect.width - 1);
        let y1 = rect.y.saturating_add(rect.height - 1);

        self.set_cell(x0, y0, '┌', border_style);
        self.set_cell(x1, y0, '┐', border_style);
        self.set_cell(x0, y1, '└', border_style);
        self.set_cell(x1, y1, '┘', border_style);

        for x in (x0 + 1)..x1 {
            self.set_cell(x, y0, '─', border_style);
            self.set_cell(x, y1, '─', border_style);
        }
        for y in (y0 + 1)..y1 {
            self.set_cell(x0, y, '│', border_style);
            self.set_cell(x1, y, '│', border_style);
        }

        if let Some(t) = title {
            let avail = rect.width.saturating_sub(2);
            if avail > 0 {
                self.draw_text(x0 + 1, y0, avail, t, border_style);
            }
        }
    }

    /// Encodes the full cell grid into ANSI escape sequences for terminal output.
    #[must_use]
    pub fn render_to_ansi(&self) -> String {
        let mut out =
            String::with_capacity(usize::from(self.width) * usize::from(self.height) + 64);
        out.push_str("\x1b[H");
        let mut active_style: Option<Style> = None;

        for row in 0..self.height {
            let _ = write!(out, "\x1b[{};1H", row + 1);
            let start = usize::from(row) * usize::from(self.width);
            let end = start + usize::from(self.width);
            for cell in &self.cells[start..end] {
                if cell.continuation {
                    continue;
                }
                if active_style != Some(cell.style) {
                    write_sgr(&mut out, cell.style);
                    active_style = Some(cell.style);
                }
                out.push(cell.ch);
            }
        }
        out.push_str("\x1b[0m");
        out
    }

    /// Encodes the full grid wrapped in DEC synchronized output markers (`\x1b[?2026h`..`\x1b[?2026l`).
    #[must_use]
    pub fn render_to_ansi_sync(&self) -> String {
        let body = self.render_to_ansi();
        let mut out = String::with_capacity(body.len() + 16);
        out.push_str("\x1b[?2026h");
        out.push_str(&body);
        out.push_str("\x1b[?2026l");
        out
    }

    /// Emits minimal cursor-addressed dirty-cell ANSI diff against `prev`, wrapped in `\x1b[?2026h`..`\x1b[?2026l`.
    ///
    /// Time complexity: `O(W * H)` cell scan, `O(Delta_cells)` emitted ANSI bytes.
    #[must_use]
    pub fn diff_to_ansi(&self, prev: &Self) -> String {
        if self.width != prev.width || self.height != prev.height {
            return self.render_to_ansi_sync();
        }
        let mut out = String::with_capacity(256);
        out.push_str("\x1b[?2026h");
        let mut active_style: Option<Style> = None;
        let w = usize::from(self.width);

        for row in 0..self.height {
            let row_off = usize::from(row) * w;
            let mut col = 0u16;
            while col < self.width {
                let idx = row_off + usize::from(col);
                let cur = self.cells[idx];
                if cur == prev.cells[idx] || cur.continuation {
                    col += 1;
                    continue;
                }
                let _ = write!(out, "\x1b[{};{}H", row + 1, col + 1);
                while col < self.width {
                    let cidx = row_off + usize::from(col);
                    let cell = self.cells[cidx];
                    if cell == prev.cells[cidx] {
                        break;
                    }
                    if cell.continuation {
                        col += 1;
                        continue;
                    }
                    if active_style != Some(cell.style) {
                        write_sgr(&mut out, cell.style);
                        active_style = Some(cell.style);
                    }
                    out.push(cell.ch);
                    col += char_display_width(cell.ch).max(1);
                }
            }
        }
        if active_style.is_some() {
            out.push_str("\x1b[0m");
        }
        out.push_str("\x1b[?2026l");
        out
    }

    /// Audits cell grid invariants: zero wide-UTF8 shifts, zero cell collisions, zero orphan ANSI escapes.
    #[must_use]
    pub fn audit_geometry(&self) -> GeometryAudit {
        let mut audit = GeometryAudit::default();
        let w = usize::from(self.width);
        for row in 0..usize::from(self.height) {
            let mut col = 0usize;
            while col < w {
                let cell = self.cells[row * w + col];
                if cell.ch == '\x1b' {
                    audit.orphan_ansi_escapes += 1;
                }
                if cell.continuation {
                    audit.cell_collisions += 1;
                    col += 1;
                    continue;
                }
                let cw = usize::from(char_display_width(cell.ch).max(1));
                if cw == 2 {
                    if col + 1 >= w || !self.cells[row * w + col + 1].continuation {
                        audit.wide_utf8_shifts += 1;
                    }
                    col += 2;
                } else {
                    col += 1;
                }
            }
        }
        audit
    }

    /// Returns the plain-text representation of the grid without ANSI escapes.
    #[must_use]
    pub fn plain_text(&self) -> String {
        let mut out = String::with_capacity(usize::from(self.width + 1) * usize::from(self.height));
        for row in 0..self.height {
            if row > 0 {
                out.push('\n');
            }
            let start = usize::from(row) * usize::from(self.width);
            let end = start + usize::from(self.width);
            let line: String = self.cells[start..end]
                .iter()
                .filter(|c| !c.continuation)
                .map(|c| c.ch)
                .collect();
            out.push_str(line.trim_end());
        }
        out
    }
}

fn write_sgr(out: &mut String, style: Style) {
    if style.bold {
        out.push_str("\x1b[0;1;");
    } else {
        out.push_str("\x1b[0;");
    }
    style.fg.write_fg(out);
    out.push(';');
    style.bg.write_bg(out);
    out.push('m');
}

/// Wraps styled logical lines to `max_width` columns without trimming whitespace.
#[must_use]
pub fn wrap_styled_lines(
    lines: &[Vec<(String, Style)>],
    max_width: u16,
) -> Vec<Vec<(String, Style)>> {
    if max_width == 0 {
        return Vec::new();
    }
    let width = usize::from(max_width);
    let mut wrapped = Vec::new();

    for logical in lines {
        if logical.is_empty() {
            wrapped.push(Vec::new());
            continue;
        }
        let mut current_line: Vec<(String, Style)> = Vec::new();
        let mut col = 0usize;

        for (text, style) in logical {
            for ch in text.chars() {
                if col >= width {
                    wrapped.push(current_line);
                    current_line = Vec::new();
                    col = 0;
                }
                if let Some((last_text, last_style)) = current_line.last_mut()
                    && *last_style == *style
                {
                    last_text.push(ch);
                } else {
                    current_line.push((String::from(ch), *style));
                }
                col += 1;
            }
        }
        wrapped.push(current_line);
    }
    wrapped
}
