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
}

impl Color {
    const fn fg_code(self) -> u8 {
        match self {
            Self::Reset => 39,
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
            Self::Reset => 49,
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
}

impl Default for Cell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: Style::default(),
        }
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

    pub fn set_cell(&mut self, col: u16, row: u16, ch: char, style: Style) {
        if col < self.width && row < self.height {
            let idx = usize::from(row) * usize::from(self.width) + usize::from(col);
            self.cells[idx] = Cell { ch, style };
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
            if written >= limit {
                break;
            }
            self.set_cell(col + written, row, ch, style);
            written += 1;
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
            let line: String = self.cells[start..end].iter().map(|c| c.ch).collect();
            out.push_str(line.trim_end());
        }
        out
    }
}

fn write_sgr(out: &mut String, style: Style) {
    if style.bold {
        let _ = write!(
            out,
            "\x1b[0;1;{};{}m",
            style.fg.fg_code(),
            style.bg.bg_code()
        );
    } else {
        let _ = write!(out, "\x1b[0;{};{}m", style.fg.fg_code(), style.bg.bg_code());
    }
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
