#![forbid(unsafe_code)]

//! Pure-Rust zero-dependency `FrameBuffer -> Truecolor PNG` bitmap rasterizer.
//!
//! Renders every cell of a [`FrameBuffer`] onto an exact `8 x 16` monospace
//! pixel grid using `hexcore-ui` `v0.2` `#RRGGBB` design tokens (`44/44` WCAG
//! 2.2 AA verified), then encodes a standards-compliant 24-bit RGB PNG (`IHDR`
//! + zlib-stored `IDAT` + `IEND` with IEEE 802.3 CRC-32 and Adler-32).
//!
//! Time complexity: `O(W * H * cell_w * cell_h)`.
//! Space complexity: `O(W * H * cell_w * cell_h * 3)` for the RGB pixel buffer.

use hexcore_ui::tokens::{HxTheme, HxToken, Rgb, token_rgb};

use crate::render::{Color, FrameBuffer};

/// Configuration for [`rasterize_framebuffer_png`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngRasterConfig {
    pub theme: HxTheme,
    pub cell_w: u32,
    pub cell_h: u32,
}

impl PngRasterConfig {
    /// Returns the default `8x16` monospace rasterizer config for `theme` (`O(1)`).
    #[must_use]
    pub const fn for_theme(theme: HxTheme) -> Self {
        Self {
            theme,
            cell_w: 8,
            cell_h: 16,
        }
    }
}

/// Rasterizes `fb` into a valid 24-bit Truecolor PNG byte vector (`O(W * H)`).
#[must_use]
pub fn rasterize_framebuffer_png(fb: &FrameBuffer, cfg: &PngRasterConfig) -> Vec<u8> {
    let cw = cfg.cell_w.max(8);
    let ch = cfg.cell_h.max(16);
    let width = u32::from(fb.width) * cw;
    let height = u32::from(fb.height) * ch;
    let default_bg = token_rgb(cfg.theme, HxToken::Canvas);
    let default_fg = token_rgb(cfg.theme, HxToken::Text);

    // Raw PNG scanlines: 1 filter byte (0 = None) + width * 3 RGB bytes per row.
    let stride = 1 + (width as usize) * 3;
    let mut raw = vec![0u8; stride * (height as usize)];

    for row in 0..fb.height {
        for col in 0..fb.width {
            let cell = fb.cell(col, row).unwrap_or_default();
            let fg = resolve_color(cell.style.fg, default_fg, cfg.theme);
            let bg = resolve_color(cell.style.bg, default_bg, cfg.theme);
            let x0 = u32::from(col) * cw;
            let y0 = u32::from(row) * ch;

            // Fill cell background.
            for dy in 0..ch {
                let row_off = ((y0 + dy) as usize) * stride + 1 + (x0 as usize) * 3;
                for dx in 0..cw {
                    let p = row_off + (dx as usize) * 3;
                    raw[p] = bg.0;
                    raw[p + 1] = bg.1;
                    raw[p + 2] = bg.2;
                }
            }
            if cell.continuation || cell.ch == ' ' {
                continue;
            }
            // Draw glyph foreground pixels (with optional bold horizontal thicken).
            let glyph = raster_glyph_8x16(cell.ch);
            for (dy, &bits) in glyph.iter().enumerate() {
                if (dy as u32) >= ch {
                    break;
                }
                let mask = if cell.style.bold {
                    bits | (bits >> 1)
                } else {
                    bits
                };
                if mask == 0 {
                    continue;
                }
                let row_off = ((y0 + dy as u32) as usize) * stride + 1 + (x0 as usize) * 3;
                for dx in 0..8u32 {
                    if dx >= cw {
                        break;
                    }
                    if (mask & (0x80u8 >> dx)) != 0 {
                        let p = row_off + (dx as usize) * 3;
                        raw[p] = fg.0;
                        raw[p + 1] = fg.1;
                        raw[p + 2] = fg.2;
                    }
                }
            }
        }
    }

    encode_truecolor_png(width, height, &raw)
}

fn resolve_color(c: Color, fallback: Rgb, theme: HxTheme) -> Rgb {
    match c {
        Color::Reset => fallback,
        Color::Rgb(r, g, b) => Rgb(r, g, b),
        Color::Black => token_rgb(theme, HxToken::Canvas),
        Color::White => token_rgb(theme, HxToken::Text),
        Color::Gray | Color::DarkGray => token_rgb(theme, HxToken::Muted),
        Color::Green => token_rgb(theme, HxToken::Ok),
        Color::Yellow => token_rgb(theme, HxToken::Warn),
        Color::Red => token_rgb(theme, HxToken::Crit),
        Color::Cyan | Color::LightCyan => token_rgb(theme, HxToken::Primary),
        Color::Blue => token_rgb(theme, HxToken::Info),
        Color::Magenta => token_rgb(theme, HxToken::Amber),
    }
}

/// Encodes raw filtered RGB scanlines into a standards-compliant Truecolor PNG.
fn encode_truecolor_png(width: u32, height: u32, scanlines: &[u8]) -> Vec<u8> {
    let zlib = encode_zlib_stored(scanlines);
    let mut out = Vec::with_capacity(64 + zlib.len());
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // 8-bit channel depth
    ihdr[9] = 2; // Truecolor RGB
    ihdr[10] = 0; // Deflate compression
    ihdr[11] = 0; // Adaptive filtering
    ihdr[12] = 0; // No interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn encode_zlib_stored(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let blocks = data.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + data.len() + blocks * 5 + 4);
    out.push(0x78); // CMF: deflate, 32K window
    out.push(0x01); // FLG: no dict, check bits valid (0x7801 % 31 == 0)

    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(MAX_BLOCK);
            let is_final = offset + chunk_len >= data.len();
            out.push(u8::from(is_final));
            let len_u16 = chunk_len as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&(!len_u16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

/// Crisp 8x16 monospace bitmap glyphs for ASCII, box-drawing, and UI symbols.
fn raster_glyph_8x16(ch: char) -> [u8; 16] {
    match ch {
        '─' => [0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0],
        '│' => [0x18; 16],
        '┃' => [0x3C; 16],
        '┌' => [
            0, 0, 0, 0, 0, 0, 0, 0x1F, 0x1F, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
        '╭' => [
            0, 0, 0, 0, 0, 0, 0, 0x07, 0x0F, 0x1C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
        '┐' => [
            0, 0, 0, 0, 0, 0, 0, 0xF8, 0xF8, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
        '╮' => [
            0, 0, 0, 0, 0, 0, 0, 0xE0, 0xF0, 0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
        '└' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1F, 0x1F, 0, 0, 0, 0, 0, 0, 0,
        ],
        '╰' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1C, 0x0F, 0x07, 0, 0, 0, 0, 0, 0, 0,
        ],
        '┘' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0xF8, 0xF8, 0, 0, 0, 0, 0, 0, 0,
        ],
        '╯' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x38, 0xF0, 0xE0, 0, 0, 0, 0, 0, 0, 0,
        ],
        '├' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1F, 0x1F, 0x18, 0x18, 0x18, 0x18, 0x18,
            0x18, 0x18,
        ],
        '┤' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0xF8, 0xF8, 0x18, 0x18, 0x18, 0x18, 0x18,
            0x18, 0x18,
        ],
        '┬' => [
            0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18,
        ],
        '┴' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0,
        ],
        '┼' => [
            0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0xFF, 0xFF, 0x18, 0x18, 0x18, 0x18, 0x18,
            0x18, 0x18,
        ],
        '•' | '●' | '·' => [
            0, 0, 0, 0, 0, 0x18, 0x3C, 0x3C, 0x3C, 0x18, 0, 0, 0, 0, 0, 0,
        ],
        '○' => [
            0, 0, 0, 0, 0, 0x3C, 0x42, 0x42, 0x42, 0x3C, 0, 0, 0, 0, 0, 0,
        ],
        '✕' => [
            0, 0, 0, 0, 0x42, 0x24, 0x18, 0x18, 0x24, 0x42, 0, 0, 0, 0, 0, 0,
        ],
        '▸' | '▶' | '►' => [
            0, 0, 0, 0, 0x20, 0x30, 0x38, 0x3C, 0x38, 0x30, 0x20, 0, 0, 0, 0, 0,
        ],
        '◂' | '◀' | '◄' => [
            0, 0, 0, 0, 0x04, 0x0C, 0x1C, 0x3C, 0x1C, 0x0C, 0x04, 0, 0, 0, 0, 0,
        ],
        '▾' | '▼' => [0, 0, 0, 0, 0, 0xFE, 0x7C, 0x38, 0x10, 0, 0, 0, 0, 0, 0, 0],
        '▴' | '▲' => [0, 0, 0, 0, 0, 0x10, 0x38, 0x7C, 0xFE, 0, 0, 0, 0, 0, 0, 0],
        '…' => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4A, 0x4A, 0, 0, 0],
        '█' => [0xFF; 16],
        '▓' => [
            0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55,
            0xAA, 0x55,
        ],
        '░' => [
            0x44, 0x00, 0x11, 0x00, 0x44, 0x00, 0x11, 0x00, 0x44, 0x00, 0x11, 0x00, 0x44, 0x00,
            0x11, 0x00,
        ],
        '⚠' => [
            0, 0, 0x18, 0x18, 0x24, 0x24, 0x5A, 0x5A, 0x5A, 0x81, 0x99, 0xFF, 0, 0, 0, 0,
        ],
        '↺' => [
            0, 0, 0, 0x3C, 0x42, 0x80, 0x82, 0x42, 0x3C, 0, 0, 0, 0, 0, 0, 0,
        ],
        '↳' => [
            0, 0, 0x20, 0x20, 0x20, 0x20, 0x24, 0x3E, 0x04, 0x08, 0, 0, 0, 0, 0, 0,
        ],
        '→' => [
            0, 0, 0, 0, 0, 0x08, 0x04, 0xFE, 0x04, 0x08, 0, 0, 0, 0, 0, 0,
        ],
        '✓' => [
            0, 0, 0, 0, 0x02, 0x04, 0x08, 0x10, 0xA0, 0x40, 0, 0, 0, 0, 0, 0,
        ],
        '⠋'..='⠏' => [
            0, 0, 0, 0x30, 0x30, 0, 0x0C, 0x0C, 0, 0x30, 0x30, 0, 0, 0, 0, 0,
        ],
        c if c.is_ascii_graphic() => scale_5x7_to_8x16(ascii_glyph_5x7(c as u8)),
        _ => [
            0, 0, 0x7E, 0x42, 0x5A, 0x5A, 0x42, 0x5A, 0x5A, 0x42, 0x7E, 0, 0, 0, 0, 0,
        ],
    }
}

fn scale_5x7_to_8x16(rows: [u8; 7]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, &r) in rows.iter().enumerate() {
        let shifted = r << 1;
        out[2 + i * 2] = shifted;
        out[3 + i * 2] = shifted;
    }
    out
}

/// Compact readable 5x7 uppercase/lowercase/digit/symbol bitmap table.
fn ascii_glyph_5x7(b: u8) -> [u8; 7] {
    match b {
        b'A' | b'a' => [0x1C, 0x22, 0x22, 0x3E, 0x22, 0x22, 0x22],
        b'B' | b'b' => [0x3C, 0x22, 0x22, 0x3C, 0x22, 0x22, 0x3C],
        b'C' | b'c' => [0x1C, 0x22, 0x20, 0x20, 0x20, 0x22, 0x1C],
        b'D' | b'd' => [0x38, 0x24, 0x22, 0x22, 0x22, 0x24, 0x38],
        b'E' | b'e' => [0x3E, 0x20, 0x20, 0x3C, 0x20, 0x20, 0x3E],
        b'F' | b'f' => [0x3E, 0x20, 0x20, 0x3C, 0x20, 0x20, 0x20],
        b'G' | b'g' => [0x1C, 0x22, 0x20, 0x2E, 0x22, 0x22, 0x1E],
        b'H' | b'h' => [0x22, 0x22, 0x22, 0x3E, 0x22, 0x22, 0x22],
        b'I' | b'i' => [0x1C, 0x08, 0x08, 0x08, 0x08, 0x08, 0x1C],
        b'J' | b'j' => [0x0E, 0x04, 0x04, 0x04, 0x24, 0x24, 0x18],
        b'K' | b'k' => [0x22, 0x24, 0x28, 0x30, 0x28, 0x24, 0x22],
        b'L' | b'l' => [0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x3E],
        b'M' | b'm' => [0x22, 0x36, 0x2A, 0x2A, 0x22, 0x22, 0x22],
        b'N' | b'n' => [0x22, 0x32, 0x2A, 0x26, 0x22, 0x22, 0x22],
        b'O' | b'o' => [0x1C, 0x22, 0x22, 0x22, 0x22, 0x22, 0x1C],
        b'P' | b'p' => [0x3C, 0x22, 0x22, 0x3C, 0x20, 0x20, 0x20],
        b'Q' | b'q' => [0x1C, 0x22, 0x22, 0x22, 0x2A, 0x24, 0x1A],
        b'R' | b'r' => [0x3C, 0x22, 0x22, 0x3C, 0x28, 0x24, 0x22],
        b'S' | b's' => [0x1E, 0x20, 0x20, 0x1C, 0x02, 0x02, 0x3C],
        b'T' | b't' => [0x3E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08],
        b'U' | b'u' => [0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x1C],
        b'V' | b'v' => [0x22, 0x22, 0x22, 0x22, 0x14, 0x14, 0x08],
        b'W' | b'w' => [0x22, 0x22, 0x22, 0x2A, 0x2A, 0x36, 0x22],
        b'X' | b'x' => [0x22, 0x22, 0x14, 0x08, 0x14, 0x22, 0x22],
        b'Y' | b'y' => [0x22, 0x22, 0x14, 0x08, 0x08, 0x08, 0x08],
        b'Z' | b'z' => [0x3E, 0x02, 0x04, 0x08, 0x10, 0x20, 0x3E],
        b'0' => [0x1C, 0x22, 0x26, 0x2A, 0x32, 0x22, 0x1C],
        b'1' => [0x08, 0x18, 0x08, 0x08, 0x08, 0x08, 0x1C],
        b'2' => [0x1C, 0x22, 0x02, 0x0C, 0x10, 0x20, 0x3E],
        b'3' => [0x1C, 0x22, 0x02, 0x0C, 0x02, 0x22, 0x1C],
        b'4' => [0x04, 0x0C, 0x14, 0x24, 0x3E, 0x04, 0x04],
        b'5' => [0x3E, 0x20, 0x3C, 0x02, 0x02, 0x22, 0x1C],
        b'6' => [0x1C, 0x20, 0x3C, 0x22, 0x22, 0x22, 0x1C],
        b'7' => [0x3E, 0x02, 0x04, 0x08, 0x10, 0x10, 0x10],
        b'8' => [0x1C, 0x22, 0x22, 0x1C, 0x22, 0x22, 0x1C],
        b'9' => [0x1C, 0x22, 0x22, 0x1E, 0x02, 0x04, 0x18],
        b':' => [0x00, 0x08, 0x08, 0x00, 0x08, 0x08, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x08],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x10],
        b'-' => [0x00, 0x00, 0x00, 0x3E, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3E],
        b'/' => [0x02, 0x04, 0x04, 0x08, 0x10, 0x10, 0x20],
        b'[' => [0x1C, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1C],
        b']' => [0x1C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x1C],
        b'(' => [0x04, 0x08, 0x10, 0x10, 0x10, 0x08, 0x04],
        b')' => [0x10, 0x08, 0x04, 0x04, 0x04, 0x08, 0x10],
        b'<' => [0x04, 0x08, 0x10, 0x20, 0x10, 0x08, 0x04],
        b'>' => [0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10],
        b'=' => [0x00, 0x00, 0x3E, 0x00, 0x3E, 0x00, 0x00],
        b'+' => [0x00, 0x08, 0x08, 0x3E, 0x08, 0x08, 0x00],
        b'%' => [0x22, 0x24, 0x04, 0x08, 0x10, 0x12, 0x22],
        b'#' => [0x14, 0x14, 0x3E, 0x14, 0x3E, 0x14, 0x14],
        b'|' => [0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08],
        b'!' => [0x08, 0x08, 0x08, 0x08, 0x08, 0x00, 0x08],
        b'?' => [0x1C, 0x22, 0x02, 0x0C, 0x08, 0x00, 0x08],
        b'"' => [0x14, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'\'' => [0x08, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'&' => [0x18, 0x24, 0x24, 0x18, 0x2A, 0x24, 0x1A],
        b'~' => [0x00, 0x00, 0x12, 0x2C, 0x00, 0x00, 0x00],
        b'*' => [0x00, 0x22, 0x14, 0x3E, 0x14, 0x22, 0x00],
        b'@' => [0x1C, 0x22, 0x2E, 0x2A, 0x2E, 0x20, 0x1E],
        b'$' => [0x08, 0x1E, 0x28, 0x1C, 0x0A, 0x3C, 0x08],
        b';' => [0x00, 0x08, 0x08, 0x00, 0x08, 0x08, 0x10],
        b'{' => [0x0C, 0x10, 0x10, 0x20, 0x10, 0x10, 0x0C],
        b'}' => [0x30, 0x08, 0x08, 0x04, 0x08, 0x08, 0x30],
        b'`' => [0x10, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00],
        b'^' => [0x08, 0x14, 0x22, 0x00, 0x00, 0x00, 0x00],
        b'\\' => [0x20, 0x10, 0x10, 0x08, 0x04, 0x04, 0x02],
        _ => [0x00, 0x1C, 0x14, 0x1C, 0x14, 0x1C, 0x00],
    }
}
