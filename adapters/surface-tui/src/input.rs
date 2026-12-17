//! Pure safe Rust stdin byte parser for keyboard, CSI navigation, and SGR 1006 mouse events.

/// Logical key identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCode {
    Char(char),
    Enter,
    Tab,
    Backspace,
    Esc,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
}

/// Modifier flags associated with a key or mouse event.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KeyModifiers {
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
}

impl KeyModifiers {
    pub const NONE: Self = Self {
        control: false,
        alt: false,
        shift: false,
    };

    pub const CONTROL: Self = Self {
        control: true,
        alt: false,
        shift: false,
    };

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (!other.control || self.control) && (!other.alt || self.alt) && (!other.shift || self.shift)
    }
}

/// Keyboard press event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    pub code: KeyCode,
    pub modifiers: KeyModifiers,
}

impl KeyEvent {
    #[must_use]
    pub const fn new(code: KeyCode, modifiers: KeyModifiers) -> Self {
        Self { code, modifiers }
    }
}

impl From<KeyCode> for KeyEvent {
    fn from(code: KeyCode) -> Self {
        Self {
            code,
            modifiers: KeyModifiers::NONE,
        }
    }
}

/// Mouse button identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
}

/// Mouse action kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEventKind {
    Down(MouseButton),
    Up(MouseButton),
    ScrollUp,
    ScrollDown,
}

/// Terminal mouse event in 0-based coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseEvent {
    pub kind: MouseEventKind,
    pub column: u16,
    pub row: u16,
    pub modifiers: KeyModifiers,
}

/// Decoded terminal input event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    Key(KeyEvent),
    Mouse(MouseEvent),
    /// Bracketed-paste payload (`\x1b[200~...\x1b[201~`) with `\r\n`/`\r` normalized to `\n`.
    Paste(String),
}

/// Parses raw terminal stdin bytes into [`TerminalEvent`] values (`O(bytes.len())`).
#[must_use]
pub fn parse_input_events(bytes: &[u8]) -> Vec<TerminalEvent> {
    let mut events = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x1b => {
                if bytes[i..].starts_with(b"\x1b[200~") {
                    let body_start = i + 6;
                    let end_marker = b"\x1b[201~";
                    let (raw_body, next_idx) = if let Some(rel_end) = bytes[body_start..]
                        .windows(end_marker.len())
                        .position(|w| w == end_marker)
                    {
                        (
                            &bytes[body_start..body_start + rel_end],
                            body_start + rel_end + end_marker.len(),
                        )
                    } else {
                        (&bytes[body_start..], bytes.len())
                    };
                    let text = String::from_utf8_lossy(raw_body)
                        .replace("\r\n", "\n")
                        .replace('\r', "\n");
                    events.push(TerminalEvent::Paste(text));
                    i = next_idx;
                } else if i + 1 < bytes.len() && (bytes[i + 1] == b'\r' || bytes[i + 1] == b'\n') {
                    events.push(TerminalEvent::Key(KeyEvent::new(
                        KeyCode::Enter,
                        KeyModifiers {
                            control: false,
                            alt: true,
                            shift: false,
                        },
                    )));
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                    let (consumed, ev) = parse_csi(&bytes[i + 2..]);
                    if let Some(e) = ev {
                        events.push(e);
                    }
                    i += 2 + consumed;
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'O' {
                    if i + 2 < bytes.len() {
                        if let Some(code) = match bytes[i + 2] {
                            b'A' => Some(KeyCode::Up),
                            b'B' => Some(KeyCode::Down),
                            b'C' => Some(KeyCode::Right),
                            b'D' => Some(KeyCode::Left),
                            b'H' => Some(KeyCode::Home),
                            b'F' => Some(KeyCode::End),
                            _ => None,
                        } {
                            events.push(TerminalEvent::Key(KeyEvent::from(code)));
                        }
                        i += 3;
                    } else {
                        events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Esc)));
                        i += 1;
                    }
                } else if i + 1 < bytes.len() && (0x20..=0x7e).contains(&bytes[i + 1]) {
                    events.push(TerminalEvent::Key(KeyEvent::new(
                        KeyCode::Char(bytes[i + 1] as char),
                        KeyModifiers {
                            control: false,
                            alt: true,
                            shift: false,
                        },
                    )));
                    i += 2;
                } else {
                    events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Esc)));
                    i += 1;
                }
            }
            b'\r' => {
                events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Enter)));
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Enter)));
                i += 1;
            }
            b'\t' => {
                events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Tab)));
                i += 1;
            }
            0x7f | 0x08 => {
                events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Backspace)));
                i += 1;
            }
            0x01..=0x1a => {
                let ch = (b - 1 + b'a') as char;
                events.push(TerminalEvent::Key(KeyEvent::new(
                    KeyCode::Char(ch),
                    KeyModifiers::CONTROL,
                )));
                i += 1;
            }
            0x20..=0x7e => {
                events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Char(b as char))));
                i += 1;
            }
            0x80..=0xff => {
                let width = utf8_char_width(b);
                if width > 0
                    && i + width <= bytes.len()
                    && let Ok(s) = std::str::from_utf8(&bytes[i..i + width])
                    && let Some(ch) = s.chars().next()
                {
                    events.push(TerminalEvent::Key(KeyEvent::from(KeyCode::Char(ch))));
                    i += width;
                    continue;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    events
}

const fn utf8_char_width(first: u8) -> usize {
    match first {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => 0,
    }
}

fn parse_csi(rest: &[u8]) -> (usize, Option<TerminalEvent>) {
    if rest.is_empty() {
        return (0, Some(TerminalEvent::Key(KeyEvent::from(KeyCode::Esc))));
    }

    // SGR 1006 mouse: \x1b[<btn;col;rowM or m
    if rest[0] == b'<'
        && let Some((consumed, mouse)) = parse_sgr_mouse(&rest[1..])
    {
        return (1 + consumed, mouse.map(TerminalEvent::Mouse));
    }

    // Standard CSI parameter + final byte
    let mut end = 0;
    while end < rest.len() && !(0x40..=0x7e).contains(&rest[end]) {
        end += 1;
    }
    if end >= rest.len() {
        return (rest.len(), None);
    }

    let params = &rest[..end];
    let final_byte = rest[end];
    let consumed = end + 1;

    let key = match final_byte {
        b'A' => Some(KeyCode::Up),
        b'B' => Some(KeyCode::Down),
        b'C' => Some(KeyCode::Right),
        b'D' => Some(KeyCode::Left),
        b'H' => Some(KeyCode::Home),
        b'F' => Some(KeyCode::End),
        b'Z' => {
            return (
                consumed,
                Some(TerminalEvent::Key(KeyEvent::new(
                    KeyCode::Tab,
                    KeyModifiers {
                        control: false,
                        alt: false,
                        shift: true,
                    },
                ))),
            );
        }
        b'~' => match params.split(|&c| c == b';').next() {
            Some(b"1" | b"7") => Some(KeyCode::Home),
            Some(b"3") => Some(KeyCode::Delete),
            Some(b"4" | b"8") => Some(KeyCode::End),
            Some(b"5") => Some(KeyCode::PageUp),
            Some(b"6") => Some(KeyCode::PageDown),
            _ => None,
        },
        b'u' => match params {
            b"13;2" => {
                return (
                    consumed,
                    Some(TerminalEvent::Key(KeyEvent::new(
                        KeyCode::Enter,
                        KeyModifiers {
                            control: false,
                            alt: false,
                            shift: true,
                        },
                    ))),
                );
            }
            _ => None,
        },
        _ => None,
    };

    (consumed, key.map(|k| TerminalEvent::Key(KeyEvent::from(k))))
}

fn parse_sgr_mouse(rest: &[u8]) -> Option<(usize, Option<MouseEvent>)> {
    let term_idx = rest.iter().position(|&b| b == b'M' || b == b'm')?;
    let term = rest[term_idx];
    let body = std::str::from_utf8(&rest[..term_idx]).ok()?;
    let mut parts = body.split(';');
    let btn: u16 = parts.next()?.parse().ok()?;
    let col: u16 = parts.next()?.parse().ok()?;
    let row: u16 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return Some((term_idx + 1, None));
    }

    let modifiers = KeyModifiers {
        shift: (btn & 4) != 0,
        alt: (btn & 8) != 0,
        control: (btn & 16) != 0,
    };

    let kind = if (btn & 64) != 0 {
        match btn & 3 {
            0 => MouseEventKind::ScrollUp,
            1 => MouseEventKind::ScrollDown,
            _ => return Some((term_idx + 1, None)),
        }
    } else if (btn & 32) != 0 {
        return Some((term_idx + 1, None));
    } else {
        let button = match btn & 3 {
            0 => MouseButton::Left,
            1 => MouseButton::Middle,
            2 => MouseButton::Right,
            _ => return Some((term_idx + 1, None)),
        };
        if term == b'M' {
            MouseEventKind::Down(button)
        } else {
            MouseEventKind::Up(button)
        }
    };

    Some((
        term_idx + 1,
        Some(MouseEvent {
            kind,
            column: col.saturating_sub(1),
            row: row.saturating_sub(1),
            modifiers,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf8_controls_and_csi_navigation() {
        let mut raw = Vec::new();
        raw.extend_from_slice("hé".as_bytes());
        raw.extend_from_slice(&[0x7f, b'\r', 0x1b]);
        raw.extend_from_slice(&[0x03, 0x06, 0x11, 0x12]);
        raw.extend_from_slice(b"\x1b[A\x1b[B\x1b[C\x1b[D\x1b[F\x1b[5~\x1b[6~");

        let events = parse_input_events(&raw);
        let expected = vec![
            TerminalEvent::Key(KeyEvent::from(KeyCode::Char('h'))),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Char('é'))),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Backspace)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Enter)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Esc)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Up)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Down)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Right)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::Left)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::End)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::PageUp)),
            TerminalEvent::Key(KeyEvent::from(KeyCode::PageDown)),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    fn parses_sgr_1006_mouse_clicks_and_wheel_to_zero_based() {
        let raw = b"\x1b[<0;12;5M\x1b[<0;12;5m\x1b[<64;20;10M\x1b[<65;20;10M";
        let events = parse_input_events(raw);
        let expected = vec![
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: 11,
                row: 4,
                modifiers: KeyModifiers::NONE,
            }),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::Up(MouseButton::Left),
                column: 11,
                row: 4,
                modifiers: KeyModifiers::NONE,
            }),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: 19,
                row: 9,
                modifiers: KeyModifiers::NONE,
            }),
            TerminalEvent::Mouse(MouseEvent {
                kind: MouseEventKind::ScrollDown,
                column: 19,
                row: 9,
                modifiers: KeyModifiers::NONE,
            }),
        ];
        assert_eq!(events, expected);
    }
}
