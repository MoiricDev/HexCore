//! Pure `#![no_std]` unified-diff hunk parser and line-anchor formatter for
//! swipeable mobile hunk decks and TUI diff modals (`hexcore_ui::diff_deck`).
//!
//! Time complexity: `O(|diff|)` single linear pass over newline-delimited unified diff lines.
//! Space complexity: `O(L_diff)` structured hunk and line descriptors.

/// Semantic classification of a single line inside a [`DiffHunk`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffLineKind {
    Context,
    Addition,
    Deletion,
}

impl DiffLineKind {
    /// Canonical single-character prefix (`' '`, `'+'`, or `'-'`).
    #[must_use]
    pub const fn glyph(self) -> char {
        match self {
            Self::Context => ' ',
            Self::Addition => '+',
            Self::Deletion => '-',
        }
    }
}

/// Numbered unified-diff line ready for deterministic touch/terminal projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<u32>,
    pub new_line: Option<u32>,
    pub content: String,
}

impl DiffLine {
    /// Target line number used when anchoring a `@file:L<n>` inline steer comment.
    #[must_use]
    pub const fn anchor_line(&self) -> Option<u32> {
        match self.new_line {
            Some(n) => Some(n),
            None => self.old_line,
        }
    }
}

/// Discrete unified-diff hunk card scoped to a single workspace relative path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffHunk {
    pub file_path: String,
    pub header: String,
    pub old_start: u32,
    pub new_start: u32,
    pub additions: u32,
    pub deletions: u32,
    pub lines: Vec<DiffLine>,
}

/// Formats a canonical inline steer anchor (`@<rel_path>:L<line>`) for tap-line-to-steer.
#[must_use]
pub fn format_line_steer_anchor(file_path: &str, line_no: u32) -> String {
    let clean = strip_git_diff_prefix(file_path.trim());
    format!("@{clean}:L{line_no}")
}

/// Parses a unified diff payload (`ApprovalPayload.unified_diff`) into swipeable [`DiffHunk`] cards.
#[must_use]
pub fn parse_unified_diff(raw_diff: &str, fallback_path: Option<&str>) -> Vec<DiffHunk> {
    let mut current_file = fallback_path
        .map(strip_git_diff_prefix)
        .filter(|s| !s.is_empty())
        .map_or_else(|| String::from("workspace"), str::to_string);
    let mut hunks: Vec<DiffHunk> = Vec::new();
    let mut old_ln: u32 = 1;
    let mut new_ln: u32 = 1;

    for raw_line in raw_diff.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix("+++ ") {
            let candidate = strip_git_diff_prefix(rest.split('\t').next().unwrap_or(rest).trim());
            if !candidate.is_empty() && candidate != "/dev/null" {
                current_file = candidate.to_string();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let candidate = strip_git_diff_prefix(rest.split('\t').next().unwrap_or(rest).trim());
            if !candidate.is_empty() && candidate != "/dev/null" && current_file == "workspace" {
                current_file = candidate.to_string();
            }
            continue;
        }
        if line.starts_with("diff --git ")
            || line.starts_with("index ")
            || line.starts_with("new file mode")
            || line.starts_with("deleted file mode")
            || line.starts_with("\\ No newline")
        {
            continue;
        }
        if line.starts_with("@@") {
            let (o_start, n_start) = parse_hunk_range_header(line);
            old_ln = o_start;
            new_ln = n_start;
            hunks.push(DiffHunk {
                file_path: current_file.clone(),
                header: line.to_string(),
                old_start: o_start,
                new_start: n_start,
                additions: 0,
                deletions: 0,
                lines: Vec::new(),
            });
            continue;
        }

        // Synthesize an implicit hunk when a compact tool preview omits `@@` headers.
        if hunks.is_empty() && (line.starts_with('+') || line.starts_with('-')) {
            old_ln = 1;
            new_ln = 1;
            hunks.push(DiffHunk {
                file_path: current_file.clone(),
                header: String::from("@@ -1 +1 @@"),
                old_start: 1,
                new_start: 1,
                additions: 0,
                deletions: 0,
                lines: Vec::new(),
            });
        }

        let Some(active) = hunks.last_mut() else {
            continue;
        };

        if let Some(added) = line.strip_prefix('+') {
            active.additions = active.additions.saturating_add(1);
            active.lines.push(DiffLine {
                kind: DiffLineKind::Addition,
                old_line: None,
                new_line: Some(new_ln),
                content: added.to_string(),
            });
            new_ln = new_ln.saturating_add(1);
        } else if let Some(removed) = line.strip_prefix('-') {
            active.deletions = active.deletions.saturating_add(1);
            active.lines.push(DiffLine {
                kind: DiffLineKind::Deletion,
                old_line: Some(old_ln),
                new_line: None,
                content: removed.to_string(),
            });
            old_ln = old_ln.saturating_add(1);
        } else {
            let ctx = line.strip_prefix(' ').unwrap_or(line);
            active.lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_ln),
                new_line: Some(new_ln),
                content: ctx.to_string(),
            });
            old_ln = old_ln.saturating_add(1);
            new_ln = new_ln.saturating_add(1);
        }
    }

    hunks.retain(|h| !h.lines.is_empty());
    hunks
}

fn strip_git_diff_prefix(path: &str) -> &str {
    path.strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path)
}

fn parse_hunk_range_header(header: &str) -> (u32, u32) {
    let body = header.strip_prefix("@@").unwrap_or(header).trim_start();
    let ranges = body.split("@@").next().unwrap_or("");
    let mut old_start = 1u32;
    let mut new_start = 1u32;
    for token in ranges.split_whitespace() {
        if let Some(rest) = token.strip_prefix('-') {
            old_start = parse_range_start(rest);
        } else if let Some(rest) = token.strip_prefix('+') {
            new_start = parse_range_start(rest);
        }
    }
    (old_start, new_start)
}

fn parse_range_start(spec: &str) -> u32 {
    let num_str = spec.split(',').next().unwrap_or(spec);
    match num_str.parse::<u32>() {
        Ok(0) => 1,
        Ok(n) => n,
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_file_unified_diffs_and_formats_line_steer_anchors() {
        let sample = "\
diff --git a/crates/hexcore-ports/src/surface.rs b/crates/hexcore-ports/src/surface.rs
--- a/crates/hexcore-ports/src/surface.rs
+++ b/crates/hexcore-ports/src/surface.rs
@@ -106,3 +106,4 @@ pub enum SubmissionKind
     ResolvePark {
         turn_id: TurnId,
+        warrant_sig: Option<String>,
     },
--- a/adapters/surface-http/src/server.rs
+++ b/adapters/surface-http/src/server.rs
@@ -321,2 +321,2 @@
-    let tokenless = is_loopback;
+    let tokenless = is_loopback && !forwarded;
";
        let hunks = parse_unified_diff(sample, None);
        assert_eq!(hunks.len(), 2);
        assert_eq!(hunks[0].file_path, "crates/hexcore-ports/src/surface.rs");
        assert_eq!(hunks[0].additions, 1);
        assert_eq!(hunks[0].deletions, 0);
        assert_eq!(hunks[0].lines[2].kind, DiffLineKind::Addition);
        assert_eq!(hunks[0].lines[2].anchor_line(), Some(108));
        assert_eq!(
            format_line_steer_anchor(&hunks[0].file_path, 108),
            "@crates/hexcore-ports/src/surface.rs:L108"
        );

        assert_eq!(hunks[1].file_path, "adapters/surface-http/src/server.rs");
        assert_eq!(hunks[1].additions, 1);
        assert_eq!(hunks[1].deletions, 1);
        assert_eq!(hunks[1].lines[0].anchor_line(), Some(321));
        assert_eq!(hunks[1].lines[1].anchor_line(), Some(321));
    }
}
