#![forbid(unsafe_code)]

//! Pure Sans-I/O `@file` autocomplete, bounded `Up`/`Down` composer history,
//! and `/improve <plane|repo>` prompt synthesis for [`crate::store::UiWorkspaceStore`].
//!
//! Time complexity: `O(F * L)` for `@file` filtering (`F <= 512`), `O(1)` for history navigation.
//! Space complexity: `O(H)` bounded by `MAX_COMPOSER_HISTORY` (`128`).

/// Maximum retained prompt history entries (`O(1)` amortized).
pub const MAX_COMPOSER_HISTORY: usize = 128;

/// Bounded prompt history ring with draft preservation (`O(1)` navigation).
#[derive(Clone, Debug, Default)]
pub struct ComposerHistory {
    entries: Vec<String>,
    cursor: Option<usize>,
    draft: String,
}

impl ComposerHistory {
    /// Records a submitted prompt unless identical to the immediate predecessor (`O(1)`).
    pub fn record(&mut self, prompt: &str) {
        let trimmed = prompt.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.entries.last().map(String::as_str) != Some(trimmed) {
            if self.entries.len() >= MAX_COMPOSER_HISTORY {
                self.entries.remove(0);
            }
            self.entries.push(trimmed.to_owned());
        }
        self.cursor = None;
        self.draft.clear();
    }

    /// Returns `true` when currently browsing history (`O(1)`).
    #[must_use]
    pub const fn is_browsing(&self) -> bool {
        self.cursor.is_some()
    }

    /// Steps backward (`Up`) in prompt history, preserving any unsent draft (`O(1)`).
    pub fn step_up(&mut self, composer: &mut String) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let next_idx = match self.cursor {
            None => {
                self.draft = composer.clone();
                self.entries.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.cursor = Some(next_idx);
        *composer = self.entries[next_idx].clone();
        true
    }

    /// Steps forward (`Down`) in prompt history, restoring the draft at the end (`O(1)`).
    pub fn step_down(&mut self, composer: &mut String) -> bool {
        let Some(cur) = self.cursor else {
            return false;
        };
        if cur + 1 < self.entries.len() {
            let next_idx = cur + 1;
            self.cursor = Some(next_idx);
            *composer = self.entries[next_idx].clone();
        } else {
            self.cursor = None;
            *composer = core::mem::take(&mut self.draft);
        }
        true
    }

    /// Clears active history cursor when the user manually edits text (`O(1)`).
    pub fn reset_cursor(&mut self) {
        self.cursor = None;
    }

    /// Returns total stored history entries (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when history is empty (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Extracts an active `@<query>` token at the tail of `input`, returning `(at_byte_idx, query)`.
#[must_use]
pub fn active_at_query(input: &str) -> Option<(usize, &str)> {
    let at_idx = input.rfind('@')?;
    if at_idx > 0 {
        let prev = input[..at_idx].chars().next_back()?;
        if !prev.is_whitespace() && !matches!(prev, '(' | '[' | '"' | '\'') {
            return None;
        }
    }
    let query = &input[at_idx + 1..];
    if query.chars().any(char::is_whitespace) {
        return None;
    }
    Some((at_idx, query))
}

/// Filters `files` matching `@<query>` (prefix matches ranked ahead of substring matches) (`O(F * L)`).
#[must_use]
pub fn filter_at_candidates<'a>(
    files: &'a [String],
    query: &str,
    max_items: usize,
) -> Vec<&'a str> {
    let q = query.to_ascii_lowercase();
    let mut prefix_hits: Vec<&str> = Vec::new();
    let mut sub_hits: Vec<&str> = Vec::new();
    for path in files {
        let lower = path.to_ascii_lowercase();
        if q.is_empty() || lower.starts_with(&q) {
            prefix_hits.push(path.as_str());
        } else if lower.contains(&q) {
            sub_hits.push(path.as_str());
        }
    }
    prefix_hits.extend(sub_hits);
    prefix_hits.truncate(max_items);
    prefix_hits
}

/// Replaces the active `@<query>` suffix in `composer` with `@<selected> ` (`O(|composer|)`).
pub fn apply_at_completion(composer: &mut String, selected: &str) -> bool {
    let Some((at_idx, _)) = active_at_query(composer) else {
        return false;
    };
    composer.truncate(at_idx + 1);
    composer.push_str(selected);
    composer.push(' ');
    true
}

/// Formats the grounded recursive self-improvement mission prompt for `/improve <plane|repo>` (`O(|target|)`).
#[must_use]
pub fn build_improve_prompt(target: &str) -> String {
    format!(
        "Run bounded recursive self-improvement (`/improve {target}`) on target `{target}`: \
         (1) inspect `{target}` files and plane telemetry via `list_dir`, `find_files`, `read_batch`, \
         `grep_search`, `fabric_signals`, `acumen_status`, `realms_query`, and `hephaestus_status`; \
         (2) separate invariant formal constraints and receipts from surface phrasing (`arXiv:2611.41696`) \
         and check escalation/abstention via `moirai_route`; \
         (3) apply minimal surgical improvements (`edit_file`/`write_file`) or forge a reusable tool in `tools/`; \
         (4) verify via `cargo_verify` or `shell_exec` and cite exact cryptographic `ExecutionReceipt`s."
    )
}

/// Drops the runtime's leading `[Mode switched to ...]` model cue so chat shows only what the user typed.
#[must_use]
pub fn strip_mode_cue(text: &str) -> &str {
    match text.strip_prefix("[Mode switched to ") {
        Some(rest) => rest.split_once("]\n").map_or(text, |(_, user)| user),
        None => text,
    }
}
