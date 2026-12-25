#![forbid(unsafe_code)]

//! Main-content HTML slicing and chrome removal (`O(|html|)`).
//!
//! Large modern web pages often place 200-400 KiB of inline CSS, scripts, and
//! navigation chrome before `<main>` or `<article>`. This module extracts the
//! document `<title>` plus the primary content region before falling back to
//! full-body stripping, keeping sanitized output strictly within the `64 KiB`
//! evidence quarantine ceiling.

use crate::sanitize::sanitize_html_to_text;

const MIN_MAIN_REGION_BYTES: usize = 160;

/// Sanitizes an HTML document by stripping scripts/styles/chrome and preferring
/// `<main>` or `<article>` regions when they yield substantive text (`O(|html|)`).
#[must_use]
pub(crate) fn sanitize_html_document(html: &str) -> String {
    let html_lower = html.to_ascii_lowercase();
    let title = extract_title_text(html, &html_lower);

    if let Some(region) = extract_primary_region(html, &html_lower) {
        let stripped_region = strip_chrome_and_tags(region);
        if stripped_region.len() >= MIN_MAIN_REGION_BYTES {
            return join_title_and_body(title.as_deref(), &stripped_region);
        }
    }

    let body_slice = slice_body_or_full(html, &html_lower);
    let stripped_body = strip_chrome_and_tags(body_slice);
    if !stripped_body.is_empty() {
        return join_title_and_body(title.as_deref(), &stripped_body);
    }

    sanitize_html_to_text(html)
}

fn join_title_and_body(title: Option<&str>, body: &str) -> String {
    match title {
        Some(t) if !t.is_empty() && !body.contains(t) => format!("{t}\n{body}"),
        _ => body.to_owned(),
    }
}

fn extract_title_text(html: &str, html_lower: &str) -> Option<String> {
    let open = html_lower.find("<title")?;
    let after_open = html_lower[open..].find('>')? + open + 1;
    let close_rel = html_lower[after_open..].find("</title>")?;
    let raw = &html[after_open..after_open + close_rel];
    let clean = sanitize_html_to_text(raw);
    if clean.is_empty() { None } else { Some(clean) }
}

fn extract_primary_region<'a>(html: &'a str, html_lower: &str) -> Option<&'a str> {
    let candidates = [("<main", "</main>"), ("<article", "</article>")];
    for (open_pat, close_pat) in candidates {
        let Some(start) = html_lower.find(open_pat) else {
            continue;
        };
        let end = match html_lower[start..].find(close_pat) {
            Some(rel) => start + rel + close_pat.len(),
            None => html.len(),
        };
        if end > start {
            return Some(&html[start..end]);
        }
    }
    None
}

fn slice_body_or_full<'a>(html: &'a str, html_lower: &str) -> &'a str {
    if let Some(body_start) = html_lower.find("<body") {
        let body_end = html_lower[body_start..]
            .rfind("</body>")
            .map_or(html.len(), |rel| body_start + rel + 7);
        if body_end > body_start {
            return &html[body_start..body_end];
        }
    }
    html
}

/// Removes non-content HTML containers (`<nav>`, `<footer>`, `<aside>`, `<template>`,
/// `<script>`, `<style>`, `<noscript>`, `<svg>`, `<iframe>`) before converting tags to text.
fn strip_chrome_and_tags(html: &str) -> String {
    let bytes = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let mut cleaned = String::with_capacity(html.len().min(65_536));
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if html[i..].starts_with("<!--") {
                match html[i + 4..].find("-->") {
                    Some(end_rel) => {
                        i += 4 + end_rel + 3;
                        continue;
                    }
                    None => break,
                }
            }
            let Some(gt_rel) = html[i..].find('>') else {
                break;
            };
            let tag_inner = &html[i + 1..i + gt_rel];
            let trimmed = tag_inner.trim_start();
            let is_closing = trimmed.starts_with('/');
            let name: String = trimmed
                .trim_start_matches('/')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            let tag_end = i + gt_rel + 1;

            if !is_closing && is_drop_container(&name) {
                let close_pat = format!("</{name}");
                if let Some(close_rel) = lower[tag_end..].find(&close_pat) {
                    let after_close = tag_end + close_rel + close_pat.len();
                    if let Some(close_gt) = html[after_close..].find('>') {
                        i = after_close + close_gt + 1;
                        cleaned.push('\n');
                        continue;
                    }
                }
                break;
            }
            cleaned.push_str(&html[i..tag_end]);
            i = tag_end;
            continue;
        }
        let Some(ch) = html[i..].chars().next() else {
            break;
        };
        cleaned.push(ch);
        i += ch.len_utf8();
    }

    sanitize_html_to_text(&cleaned)
}

fn is_drop_container(name: &str) -> bool {
    matches!(
        name,
        "script"
            | "style"
            | "noscript"
            | "svg"
            | "iframe"
            | "template"
            | "nav"
            | "footer"
            | "aside"
    )
}
