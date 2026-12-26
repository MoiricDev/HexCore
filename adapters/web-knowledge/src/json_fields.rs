#![forbid(unsafe_code)]

//! Key ordering and boilerplate/URI-template noise filtering for generic JSON extraction.

use std::collections::BTreeMap;

use hexcore_kernel::json::Json;

const PRIORITY_SCALAR_KEYS: &[&str] = &[
    "title",
    "story_title",
    "full_name",
    "name",
    "description",
    "summary",
    "tagline",
    "text",
    "body",
    "html_url",
    "url",
    "story_url",
    "homepage",
    "language",
    "stargazers_count",
    "points",
    "num_comments",
    "author",
    "login",
    "created_at",
    "published_at",
    "updated_at",
];

const ENVELOPE_NOISE_KEYS: &[&str] = &[
    "_highlightResult",
    "_tags",
    "nbHits",
    "nbPages",
    "hitsPerPage",
    "processingTimeMS",
    "exhaustiveNbHits",
    "exhaustiveTypo",
    "params",
    "serverTimeMS",
    "total_count",
    "incomplete_results",
    "page",
    "per_page",
    "cursor",
    "next_cursor",
];

pub(crate) fn is_noise_key(key: &str, subject: &str, val_str: &str) -> bool {
    if ENVELOPE_NOISE_KEYS.contains(&key) {
        return true;
    }
    if key == "objectID" && subject != val_str {
        return true;
    }
    if matches!(
        key,
        "node_id" | "gravatar_id" | "avatar_url" | "git_url" | "ssh_url" | "svn_url"
    ) {
        return true;
    }
    if key.ends_with("_url") && !matches!(key, "html_url" | "story_url") {
        return true;
    }
    val_str.contains("{/")
}

pub(crate) fn ordered_scalar_entries(obj: &BTreeMap<String, Json>) -> Vec<(&str, &Json)> {
    let mut out = Vec::with_capacity(obj.len());
    for &key in PRIORITY_SCALAR_KEYS {
        if let Some((k, v)) = obj.get_key_value(key) {
            out.push((k.as_str(), v));
        }
    }
    for (k, v) in obj {
        if !PRIORITY_SCALAR_KEYS.contains(&k.as_str()) {
            out.push((k.as_str(), v));
        }
    }
    out
}
