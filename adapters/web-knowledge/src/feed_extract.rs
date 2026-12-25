#![forbid(unsafe_code)]

//! Multi-entry RSS 2.0 and Atom XML feed extractor (`O(B)`).
//!
//! Emits span-verified claims for up to `MAX_FEED_ITEMS` (`12`) RSS `<item>`s or
//! `MAX_FEED_ENTRIES` (`10`) Atom `<entry>`s with RFC-2822 / ISO-8601 date parsing,
//! `<![CDATA[...]]>` unwrapping, escaped-HTML stripping on descriptions, and
//! length-bounded summaries (`<= 280` bytes) and links (`<= 160` bytes).

use hexcore_ports::knowledge::{ClaimCandidate, UntrustedEvidenceChunk};

use crate::extract::{
    MAX_CLAIMS_PER_CHUNK, clamp_utf8_prefix, parse_iso8601_date_to_epoch_s, push_anchored_claim,
};

const MAX_FEED_ITEMS: usize = 12;
const MAX_FEED_ENTRIES: usize = 10;
const MAX_SUBJECT_BYTES: usize = 160;
const MAX_SUMMARY_BYTES: usize = 280;
const MAX_LINK_BYTES: usize = 160;

/// Returns `true` when `content_type` or `text` indicates an RSS 2.0 or Atom XML feed (`O(|text|)`).
#[must_use]
pub(crate) fn looks_like_feed_xml(content_type: &str, text: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("rss") || ct.contains("atom") || ct.contains("xml") {
        return text.contains("<item") || text.contains("<entry") || text.contains("<feed");
    }
    let head = clamp_utf8_prefix(text.trim_start(), 256).to_ascii_lowercase();
    head.starts_with("<?xml")
        || head.starts_with("<rss")
        || head.starts_with("<feed")
        || text.contains("<item>")
        || text.contains("<item ")
        || text.contains("<entry>")
        || text.contains("<entry ")
}

/// Extracts span-verified claims from RSS 2.0 or Atom XML feeds (`O(B)`).
pub(crate) fn extract_from_feed_xml(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    is_arxiv: bool,
    out: &mut Vec<ClaimCandidate>,
) {
    if text.contains("<entry>") || text.contains("<entry ") {
        extract_atom_entries(chunk, text, sha, is_arxiv, out);
    } else if text.contains("<item>") || text.contains("<item ") {
        extract_rss_items(chunk, text, sha, out);
    } else if is_arxiv {
        extract_single_atom_entry(chunk, text, text, sha, true, out);
    }
}

fn extract_atom_entries(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    is_arxiv: bool,
    out: &mut Vec<ClaimCandidate>,
) {
    let mut cursor = 0usize;
    let mut count = 0usize;
    while count < MAX_FEED_ENTRIES && out.len() < MAX_CLAIMS_PER_CHUNK {
        let Some(rel_start) = text[cursor..].find("<entry") else {
            break;
        };
        let start = cursor + rel_start;
        let end = text[start..]
            .find("</entry>")
            .map_or(text.len(), |r| start + r + 8);
        extract_single_atom_entry(chunk, text, &text[start..end], sha, is_arxiv, out);
        cursor = end;
        count += 1;
    }
}

fn extract_single_atom_entry(
    chunk: &UntrustedEvidenceChunk,
    full_text: &str,
    entry: &str,
    sha: [u8; 32],
    is_arxiv: bool,
    out: &mut Vec<ClaimCandidate>,
) {
    let id_val = extract_xml_tag_text(entry, "id");
    let raw_title = extract_xml_tag_text(entry, "title");
    let fallback_subject = raw_title.unwrap_or(&chunk.final_url);
    let subject_raw = id_val
        .and_then(|s| s.rsplit('/').next())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_subject);
    let subject = clamp_utf8_prefix(subject_raw, MAX_SUBJECT_BYTES);

    let published =
        extract_xml_tag_text(entry, "published").or_else(|| extract_xml_tag_text(entry, "updated"));
    let valid_from = published
        .and_then(parse_iso8601_date_to_epoch_s)
        .unwrap_or(chunk.fetched_at_epoch_s);

    if let Some(id_str) = id_val {
        let pred = if is_arxiv { "arxiv_id" } else { "url" };
        if is_arxiv || id_str.len() <= MAX_LINK_BYTES {
            push_anchored_claim(
                chunk, full_text, sha, subject, pred, id_str, id_str, valid_from, false, out,
            );
        }
    }
    if let Some(title) = raw_title {
        let bounded = clamp_utf8_prefix(title, MAX_SUBJECT_BYTES);
        push_anchored_claim(
            chunk, full_text, sha, subject, "title", bounded, bounded, valid_from, false, out,
        );
    }
    if let Some(pub_str) = published {
        push_anchored_claim(
            chunk,
            full_text,
            sha,
            subject,
            "published",
            pub_str,
            pub_str,
            valid_from,
            false,
            out,
        );
    }
    if let Some(summary_raw) = extract_xml_tag_text(entry, "summary")
        && let Some(clean) = pick_clean_xml_excerpt(summary_raw, MAX_SUMMARY_BYTES)
    {
        push_anchored_claim(
            chunk, full_text, sha, subject, "summary", clean, clean, valid_from, false, out,
        );
    }
}

fn extract_rss_items(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    out: &mut Vec<ClaimCandidate>,
) {
    let mut cursor = 0usize;
    let mut count = 0usize;
    while count < MAX_FEED_ITEMS && out.len() < MAX_CLAIMS_PER_CHUNK {
        let Some(rel_start) = text[cursor..].find("<item") else {
            break;
        };
        let start = cursor + rel_start;
        let next_ch = text.as_bytes().get(start + 5).copied();
        if !matches!(next_ch, Some(b'>' | b' ' | b'\n' | b'\t' | b'\r')) {
            cursor = start + 5;
            continue;
        }
        let end = text[start..]
            .find("</item>")
            .map_or(text.len(), |r| start + r + 7);
        extract_single_rss_item(chunk, text, &text[start..end], sha, out);
        cursor = end;
        count += 1;
    }
}

fn extract_single_rss_item(
    chunk: &UntrustedEvidenceChunk,
    full_text: &str,
    item: &str,
    sha: [u8; 32],
    out: &mut Vec<ClaimCandidate>,
) {
    let Some(title_raw) = extract_xml_tag_text(item, "title") else {
        return;
    };
    let title = clamp_utf8_prefix(title_raw, MAX_SUBJECT_BYTES);
    if title.is_empty() {
        return;
    }
    let pub_date = extract_xml_tag_text(item, "pubDate");
    let valid_from = pub_date
        .and_then(parse_rfc2822_date_to_epoch_s)
        .unwrap_or(chunk.fetched_at_epoch_s);

    push_anchored_claim(
        chunk, full_text, sha, title, "title", title, title, valid_from, false, out,
    );
    if let Some(pd) = pub_date {
        push_anchored_claim(
            chunk,
            full_text,
            sha,
            title,
            "published",
            pd,
            pd,
            valid_from,
            false,
            out,
        );
    }
    if let Some(source) = extract_xml_tag_text(item, "source") {
        let src_bounded = clamp_utf8_prefix(source, 80);
        push_anchored_claim(
            chunk,
            full_text,
            sha,
            title,
            "source",
            src_bounded,
            src_bounded,
            valid_from,
            false,
            out,
        );
    }
    if let Some(link) = extract_xml_tag_text(item, "link")
        && link.len() <= MAX_LINK_BYTES
        && link.starts_with("https://")
    {
        push_anchored_claim(
            chunk, full_text, sha, title, "url", link, link, valid_from, false, out,
        );
    }
    if let Some(desc_raw) = extract_xml_tag_text(item, "description")
        && let Some(clean) = pick_clean_xml_excerpt(desc_raw, MAX_SUMMARY_BYTES)
        && clean != title
    {
        push_anchored_claim(
            chunk, full_text, sha, title, "summary", clean, clean, valid_from, false, out,
        );
    }
}

/// Extracts inner verbatim text for `<tag ...>...</tag>`, unwrapping optional `<![CDATA[...]]>`.
fn extract_xml_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut search = 0usize;
    while let Some(rel) = xml[search..].find(&open_prefix) {
        let start = search + rel;
        let after_name = start + open_prefix.len();
        let next_b = xml.as_bytes().get(after_name).copied();
        if !matches!(next_b, Some(b'>' | b' ' | b'\t' | b'\n' | b'\r')) {
            search = after_name;
            continue;
        }
        let gt_rel = xml[after_name..].find('>')?;
        let content_start = after_name + gt_rel + 1;
        let close_rel = xml[content_start..].find(&close_pat)?;
        let raw = xml[content_start..content_start + close_rel].trim();
        let unwrapped = unwrap_cdata(raw).trim();
        if unwrapped.is_empty() {
            return None;
        }
        return Some(unwrapped);
    }
    None
}

fn unwrap_cdata(raw: &str) -> &str {
    raw.strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(raw)
}

/// Selects the longest clean verbatim segment from an XML description/summary without
/// escaped HTML tags (`&lt;img ...&gt;`, `&lt;a ...&gt;`), bounded to `max_bytes`.
fn pick_clean_xml_excerpt(raw: &str, max_bytes: usize) -> Option<&str> {
    let line = raw.lines().next().unwrap_or(raw).trim();
    if !line.contains("&lt;") && !line.contains('<') && !line.contains("&amp;") {
        let bounded = clamp_utf8_prefix(line, max_bytes).trim();
        return if bounded.len() >= 12 {
            Some(bounded)
        } else {
            None
        };
    }
    let best = line
        .split("&gt;")
        .flat_map(|seg| seg.split("&lt;"))
        .flat_map(|seg| seg.split('>'))
        .flat_map(|seg| seg.split('<'))
        .map(|s| s.trim_matches(|c: char| c.is_whitespace() || c == ';'))
        .map(|s| s.strip_prefix("nbsp").map_or(s, str::trim))
        .filter(|s| {
            s.len() >= 20
                && !s.starts_with("img ")
                && !s.starts_with("a ")
                && !s.starts_with("href=")
                && !s.starts_with("src=")
                && !s.contains("storage.googleapis.com")
                && !s.contains("news.google.com/rss/articles/")
                && !s.starts_with("amp;")
                && !s.starts_with("nbsp")
        })
        .max_by_key(|s| s.len())?;
    Some(clamp_utf8_prefix(best, max_bytes).trim())
}

/// Parses an RFC-2822 date like `Mon, 21 Dec 2026 16:00:00 +0000` into Unix epoch seconds (`O(1)`).
#[must_use]
pub fn parse_rfc2822_date_to_epoch_s(raw: &str) -> Option<u64> {
    let after_comma = raw
        .split_once(',')
        .map_or(raw.trim(), |(_, rest)| rest.trim());
    let mut parts = after_comma.split_whitespace();
    let day_s = parts.next()?;
    let month_s = parts.next()?;
    let year_s = parts.next()?;
    let time_s = parts.next()?;
    let day: u32 = day_s.parse().ok()?;
    let year: u32 = year_s.parse().ok()?;
    let month = match month_s {
        "Jan" => 1u32,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let date_iso = format!("{year:04}-{month:02}-{day:02}");
    let day_epoch = parse_iso8601_date_to_epoch_s(&date_iso)?;
    let mut tparts = time_s.split(':');
    let hour: u64 = tparts.next()?.parse().ok()?;
    let min: u64 = tparts.next()?.parse().ok()?;
    let sec: u64 = tparts.next()?.parse().ok()?;
    if hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    Some(day_epoch + hour * 3_600 + min * 60 + sec)
}
