//! Pure `#![no_std]` persona- and vendor-free model increment parser and superseded-snapshot pruner.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Ordered lineage key extracted from a provider model identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModelLineageKey {
    pub family_stem: String,
    pub tier_tag: String,
    pub version: (u32, u32, u32),
    pub snapshot_date: u32,
}

const ROUTING_SUFFIXES: &[&str] = &[
    "-flex-spot",
    "-spot-flex",
    "-flex",
    "-spot",
    "-ultrafast",
    "-priority",
    "-standard",
    "-us",
    "-eu",
];

fn strip_provider_prefix(raw: &str) -> &str {
    let body = raw.trim().rsplit('/').next().unwrap_or(raw.trim());
    body.strip_prefix("spot-")
        .or_else(|| body.strip_prefix("flex-"))
        .unwrap_or(body)
}

fn is_router_alias(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    let slug = lower.rsplit('/').next().unwrap_or(&lower);
    lower.contains("/routers/")
        || slug.starts_with("spot-")
        || slug.starts_with("flex-")
        || ROUTING_SUFFIXES.iter().any(|s| lower.ends_with(s))
}

fn strip_routing_suffixes(mut slug: &str) -> &str {
    while let Some(stripped) = ROUTING_SUFFIXES
        .iter()
        .find_map(|suf| slug.strip_suffix(suf))
    {
        slug = stripped;
    }
    slug
}

type VersionTuple = (u32, u32, u32);

fn parse_dotted_or_p_version(raw: &str) -> Option<VersionTuple> {
    if raw.is_empty() || !raw.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let mut parts = [0u32; 3];
    let mut idx = 0usize;
    for seg in raw.split(['p', '.']) {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) || idx >= 3 {
            return None;
        }
        parts[idx] = seg.parse::<u32>().ok()?;
        idx += 1;
    }
    (idx > 0).then_some((parts[0], parts[1], parts[2]))
}

fn parse_token_version(tok: &str) -> Option<(Option<&str>, VersionTuple)> {
    if let Some(ver) = parse_dotted_or_p_version(tok) {
        return Some((None, ver));
    }
    let bytes = tok.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_digit() {
        let ver = parse_dotted_or_p_version(&tok[1..])?;
        return Some(((bytes[0] != b'v').then_some(&tok[..1]), ver));
    }
    let split = bytes.iter().position(|b| b.is_ascii_digit())?;
    if split >= 2 && bytes[..split].iter().all(|b| b.is_ascii_alphabetic()) {
        let ver = parse_dotted_or_p_version(&tok[split..])?;
        return Some((Some(&tok[..split]), ver));
    }
    None
}

fn parse_snapshot_date(tok: &str) -> Option<u32> {
    (matches!(tok.len(), 4 | 6 | 8) && tok.bytes().all(|b| b.is_ascii_digit()))
        .then(|| tok.parse::<u32>().ok())
        .flatten()
}

/// Parses a provider model ID into an ordered [`ModelLineageKey`] without regexes.
#[must_use]
pub fn parse_model_increment(model_id: &str) -> ModelLineageKey {
    let lowered = strip_provider_prefix(model_id).to_ascii_lowercase();
    let base = strip_routing_suffixes(&lowered);
    let mut tokens: Vec<&str> = base.split('-').filter(|t| !t.is_empty()).collect();

    let mut snapshot_date = 0u32;
    if tokens.len() >= 2
        && let Some(date) = tokens.last().and_then(|t| parse_snapshot_date(t))
    {
        snapshot_date = date;
        tokens.pop();
    }

    let (mut stem_parts, mut tier_parts) = (Vec::new(), Vec::new());
    let (mut version, mut found_ver) = ((0u32, 0u32, 0u32), false);
    for tok in tokens {
        if !found_ver && let Some((prefix, ver)) = parse_token_version(tok) {
            if let Some(p) = prefix {
                stem_parts.push(p);
            }
            version = ver;
            found_ver = true;
        } else if !found_ver {
            stem_parts.push(tok);
        } else {
            tier_parts.push(tok);
        }
    }
    let family_stem = if stem_parts.is_empty() {
        String::from(base)
    } else {
        stem_parts.join("-")
    };
    ModelLineageKey {
        family_stem,
        tier_tag: tier_parts.join("-"),
        version,
        snapshot_date,
    }
}

fn is_flagship_tier(tier: &str) -> bool {
    tier.is_empty() || matches!(tier, "pro" | "max" | "ultra")
}

/// Returns `true` when `model_id` is a deliberative language/chat endpoint rather than an
/// embedding, speech, image, rerank, or probe SKU (`O(|model_id|)`).
#[must_use]
pub fn is_language_chat_model(model_id: &str) -> bool {
    let l = model_id.to_ascii_lowercase();
    !"embed|bge-|whisper|flux|rerank|tts|health-probe|vision-only"
        .split('|')
        .any(|needle| l.contains(needle))
}

fn extract_account_model_namespace(model_id: &str) -> Option<&str> {
    let trimmed = model_id.trim();
    let mut parts = trimmed.split('/');
    let (Some(p0), Some(acct), Some(p2), Some(slug), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    (p0.eq_ignore_ascii_case("accounts")
        && p2.eq_ignore_ascii_case("models")
        && !acct.is_empty()
        && !slug.is_empty())
    .then_some(acct)
}

/// Returns `true` for user-owned custom API adapters (`accounts/<acct>/models/<slug>` where
/// `<acct>` is non-empty and not in `public_accounts`, case-insensitive).
#[must_use]
pub fn is_custom_account_adapter_with_catalog(model_id: &str, public_accounts: &[&str]) -> bool {
    extract_account_model_namespace(model_id)
        .is_some_and(|acct| !public_accounts.iter().any(|p| acct.eq_ignore_ascii_case(p)))
}

/// Vendor-neutral structural check returning `true` for `accounts/<acct>/models/<slug>`.
#[must_use]
pub fn is_custom_account_adapter(model_id: &str) -> bool {
    is_custom_account_adapter_with_catalog(model_id, &[])
}

/// Prunes superseded model snapshots and router duplicates, preserving custom account adapters
/// outside `public_accounts` in isolated buckets (`O(N log N)`).
#[must_use]
pub fn prune_superseded_increments_with_catalog(
    live_ids: &[String],
    public_accounts: &[&str],
) -> Vec<String> {
    let mut best: BTreeMap<(String, String), (ModelLineageKey, bool, String)> = BTreeMap::new();
    for raw in live_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut key = parse_model_increment(trimmed);
        let canonical = !is_router_alias(trimmed);
        let bucket = if !public_accounts.is_empty()
            && is_custom_account_adapter_with_catalog(trimmed, public_accounts)
        {
            (
                alloc::format!("adapter:{}", trimmed.to_ascii_lowercase()),
                String::new(),
            )
        } else if public_accounts.is_empty()
            && let Some(acct) = extract_account_model_namespace(trimmed)
        {
            key.family_stem =
                alloc::format!("acct:{}:{}", acct.to_ascii_lowercase(), key.family_stem);
            (key.family_stem.clone(), key.tier_tag.clone())
        } else {
            (key.family_stem.clone(), key.tier_tag.clone())
        };
        let replace = match best.get(&bucket) {
            None => true,
            Some((pk, pc, pid)) => {
                (key.version, key.snapshot_date, canonical, pid.len())
                    > (pk.version, pk.snapshot_date, *pc, trimmed.len())
            }
        };
        if replace {
            best.insert(bucket, (key, canonical, String::from(trimmed)));
        }
    }

    let mut max_flagship: BTreeMap<String, (u32, u32, u32)> = BTreeMap::new();
    for (key, _, _) in best.values() {
        if is_flagship_tier(&key.tier_tag) {
            let slot = max_flagship
                .entry(key.family_stem.clone())
                .or_insert((0, 0, 0));
            if key.version > *slot {
                *slot = key.version;
            }
        }
    }

    let mut kept: Vec<String> = best
        .into_values()
        .filter(|(k, _, _)| {
            !(k.tier_tag.is_empty()
                && max_flagship
                    .get(&k.family_stem)
                    .is_some_and(|&v| v > k.version))
        })
        .map(|(_, _, id)| id)
        .collect();
    kept.sort();
    kept.dedup();
    kept
}

/// Prunes superseded model snapshots using structural account namespace isolation (`O(N log N)`).
#[must_use]
pub fn prune_superseded_increments(live_ids: &[String]) -> Vec<String> {
    prune_superseded_increments_with_catalog(live_ids, &[])
}

/// Prunes superseded model snapshots against `public_accounts` and filters to active chat models.
#[must_use]
pub fn prune_healthy_chat_models_with_catalog(
    live_ids: &[String],
    public_accounts: &[&str],
) -> Vec<String> {
    prune_superseded_increments_with_catalog(live_ids, public_accounts)
        .into_iter()
        .filter(|id| is_language_chat_model(id))
        .collect()
}

/// Prunes superseded model snapshots and filters to active language/chat endpoints (`O(N log N)`).
#[must_use]
pub fn prune_healthy_chat_models(live_ids: &[String]) -> Vec<String> {
    prune_healthy_chat_models_with_catalog(live_ids, &[])
}

#[cfg(test)]
mod adapter_tests {
    use super::*;

    #[test]
    fn preserves_custom_account_adapters_alongside_upstream_models() {
        let public = ["catalog-host"];
        assert!(is_custom_account_adapter_with_catalog(
            "accounts/moiric/models/atropos-rust-lora",
            &public
        ));
        assert!(!is_custom_account_adapter_with_catalog(
            "accounts/catalog-host/models/alpha-v4p1-flash-1214",
            &public
        ));
        assert!(!is_custom_account_adapter_with_catalog(
            "local-clotho-4b",
            &public
        ));

        let live = alloc::vec![
            String::from("accounts/catalog-host/models/alpha-v4p1-flash-1017"),
            String::from("accounts/catalog-host/models/alpha-v4p1-flash-1214"),
            String::from("accounts/moiric/models/atropos-rust-lora"),
            String::from("accounts/moiric/models/moiric-zone2-compact"),
        ];
        let kept = prune_superseded_increments_with_catalog(&live, &public);
        assert!(kept.contains(&String::from(
            "accounts/catalog-host/models/alpha-v4p1-flash-1214"
        )));
        assert!(kept.contains(&String::from("accounts/moiric/models/atropos-rust-lora")));
        assert!(kept.contains(&String::from("accounts/moiric/models/moiric-zone2-compact")));
    }
}
