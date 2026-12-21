//! Pure `#![no_std]` System Profile identifiers and latest-increment lineage resolver.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Capability-defined system routing profile exposed over UDS and Milieu surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SystemProfileId {
    #[default]
    Runner,
    Tandem,
    Arbiter,
}

impl SystemProfileId {
    /// Canonical wire slug carried in `model_id` over `hexcore-protocol` v1.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Tandem => "tandem",
            Self::Arbiter => "arbiter",
        }
    }

    /// Plain-language display label for UI surfaces (never exposes raw vendor SKUs).
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Runner => "Runner · Fast Sticky Execution",
            Self::Tandem => "Tandem · Pooled Runner + Synthesis",
            Self::Arbiter => "Arbiter · Cross-Family Verification",
        }
    }

    /// Strictly parses a canonical system profile slug (rejects raw vendor model IDs).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.eq_ignore_ascii_case("runner") {
            Some(Self::Runner)
        } else if t.eq_ignore_ascii_case("tandem") {
            Some(Self::Tandem)
        } else if t.eq_ignore_ascii_case("arbiter") {
            Some(Self::Arbiter)
        } else {
            None
        }
    }

    /// Normalizes a stored session label, migrating legacy raw vendor IDs to `Runner`.
    #[must_use]
    pub fn normalize_requested_profile_or_legacy(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(Self::Runner)
    }
}

/// Specialist execution lane resolved against live provider catalogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpecialistRole {
    Runner,
    Synthesis,
    Arbiter,
    TieBreaker,
}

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
    let t = raw.trim();
    let after_acct = t
        .strip_prefix("accounts/")
        .and_then(|r| r.split_once('/').map(|(_, rest)| rest))
        .unwrap_or(t);
    let body = after_acct
        .strip_prefix("models/")
        .or_else(|| after_acct.strip_prefix("routers/"))
        .or_else(|| after_acct.strip_prefix("fireworks/"))
        .unwrap_or(after_acct);
    body.strip_prefix("spot-")
        .or_else(|| body.strip_prefix("flex-"))
        .unwrap_or(body)
}

fn is_router_alias(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.contains("/routers/") || ROUTING_SUFFIXES.iter().any(|suf| lower.ends_with(suf))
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

fn parse_dotted_or_p_version(raw: &str) -> Option<(u32, u32, u32)> {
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

fn parse_token_version(tok: &str) -> Option<(Option<&str>, (u32, u32, u32))> {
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

fn is_language_chat_model(model_id: &str) -> bool {
    let l = model_id.to_ascii_lowercase();
    ![
        "embed",
        "bge-",
        "whisper",
        "flux",
        "rerank",
        "tts",
        "health-probe",
        "vision-only",
    ]
    .iter()
    .any(|needle| l.contains(needle))
}

/// Prunes superseded model snapshots and router duplicates, keeping only latest increments.
#[must_use]
pub fn prune_superseded_increments(live_ids: &[String]) -> Vec<String> {
    let mut best: BTreeMap<(String, String), (ModelLineageKey, bool, String)> = BTreeMap::new();
    for raw in live_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = parse_model_increment(trimmed);
        let canonical = !is_router_alias(trimmed);
        let bucket = (key.family_stem.clone(), key.tier_tag.clone());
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

fn best_match(
    entries: &[(ModelLineageKey, String)],
    pred: impl Fn(&ModelLineageKey, &str) -> bool,
) -> Option<String> {
    entries
        .iter()
        .filter(|(k, id)| pred(k, id))
        .max_by(|(a, _), (b, _)| (a.version, a.snapshot_date).cmp(&(b.version, b.snapshot_date)))
        .map(|(_, id)| id.clone())
}

fn best_flagship(entries: &[(ModelLineageKey, String)], stems: &[&str]) -> Option<String> {
    for stem in stems {
        if let Some(hit) = best_match(entries, |k, _| {
            k.family_stem.starts_with(stem) && is_flagship_tier(&k.tier_tag)
        }) {
            return Some(hit);
        }
    }
    None
}

/// Resolves the latest healthy model identifier for `role` on `provider`.
#[must_use]
pub fn resolve_latest_for_role(
    live_ids: &[String],
    role: SpecialistRole,
    _provider: &str,
) -> Option<String> {
    let pruned: Vec<(ModelLineageKey, String)> = prune_superseded_increments(live_ids)
        .into_iter()
        .filter(|id| is_language_chat_model(id))
        .map(|id| (parse_model_increment(&id), id))
        .collect();
    let runner = best_match(&pruned, |k, _| {
        k.family_stem == "deepseek" && k.tier_tag == "flash"
    })
    .or_else(|| {
        best_match(&pruned, |k, _| {
            k.family_stem == "deepseek" && !k.tier_tag.contains("r1")
        })
    })
    .or_else(|| {
        best_match(&pruned, |k, _| {
            k.family_stem.starts_with("qwen") && k.tier_tag.contains("coder")
        })
    })
    .or_else(|| pruned.first().map(|(_, id)| id.clone()));
    let r_stem = runner
        .as_deref()
        .map(|id| parse_model_increment(id).family_stem);
    match role {
        SpecialistRole::Runner => runner,
        SpecialistRole::Synthesis => best_match(&pruned, |k, _| {
            k.family_stem == "glm" && k.tier_tag == "flash"
        })
        .or_else(|| {
            best_match(&pruned, |k, _| {
                k.family_stem.starts_with("kimi") && k.tier_tag.contains("flash")
            })
        })
        .or_else(|| {
            best_match(&pruned, |k, id| {
                runner.as_deref() != Some(id)
                    && r_stem.as_deref() != Some(k.family_stem.as_str())
                    && ["flash", "mini", "fast"]
                        .iter()
                        .any(|t| k.tier_tag.contains(t))
            })
        }),
        SpecialistRole::Arbiter => best_flagship(&pruned, &["glm", "kimi", "minimax"]),
        SpecialistRole::TieBreaker => best_flagship(&pruned, &["minimax", "kimi"]),
    }
}
