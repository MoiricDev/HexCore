//! Outer runtime model catalog: re-exports dialect, custody, and usable-input token
//! resolution from Layer-4 `hexcore-dialect-pool::catalog` and owns [`PricingSchedule`]
//! lookup defaults.
//!
//! Time complexity: `O(|provider| + |model_id|)` per lookup. Space complexity: `O(|provider| + |model_id|)`.

pub use hexcore_dialect_pool::catalog::{
    PUBLIC_CATALOG_ACCOUNTS, default_usable_input_tokens, default_usable_input_tokens_with_base,
    resolve_custody_and_fidelity, resolve_effective_catalog_model, resolve_model_descriptor,
    resolve_model_descriptor_with_base, resolve_model_dialect, resolve_model_dialect_with_base,
};

use crate::pricing::PricingSchedule;

/// Returns `true` for user-owned custom API adapters outside [`PUBLIC_CATALOG_ACCOUNTS`].
#[must_use]
pub fn is_custom_account_adapter(model_id: &str) -> bool {
    hexcore_app::is_custom_account_adapter_with_catalog(model_id, PUBLIC_CATALOG_ACCOUNTS)
}

/// Prunes superseded model snapshots while preserving custom account adapters outside [`PUBLIC_CATALOG_ACCOUNTS`].
#[must_use]
pub fn prune_superseded_increments(live_ids: &[String]) -> Vec<String> {
    hexcore_app::prune_superseded_increments_with_catalog(live_ids, PUBLIC_CATALOG_ACCOUNTS)
}

/// Prunes superseded model snapshots against [`PUBLIC_CATALOG_ACCOUNTS`] and filters to chat models.
#[must_use]
pub fn prune_healthy_chat_models(live_ids: &[String]) -> Vec<String> {
    hexcore_app::prune_healthy_chat_models_with_catalog(live_ids, PUBLIC_CATALOG_ACCOUNTS)
}

/// Returns the nano-USD pricing schedule for `(model_id, tier)` resolving optional backing
/// `base_model` overrides (or inline `@base=...`) so serverless LoRA adapters inherit exact
/// zero-markup base-model pricing (`O(|model_id|)`).
#[must_use]
pub fn default_pricing_for_model_and_tier_with_base(
    model_id: &str,
    base_model: Option<&str>,
    tier: hexcore_ports::provider::ServiceTier,
) -> PricingSchedule {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    default_pricing_for_model_and_tier(effective, tier)
}

/// Returns the default nano-USD pricing schedule resolving optional backing `base_model`
/// overrides (or inline `@base=...`) (`O(|model_id|)`).
#[must_use]
pub fn default_pricing_for_model_with_base(
    model_id: &str,
    base_model: Option<&str>,
) -> PricingSchedule {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    default_pricing_for_model(effective)
}

/// Returns the nano-USD token pricing schedule for `(model_id, tier)` (`O(|model_id|)`).
///
/// Honors Fireworks Serverless mode pricing for DeepSeek V4.1 Flash 1214:
/// - `Standard`: `150 / 3 / 600` nUSD/tok (`$0.15 / $0.003 / $0.60` per 1M)
/// - `Priority`: `188 / 4 / 750` nUSD/tok (`$0.1875 / $0.00375 / $0.75` per 1M)
/// - `Flex`: `75 / 0 / 600` nUSD/tok (`$0.075 / $0.00 / $0.60` per 1M — `$0.00` cached reads)
/// - `Spot`: `75 / 2 / 300` nUSD/tok (`$0.075 / $0.0015 / $0.30` per 1M)
/// - `FlexSpot`: `38 / 0 / 300` nUSD/tok (`$0.0375 / $0.00 / $0.30` per 1M)
/// - `Ultrafast`: `375 / 8 / 1_500` nUSD/tok (`$0.375 / $0.0075 / $1.50` per 1M)
#[must_use]
pub fn default_pricing_for_model_and_tier(
    model_id: &str,
    tier: hexcore_ports::provider::ServiceTier,
) -> PricingSchedule {
    use hexcore_ports::provider::ServiceTier;
    let lower = model_id.to_ascii_lowercase();
    let is_1214 = lower.contains("deepseek-v4p1-flash-1214")
        || lower.contains("deepseek-v4.1-flash-1214")
        || lower.contains("deepseek-v4-1-flash-1214");
    if is_1214 {
        let model_has_flex = lower.contains("flex");
        let model_has_spot = lower.contains("spot");
        let model_has_ultrafast = lower.contains("ultrafast");
        return match tier {
            ServiceTier::FlexSpot => PricingSchedule {
                input_nusd_per_token: 38,
                cached_input_nusd_per_token: 0,
                output_nusd_per_token: 300,
                is_known: true,
            },
            ServiceTier::Spot if model_has_flex => PricingSchedule {
                input_nusd_per_token: 38,
                cached_input_nusd_per_token: 0,
                output_nusd_per_token: 300,
                is_known: true,
            },
            ServiceTier::Flex => PricingSchedule {
                input_nusd_per_token: 75,
                cached_input_nusd_per_token: 0,
                output_nusd_per_token: 600,
                is_known: true,
            },
            ServiceTier::Spot => PricingSchedule {
                input_nusd_per_token: 75,
                cached_input_nusd_per_token: 2,
                output_nusd_per_token: 300,
                is_known: true,
            },
            ServiceTier::Priority => PricingSchedule {
                input_nusd_per_token: 188,
                cached_input_nusd_per_token: 4,
                output_nusd_per_token: 750,
                is_known: true,
            },
            ServiceTier::Ultrafast => PricingSchedule {
                input_nusd_per_token: 375,
                cached_input_nusd_per_token: 8,
                output_nusd_per_token: 1_500,
                is_known: true,
            },
            ServiceTier::Standard if model_has_flex && model_has_spot => PricingSchedule {
                input_nusd_per_token: 38,
                cached_input_nusd_per_token: 0,
                output_nusd_per_token: 300,
                is_known: true,
            },
            ServiceTier::Standard if model_has_flex => PricingSchedule {
                input_nusd_per_token: 75,
                cached_input_nusd_per_token: 0,
                output_nusd_per_token: 600,
                is_known: true,
            },
            ServiceTier::Standard if model_has_spot => PricingSchedule {
                input_nusd_per_token: 75,
                cached_input_nusd_per_token: 2,
                output_nusd_per_token: 300,
                is_known: true,
            },
            ServiceTier::Standard if model_has_ultrafast => PricingSchedule {
                input_nusd_per_token: 375,
                cached_input_nusd_per_token: 8,
                output_nusd_per_token: 1_500,
                is_known: true,
            },
            ServiceTier::Standard => PricingSchedule {
                input_nusd_per_token: 150,
                cached_input_nusd_per_token: 3,
                output_nusd_per_token: 600,
                is_known: true,
            },
        };
    }
    let base = default_pricing_for_model(model_id);
    match tier {
        ServiceTier::Spot | ServiceTier::Flex | ServiceTier::FlexSpot
            if !lower.contains("flex") && !lower.contains("spot") =>
        {
            PricingSchedule {
                input_nusd_per_token: base.input_nusd_per_token / 2,
                cached_input_nusd_per_token: base.cached_input_nusd_per_token / 2,
                output_nusd_per_token: base.output_nusd_per_token / 2,
                is_known: base.is_known,
            }
        }
        _ => base,
    }
}

/// Returns the default nano-USD token pricing schedule for known serverless SKUs,
/// defaulting to [`PricingSchedule::zero`] for unknown or local models (`O(|model_id|)`).
#[must_use]
pub fn default_pricing_for_model(model_id: &str) -> PricingSchedule {
    let lower = model_id.to_ascii_lowercase();
    if lower.contains("drex") {
        PricingSchedule::known(35, 7, 0)
    } else if lower.contains("glm-5p4") && lower.contains("flex") {
        PricingSchedule::known(700, 130, 2_200)
    } else if lower.contains("glm-5p4") {
        PricingSchedule::known(1_400, 260, 4_400)
    } else if lower.contains("nemotron-lightning-3p5") {
        PricingSchedule::known(50, 10, 200)
    } else if lower.contains("nemotron-3-ultra") {
        PricingSchedule::known(600, 120, 2_400)
    } else if lower.contains("glm-5p3-flash") && lower.contains("flex") {
        PricingSchedule::known(75, 15, 250)
    } else if lower.contains("glm-5p3-flash") {
        PricingSchedule::known(150, 30, 500)
    } else if lower.contains("glm-5p3") && lower.contains("flex") {
        PricingSchedule::known(700, 130, 2_200)
    } else if lower.contains("glm-5p3") {
        PricingSchedule::known(1_400, 260, 4_400)
    } else if lower.contains("minimax-m4") && lower.contains("flex") {
        PricingSchedule::known(800, 50, 3_100)
    } else if lower.contains("minimax-m4") {
        PricingSchedule::known(1_600, 100, 6_200)
    } else if is_1214_slug(&lower) && lower.contains("spot") && lower.contains("flex") {
        PricingSchedule::known(38, 0, 300)
    } else if is_1214_slug(&lower) && lower.contains("flex") {
        PricingSchedule::known(75, 0, 600)
    } else if is_1214_slug(&lower) && lower.contains("spot") {
        PricingSchedule::known(75, 2, 300)
    } else if is_1214_slug(&lower) && lower.contains("ultrafast") {
        PricingSchedule::known(375, 8, 1_500)
    } else if is_1214_slug(&lower)
        || (lower.contains("deepseek-v4p1-flash") && lower.contains("flex"))
    {
        PricingSchedule::known(150, 3, 600)
    } else if lower.contains("deepseek-v4p1-flash") {
        PricingSchedule::known(300, 6, 1_200)
    } else {
        PricingSchedule::zero()
    }
}
fn is_1214_slug(l: &str) -> bool {
    l.contains("deepseek-v4p1-flash-1214")
        || l.contains("deepseek-v4.1-flash-1214")
        || l.contains("deepseek-v4-1-flash-1214")
}

#[cfg(test)]
mod tests {
    use hexcore_kernel::context::{
        CapabilityMask, ReasoningWireMode, ServingCustody, WeightFidelity,
    };

    use super::*;

    #[test]
    fn resolves_dialects_windows_and_pricing_in_runtime_catalog() {
        let nem = resolve_model_dialect(
            "https://api.fireworks.ai/inference/v1",
            "accounts/fireworks/models/nemotron-lightning-3p5-30b-a3b",
        );
        assert_eq!(nem.family_id, "nemotron");
        assert_eq!(nem.custody, ServingCustody::ManagedOpenWeights);
        assert_eq!(nem.fidelity, WeightFidelity::CompressedOrDistilled);
        assert!(!nem.honors_tool_choice_none);

        let ds =
            resolve_model_dialect("fireworks", "accounts/fireworks/models/deepseek-v4p1-flash");
        assert_eq!(ds.family_id, "deepseek");
        assert_eq!(
            default_usable_input_tokens("accounts/fireworks/models/deepseek-v4p1-flash"),
            983_040
        );
        assert_eq!(
            default_pricing_for_model("accounts/fireworks/models/deepseek-v4p1-flash")
                .cached_input_nusd_per_token,
            6
        );
        assert_eq!(
            default_pricing_for_model("accounts/fireworks/routers/deepseek-v4p1-flash-1017-flex")
                .input_nusd_per_token,
            150
        );
        assert_eq!(
            default_usable_input_tokens("accounts/fireworks/models/gpt-oss-120b"),
            114_688
        );
        assert_eq!(
            resolve_model_descriptor("local", "BAAI/bge-large-en-v1.5").capabilities,
            CapabilityMask::EMBEDDING
        );
    }

    #[test]
    fn resolves_direct_link_lan_qwen3_instruct_as_pinned_non_thinking() {
        let dialect =
            resolve_model_dialect("http://10.77.0.2:8080/v1", "qwen3-4b-instruct-2507-q4k");
        assert_eq!(dialect.family_id, "qwen3");
        assert_eq!(
            dialect.custody,
            ServingCustody::PinnedEngine {
                non_folding_template: false
            }
        );
        assert_eq!(dialect.reasoning_wire_mode, ReasoningWireMode::None);
        assert!(!dialect.user_msg_folds_prior_reasoning);
        assert!(dialect.honors_tool_choice_none);

        let barb = resolve_model_dialect("g15-01", "barb-qwen3-4b");
        assert_eq!(
            barb.custody,
            ServingCustody::PinnedEngine {
                non_folding_template: false
            }
        );
        assert_eq!(barb.reasoning_wire_mode, ReasoningWireMode::None);
        assert!(!barb.user_msg_folds_prior_reasoning);

        let thinking =
            resolve_model_dialect("http://[fd4e:6f6d:6f73:1::5]:8080/v1", "Qwen/Qwen3-32B-AWQ");
        assert_eq!(
            thinking.custody,
            ServingCustody::PinnedEngine {
                non_folding_template: false
            }
        );
        assert_eq!(
            thinking.reasoning_wire_mode,
            ReasoningWireMode::SeparateField("reasoning")
        );
        assert!(thinking.user_msg_folds_prior_reasoning);
    }

    #[test]
    fn resolves_fireworks_smi_lora_pricing_dialect_custody_and_context_from_base_model() {
        use hexcore_kernel::context::ReasoningEffortCodec;
        use hexcore_ports::provider::ServiceTier;

        let adapter = "accounts/moiric/models/atropos-rust-lora";
        let base = "accounts/fireworks/models/deepseek-v4p1-flash-1214";

        let price = default_pricing_for_model_and_tier_with_base(
            adapter,
            Some(base),
            ServiceTier::FlexSpot,
        );
        assert!(price.is_known);
        assert_eq!(price.input_nusd_per_token, 38);
        assert_eq!(price.cached_input_nusd_per_token, 0);
        assert_eq!(price.output_nusd_per_token, 300);

        let dialect = resolve_model_dialect_with_base("fireworks", adapter, Some(base));
        assert_eq!(dialect.family_id, "deepseek");
        assert_eq!(dialect.custody, ServingCustody::ManagedOpenWeights);
        assert_eq!(
            dialect.execution.effort_codec,
            ReasoningEffortCodec::ContinuousScale100
        );
        assert_eq!(
            default_usable_input_tokens_with_base(adapter, Some(base)),
            983_040
        );

        let inline = "accounts/moiric/models/atropos-rust-lora@base=accounts/fireworks/models/deepseek-v4p1-flash-1214";
        let inline_price =
            default_pricing_for_model_and_tier_with_base(inline, None, ServiceTier::FlexSpot);
        assert!(inline_price.is_known);
        assert_eq!(inline_price.input_nusd_per_token, 38);
        assert_eq!(inline_price.output_nusd_per_token, 300);
        assert_eq!(resolve_effective_catalog_model(inline, None), base);
    }
}
