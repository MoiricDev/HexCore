//! Outer runtime model catalog: re-exports pure dialect and usable-input token
//! resolution from Layer-3 `hexcore-app::catalog` and owns [`PricingSchedule`]
//! lookup defaults.
//!
//! Time complexity: `O(|provider| + |model_id|)` per lookup. Space complexity: `O(|provider| + |model_id|)`.

pub use hexcore_app::catalog::{
    default_usable_input_tokens, resolve_custody_and_fidelity, resolve_model_descriptor,
    resolve_model_dialect,
};

use crate::pricing::PricingSchedule;

/// Returns the default nano-USD token pricing schedule for known serverless SKUs,
/// defaulting to [`PricingSchedule::zero`] for unknown or local models (`O(|model_id|)`).
#[must_use]
pub fn default_pricing_for_model(model_id: &str) -> PricingSchedule {
    let lower = model_id.to_ascii_lowercase();
    if lower.contains("nemotron-lightning-3p5") {
        PricingSchedule {
            input_nusd_per_token: 50,
            cached_input_nusd_per_token: 10,
            output_nusd_per_token: 200,
        }
    } else if lower.contains("nemotron-3-ultra") {
        PricingSchedule {
            input_nusd_per_token: 600,
            cached_input_nusd_per_token: 120,
            output_nusd_per_token: 2_400,
        }
    } else if lower.contains("glm-5p3-flash") && lower.contains("flex") {
        PricingSchedule {
            input_nusd_per_token: 75,
            cached_input_nusd_per_token: 15,
            output_nusd_per_token: 250,
        }
    } else if lower.contains("glm-5p3-flash") {
        PricingSchedule {
            input_nusd_per_token: 150,
            cached_input_nusd_per_token: 30,
            output_nusd_per_token: 500,
        }
    } else if lower.contains("deepseek-v4p1-flash") && lower.contains("flex") {
        PricingSchedule {
            input_nusd_per_token: 150,
            cached_input_nusd_per_token: 3,
            output_nusd_per_token: 600,
        }
    } else if lower.contains("deepseek-v4p1-flash") {
        PricingSchedule {
            input_nusd_per_token: 300,
            cached_input_nusd_per_token: 6,
            output_nusd_per_token: 1_200,
        }
    } else {
        PricingSchedule::zero()
    }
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

        let thinking = resolve_model_dialect("http://100.64.0.5:8080/v1", "Qwen/Qwen3-32B-AWQ");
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
}
