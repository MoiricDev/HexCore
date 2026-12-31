//! Pure `#![no_std]` vendor-agnostic structural dialect fallback for Layer-3 `hexcore-app`
//! (`O(|provider| + |model_id|)`).
//!
//! Vendor- and checkpoint-specific dialect bindings live in outer Layer-4 `adapters/dialect-*`
//! crates registered through [`crate::DialectRegistry`].

use hexcore_kernel::context::{
    CapabilityMask, ModelDescriptor, ModelDialect, ServingCustody, WeightFidelity,
};

fn has_any(haystack: &str, csv: &str) -> bool {
    csv.split(',').any(|pat| haystack.contains(pat))
}

/// Resolves structural serving custody and weight fidelity without vendor names (`O(B)`).
#[must_use]
pub fn resolve_custody_and_fidelity(
    provider: &str,
    model_id: &str,
) -> (ServingCustody, WeightFidelity) {
    let prov = provider.to_ascii_lowercase();
    let lower = model_id.to_ascii_lowercase();

    let is_local_engine = has_any(
        &prov,
        "local,acumen,127.0.0.1,localhost,[::1],vllm,ollama,llama.cpp,mistral.rs,mistralrs,10.77.,://10.,://192.168.,.nomos.internal,.mesh.mosoti.dev,[fc,[fd,g15",
    );
    let custody = if is_local_engine {
        ServingCustody::PinnedEngine {
            non_folding_template: false,
        }
    } else {
        ServingCustody::ManagedOpenWeights
    };

    let is_compressed = has_any(
        &lower,
        "lightning,fp4,fp8,int4,int8,gguf,uqff,q4_,q8_,distill,-mini,-flash,-turbo",
    );
    let fidelity = if is_compressed {
        WeightFidelity::CompressedOrDistilled
    } else if is_local_engine {
        WeightFidelity::ReferencePrecision
    } else {
        WeightFidelity::UndisclosedVendorStack
    };

    (custody, fidelity)
}

/// Resolves the structural generic [`ModelDialect`] fallback for unregistered models (`O(B)`).
#[must_use]
pub fn resolve_model_dialect(provider: &str, model_id: &str) -> ModelDialect {
    let (custody, fidelity) = resolve_custody_and_fidelity(provider, model_id);
    let mut fallback = ModelDialect::generic();
    fallback.custody = custody;
    fallback.fidelity = fidelity;
    fallback
}

/// Resolves the effective base model identifier for catalog lookup (`O(|model_id|)`).
///
/// Precedence:
/// 1. Explicit non-empty `base_model_override`.
/// 2. Inline `@base=<base_id>` suffix on `model_id`.
/// 3. `model_id` itself.
#[must_use]
pub fn resolve_effective_catalog_model<'a>(
    model_id: &'a str,
    base_model_override: Option<&'a str>,
) -> &'a str {
    if let Some(ov) = base_model_override.map(str::trim).filter(|s| !s.is_empty()) {
        return ov;
    }
    if let Some((_, tail)) = model_id.rsplit_once("@base=") {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    model_id
}

/// Resolves a [`ModelDialect`] using an optional backing `base_model`.
#[must_use]
pub fn resolve_model_dialect_with_base(
    provider: &str,
    model_id: &str,
    base_model: Option<&str>,
) -> ModelDialect {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    resolve_model_dialect(provider, effective)
}

/// Resolves a [`ModelDescriptor`] using an optional backing `base_model`.
#[must_use]
pub fn resolve_model_descriptor_with_base(
    provider: &str,
    model_id: &str,
    base_model: Option<&str>,
) -> ModelDescriptor {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    resolve_model_descriptor(provider, effective)
}

/// Resolves usable input tokens using an optional backing `base_model`.
#[must_use]
pub fn default_usable_input_tokens_with_base(model_id: &str, base_model: Option<&str>) -> u64 {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    default_usable_input_tokens(effective)
}

/// Resolves a generic [`ModelDescriptor`] from provider context and model identifier (`O(B)`).
#[must_use]
pub fn resolve_model_descriptor(provider: &str, model_id: &str) -> ModelDescriptor {
    let dialect = resolve_model_dialect(provider, model_id);
    let lower = model_id.to_ascii_lowercase();
    let capabilities =
        if lower.contains("embed") || lower.contains("bge") || lower.contains("nomic-embed") {
            CapabilityMask::EMBEDDING
        } else {
            CapabilityMask::ALL_LANGUAGE
        };
    ModelDescriptor {
        custody: dialect.custody,
        fidelity: dialect.fidelity,
        capabilities,
        supports_logit_tool_subset: false,
        dialect,
    }
}

/// Conservative structural fallback usable-input token budget (`229_376` tokens, `O(1)`).
#[must_use]
pub fn default_usable_input_tokens(_model_id: &str) -> u64 {
    229_376
}
