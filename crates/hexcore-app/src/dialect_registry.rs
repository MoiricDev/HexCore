//! Pure `#![no_std]` model-agnostic [`DialectRegistry`] dispatching to registered
//! outer [`ModelDialectAdapterPort`] implementations.
//!
//! Outer dialect adapters (`adapters/dialect-*`) register at the composition root
//! (`hexcore-cli`), keeping `hexcore-kernel`, `hexcore-ports`, `hexcore-app`, and
//! `hexcore-runtime` completely free of vendor-specific crates.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use hexcore_kernel::context::ModelDialect;
use hexcore_ports::dialect::ModelDialectAdapterPort;

use crate::catalog::{
    default_usable_input_tokens, resolve_custody_and_fidelity, resolve_model_dialect,
};

/// Dynamic application-layer registry dispatching to outer [`ModelDialectAdapterPort`] implementations.
#[derive(Default)]
pub struct DialectRegistry {
    adapters: Vec<Box<dyn ModelDialectAdapterPort>>,
}

impl DialectRegistry {
    /// Creates an empty registry (`O(1)` time & aux space).
    #[must_use]
    pub fn new() -> Self {
        Self {
            adapters: Vec::new(),
        }
    }

    /// Registers an outer dialect adapter (`O(1)` amortized).
    pub fn register(&mut self, adapter: Box<dyn ModelDialectAdapterPort>) {
        self.adapters.push(adapter);
    }

    /// Returns the number of registered outer adapters (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Returns `true` when no outer adapters are registered (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Returns all registered adapters in registration order (`O(1)`).
    #[must_use]
    pub fn adapters(&self) -> &[Box<dyn ModelDialectAdapterPort>] {
        &self.adapters
    }

    /// Returns the canonical family IDs of all registered outer adapters (`O(A)`).
    #[must_use]
    pub fn family_ids(&self) -> Vec<&'static str> {
        self.adapters.iter().map(|a| a.family_id()).collect()
    }

    /// Finds the first registered outer adapter matching `model_id` (`O(A * |model_id|)`).
    #[must_use]
    pub fn find_for_model(&self, model_id: &str) -> Option<&dyn ModelDialectAdapterPort> {
        self.adapters
            .iter()
            .find(|a| a.matches_model(model_id))
            .map(Box::as_ref)
    }

    /// Finds a registered outer adapter by exact ASCII case-insensitive `family_id` (`O(A)`).
    #[must_use]
    pub fn find_by_family(&self, family_id: &str) -> Option<&dyn ModelDialectAdapterPort> {
        self.adapters
            .iter()
            .find(|a| a.family_id().eq_ignore_ascii_case(family_id))
            .map(Box::as_ref)
    }

    /// Resolves a [`ModelDialect`] via registered outer adapters first, falling back to `catalog` (`O(A * |model_id|)`).
    #[must_use]
    pub fn resolve_dialect(&self, provider: &str, model_id: &str) -> ModelDialect {
        if let Some(adapter) = self.find_for_model(model_id) {
            let (custody, fidelity) = resolve_custody_and_fidelity(provider, model_id);
            return adapter.resolve_dialect(custody, fidelity, model_id);
        }
        resolve_model_dialect(provider, model_id)
    }

    /// Resolves usable input token budget via registered outer adapters first (`O(A * |model_id|)`).
    #[must_use]
    pub fn usable_input_tokens(&self, model_id: &str) -> u64 {
        if let Some(adapter) = self.find_for_model(model_id) {
            return adapter.usable_input_tokens(model_id);
        }
        default_usable_input_tokens(model_id)
    }

    /// Extracts canonical JSON tool arguments using the registered adapter for `model_id` (`O(A + B)`).
    #[must_use]
    pub fn extract_tool_args(
        &self,
        model_id: &str,
        visible: &str,
        req_slot: &str,
    ) -> Option<String> {
        let adapter = self.find_for_model(model_id)?;
        let calls = adapter.parse_tool_calls(visible).ok()?;
        let mut first_valid: Option<String> = None;
        for call in &calls {
            let encoded = call.canonical_args_json();
            if call.raw_args.contains_key(req_slot) {
                return Some(encoded);
            }
            if first_valid.is_none() {
                first_valid = Some(encoded);
            }
        }
        first_valid
    }
}
