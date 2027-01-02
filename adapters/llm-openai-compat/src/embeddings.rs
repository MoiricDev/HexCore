//! Caller-slab `POST /embeddings` implementation for [`OpenAiCompatAdapter`].
//!
//! Performs a strict validation pass before writing directly by `data[i].index` into caller
//! `&mut [f32]`, guaranteeing atomic error behavior and zero intermediate `Vec<Vec<f32>>`.
//!
//! Time complexity: `O(B_req + B_resp + N * D)` across `N` inputs of dimension `D`.
//! Space complexity: `O(B_req + B_resp + N)` auxiliary memory beyond caller `&mut [f32]`.
//! Driving Complexity Lower: streaming JSON number decoding directly from the socket would lower
//! auxiliary RAM from `O(B_resp)` to `O(N)`.

use hexcore_ports::egress_policy::EgressTrafficClass;
use hexcore_ports::json::{Json, push_json_escaped};
use hexcore_ports::model::{
    CapabilityMask, DispatchTiming, EmbeddingPort, ModelPortError, StochasticReceipt,
    TokenBreakdown,
};

use crate::OpenAiCompatAdapter;

const MAX_EMBED_BODY_BYTES: u64 = 16 * 1024 * 1024;

impl OpenAiCompatAdapter {
    /// Configures explicit `(model, dims)` and sets `CapabilityMask::EMBEDDING`.
    #[must_use]
    pub fn with_embedding_config(mut self, model: impl Into<String>, dims: usize) -> Self {
        let m = model.into();
        let trimmed = m.trim();
        if !trimmed.is_empty() && dims > 0 {
            self.embedding = Some((trimmed.to_owned(), dims));
            self.descriptor.capabilities = self
                .descriptor
                .capabilities
                .union(CapabilityMask::EMBEDDING);
        }
        self
    }

    /// Configures optional `(embedding_model, embedding_dimensions)` from validated `config.toml`.
    #[must_use]
    pub fn with_optional_embedding(self, model: Option<&str>, dims: Option<u32>) -> Self {
        match (model, dims) {
            (Some(m), Some(d)) => self.with_embedding_config(m, d as usize),
            _ => self,
        }
    }
}

fn json_to_finite_f32(val: &Json) -> Option<f32> {
    let f = match val {
        Json::Float(n) => *n as f32,
        Json::Uint(n) => *n as f32,
        Json::Int(n) => *n as f32,
        _ => return None,
    };
    f.is_finite().then_some(f)
}

fn build_embeddings_payload(model: &str, inputs: &[&str], dims: usize) -> String {
    let cap = inputs
        .iter()
        .fold(64usize.saturating_add(model.len()), |acc, s| {
            acc.saturating_add(s.len().saturating_add(3))
        });
    let mut out = String::with_capacity(cap);
    out.push_str("{\"model\":");
    push_json_escaped(&mut out, model);
    out.push_str(",\"input\":[");
    for (i, text) in inputs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, text);
    }
    out.push_str("],\"dimensions\":");
    out.push_str(&dims.to_string());
    out.push('}');
    out
}

fn bad_frame(msg: impl Into<String>) -> ModelPortError {
    ModelPortError::MalformedProtocolFrame(msg.into())
}

fn validate_embedding_item<'a>(
    item: &'a Json,
    count: usize,
    dims: usize,
    seen: &mut [bool],
) -> Result<(usize, &'a [Json]), ModelPortError> {
    let raw_idx = item
        .field("index")
        .and_then(Json::as_u64)
        .ok_or_else(|| bad_frame("/embeddings missing strict integer `index`"))?;
    let idx = usize::try_from(raw_idx).map_err(|_| bad_frame("/embeddings index overflow"))?;
    if idx >= count || seen[idx] {
        return Err(bad_frame(format!(
            "/embeddings invalid/duplicate index {idx}"
        )));
    }
    seen[idx] = true;
    let vec_arr = item
        .field("embedding")
        .and_then(Json::as_array)
        .ok_or_else(|| bad_frame("/embeddings missing `embedding` array"))?;
    if vec_arr.len() != dims {
        return Err(bad_frame(format!(
            "/embeddings dim {} != {dims}",
            vec_arr.len()
        )));
    }
    if vec_arr.iter().any(|e| json_to_finite_f32(e).is_none()) {
        return Err(bad_frame(format!(
            "/embeddings non-finite element at index {idx}"
        )));
    }
    Ok((idx, vec_arr))
}

impl EmbeddingPort for OpenAiCompatAdapter {
    type Err = ModelPortError;

    fn dimensions(&self) -> usize {
        self.embedding.as_ref().map_or(0, |(_, d)| *d)
    }

    fn embed(
        &mut self,
        inputs: &[&str],
        out_slab: &mut [f32],
    ) -> Result<StochasticReceipt<usize>, Self::Err> {
        let Some((model, dims)) = self.embedding.as_ref() else {
            return Err(ModelPortError::UnsupportedCapability("embedding"));
        };
        let dims = *dims;
        let expected =
            inputs
                .len()
                .checked_mul(dims)
                .ok_or(ModelPortError::EmbeddingSlabLengthMismatch {
                    expected: usize::MAX,
                    provided: out_slab.len(),
                })?;
        if out_slab.len() != expected {
            return Err(ModelPortError::EmbeddingSlabLengthMismatch {
                expected,
                provided: out_slab.len(),
            });
        }
        let fp = format!("{model}@{}", self.config.base_url).into_boxed_str();
        if inputs.is_empty() {
            return Ok(StochasticReceipt {
                output: dims,
                usage: TokenBreakdown::default(),
                timing: DispatchTiming::default(),
                cache_hit_bytes: 0,
                model_fingerprint: fp,
            });
        }
        crate::validate_endpoint_parts(&self.config.base_url, self.config.api_key.is_some())?;
        let base = self.config.base_url.trim().trim_end_matches('/');
        let endpoint = format!(
            "{}/embeddings",
            base.strip_suffix("/chat/completions").unwrap_or(base)
        );
        let payload = build_embeddings_payload(model, inputs, dims);
        let (resp, t0, retries) = self.send_http_with_retry_for_class(
            EgressTrafficClass::BulkAndCompaction,
            &endpoint,
            "application/json",
            1,
            None,
            |_| payload.clone(),
        )?;
        let ttft_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let body = resp
            .into_body()
            .with_config()
            .limit(MAX_EMBED_BODY_BYTES)
            .read_to_string()
            .map_err(|e| bad_frame(format!("/embeddings read error: {e}")))?;
        let stream_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let root = Json::parse(&body).map_err(|e| bad_frame(format!("/embeddings JSON: {e}")))?;
        let data = root
            .field("data")
            .and_then(Json::as_array)
            .ok_or_else(|| bad_frame("/embeddings missing `data` array"))?;
        if data.len() != inputs.len() {
            return Err(bad_frame("/embeddings `data` length mismatch"));
        }
        // Pass 1 validates every item read-only so errors leave `out_slab` untouched.
        let mut seen = vec![false; inputs.len()];
        let mut checked = Vec::with_capacity(inputs.len());
        for item in data {
            checked.push(validate_embedding_item(
                item,
                inputs.len(),
                dims,
                &mut seen,
            )?);
        }
        if !seen.iter().all(|&s| s) {
            return Err(bad_frame("/embeddings missing input index"));
        }
        // Pass 2 copies directly into caller `&mut [f32]` with zero `Vec<Vec<f32>>`.
        for (idx, vec_arr) in checked {
            let base_off = idx * dims;
            for (slot, elem) in out_slab[base_off..base_off + dims].iter_mut().zip(vec_arr) {
                if let Some(v) = json_to_finite_f32(elem) {
                    *slot = v;
                }
            }
        }
        let billed = root
            .field("usage")
            .and_then(|u| u.field("prompt_tokens"))
            .and_then(Json::as_u64);
        let usage = billed.map_or_else(TokenBreakdown::default, |n| {
            TokenBreakdown::from_provider_usage(n, 0, 0, 0)
        });
        Ok(StochasticReceipt {
            output: dims,
            usage,
            timing: DispatchTiming {
                ttft_ns,
                stream_ns,
                sse_frames: 1,
                capacity_retries: retries,
            },
            cache_hit_bytes: 0,
            model_fingerprint: fp,
        })
    }
}
