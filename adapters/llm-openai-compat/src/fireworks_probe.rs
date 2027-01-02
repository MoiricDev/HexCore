//! Bounded probe adapter for `UNVERIFIED_CONTRACT` Fireworks endpoints and edge features.
//!
//! - `UNVERIFIED_CONTRACT(FW-RESPONSES-01)`: `POST <base_url>/responses`
//! - `UNVERIFIED_CONTRACT(FW-DEPLOYMENT-02)`: `GET <base_url>/models/<id>`
//! - `UNVERIFIED_CONTRACT(UC-FW-05)`: `Alt-Svc: h3` advertisement & `Content-Encoding: gzip` POST
//!
//! Time complexity: `O(B_req + B_resp + K)` where `B_resp <= 64 KiB` and `K <= 64`.
//! Space complexity: `O(B_req + B_resp + K)` capped at `MAX_GZIP_PROBE_BYTES` / `MAX_PROBE_BODY_BYTES`.
//! Driving Complexity Lower: caching verified findings per `(endpoint, model)` epoch amortizes
//! live round-trips to `O(1)`.

use hexcore_ports::egress_policy::EgressTrafficClass;
use hexcore_ports::inference_probe::{
    AltSvcCapability, GzipAcceptDisposition, InferenceProbePort, ProbeFinding, UnverifiedContractId,
};
use hexcore_ports::json::{Json, push_json_escaped};
use hexcore_ports::model::ModelPortError;

use crate::OpenAiCompatAdapter;

const MAX_OBSERVED_KEYS: usize = 64;
const MIN_GZIP_PROBE_BYTES: usize = 64;
const MAX_GZIP_PROBE_BYTES: usize = 64 * 1024;
const MAX_PROBE_BODY_BYTES: u64 = 64 * 1024;

/// Probe wrapper delegating bounded read-only contract checks through `ControlPlane`.
pub struct FireworksProbeAdapter<'a> {
    adapter: &'a OpenAiCompatAdapter,
    probe_gzip_body_bytes: usize,
}

impl<'a> FireworksProbeAdapter<'a> {
    /// Creates a probe adapter targeting `adapter`'s configured base URL, model, and credentials.
    #[must_use]
    pub fn new(adapter: &'a OpenAiCompatAdapter, probe_gzip_body_bytes: usize) -> Self {
        Self {
            adapter,
            probe_gzip_body_bytes: probe_gzip_body_bytes
                .clamp(MIN_GZIP_PROBE_BYTES, MAX_GZIP_PROBE_BYTES),
        }
    }

    fn bearer_header(&self) -> Result<Option<(&str, &str)>, ModelPortError> {
        let Some(secret) = &self.adapter.config.api_key else {
            return Ok(None);
        };
        let val = std::str::from_utf8(&secret.raw_value).map_err(|_| {
            ModelPortError::CredentialBoundaryViolation(String::from("non-UTF8 credential"))
        })?;
        Ok(Some((secret.header_name.as_str(), val)))
    }
}

fn encode_model_path(model: &str) -> Result<String, ModelPortError> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return Err(ModelPortError::InvalidSchema(String::from(
            "empty model path",
        )));
    }
    let mut out = String::with_capacity(trimmed.len());
    for (i, seg) in trimmed.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ModelPortError::InvalidSchema(String::from(
                "invalid model path segment",
            )));
        }
        if i > 0 {
            out.push('/');
        }
        for b in seg.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    Ok(out)
}

fn parse_alt_svc(headers: &ureq::http::HeaderMap) -> AltSvcCapability {
    let mut found = None;
    for value in headers.get_all("alt-svc") {
        let Ok(text) = value.to_str() else { continue };
        for entry in split_unquoted_commas(text) {
            let e = entry.trim();
            if e.eq_ignore_ascii_case("clear") {
                found = None;
                continue;
            }
            let Some((proto, rest)) = e.split_once('=') else {
                continue;
            };
            if proto.trim().eq_ignore_ascii_case("h3") && !rest.contains("ma=0") {
                found = Some(e.to_owned());
            }
        }
    }
    found.map_or(
        AltSvcCapability::NotAdvertised,
        AltSvcCapability::AdvertisedH3,
    )
}

fn split_unquoted_commas(s: &str) -> Vec<&str> {
    let (mut out, mut start, mut quoted) = (Vec::new(), 0usize, false);
    for (i, ch) in s.char_indices() {
        if ch == '"' {
            quoted = !quoted;
        } else if ch == ',' && !quoted {
            out.push(&s[start..i]);
            start = i + 1;
        }
    }
    out.push(&s[start..]);
    out
}

fn parse_object_keys(body: &str) -> Option<Vec<String>> {
    Json::parse(body)
        .ok()?
        .as_object()
        .map(|m| m.keys().take(MAX_OBSERVED_KEYS).cloned().collect())
}

fn build_gzip_probe_payload(model: &str, target: usize) -> Vec<u8> {
    let mut out = String::with_capacity(target.max(128));
    out.push_str("{\"model\":");
    push_json_escaped(&mut out, model);
    out.push_str(",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"ping");
    let suffix = "\"}]}";
    let base_len = out.len().saturating_add(suffix.len());
    if target > base_len {
        out.extend(std::iter::repeat_n(' ', target - base_len));
    }
    out.push_str(suffix);
    out.into_bytes()
}

fn finish_probe(
    contract_id: UnverifiedContractId,
    response: ureq::http::Response<ureq::Body>,
    gzip: Option<GzipAcceptDisposition>,
    detail: String,
) -> Result<ProbeFinding, ModelPortError> {
    let status = response.status().as_u16();
    let alt_svc = parse_alt_svc(response.headers());
    let body = response
        .into_body()
        .with_config()
        .limit(MAX_PROBE_BODY_BYTES)
        .read_to_string()
        .map_err(|e| ModelPortError::ProviderFault {
            status,
            message: format!("probe body read error: {e}"),
        })?;
    let parsed_keys = parse_object_keys(&body);
    let ok_http = (200..300).contains(&status);
    let verified = ok_http && (gzip.is_some() || parsed_keys.is_some());
    let observed_keys = match parsed_keys {
        Some(k) => k,
        None => Vec::new(),
    };
    Ok(ProbeFinding {
        contract_id,
        status,
        verified,
        alt_svc,
        gzip,
        observed_keys,
        detail,
    })
}

impl InferenceProbePort for FireworksProbeAdapter<'_> {
    fn probe_contract(&mut self, id: UnverifiedContractId) -> Result<ProbeFinding, ModelPortError> {
        let (chat_url, _, _) = crate::validate_endpoint_parts(
            &self.adapter.config.base_url,
            self.adapter.config.api_key.is_some(),
        )?;
        let root = chat_url
            .strip_suffix("/chat/completions")
            .unwrap_or(&chat_url);
        let auth = self.bearer_header()?;
        let agent = self
            .adapter
            .egress_pool
            .agent_for(EgressTrafficClass::ControlPlane);
        let transport_err = |tag, err: ureq::Error| ModelPortError::ProviderFault {
            status: 0,
            message: format!("{tag} transport error: {err}"),
        };
        let (resp, gzip, detail) = match id {
            // UNVERIFIED_CONTRACT(FW-RESPONSES-01): `POST <base_url>/responses`.
            UnverifiedContractId::FwResponses01 => {
                let mut payload = String::with_capacity(64 + self.adapter.config.model.len());
                payload.push_str("{\"model\":");
                push_json_escaped(&mut payload, &self.adapter.config.model);
                payload.push_str(",\"input\":\"ping\",\"max_output_tokens\":1}");
                let mut req = agent
                    .post(format!("{root}/responses"))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .config()
                    .max_redirects(0)
                    .max_redirects_will_error(false)
                    .build();
                if let Some((k, v)) = auth {
                    req = req.header(k, v);
                }
                let r = req
                    .send(payload.as_bytes())
                    .map_err(|e| transport_err("FW-RESPONSES-01", e))?;
                let st = r.status().as_u16();
                (
                    r,
                    None,
                    format!("UNVERIFIED_CONTRACT(FW-RESPONSES-01) HTTP {st}"),
                )
            }
            // UNVERIFIED_CONTRACT(FW-DEPLOYMENT-02): `GET <base_url>/models/<model>`.
            UnverifiedContractId::FwDeployment02 => {
                let path = encode_model_path(&self.adapter.config.model)?;
                let mut req = agent
                    .get(format!("{root}/models/{path}"))
                    .header("Accept", "application/json")
                    .config()
                    .max_redirects(0)
                    .max_redirects_will_error(false)
                    .build();
                if let Some((k, v)) = auth {
                    req = req.header(k, v);
                }
                let r = req
                    .call()
                    .map_err(|e| transport_err("FW-DEPLOYMENT-02", e))?;
                let st = r.status().as_u16();
                (
                    r,
                    None,
                    format!("UNVERIFIED_CONTRACT(FW-DEPLOYMENT-02) HTTP {st}"),
                )
            }
            // UNVERIFIED_CONTRACT(UC-FW-05): `Alt-Svc: h3` and `Content-Encoding: gzip` POST.
            UnverifiedContractId::UcFw05 => {
                let raw = build_gzip_probe_payload(
                    &self.adapter.config.model,
                    self.probe_gzip_body_bytes,
                );
                let gz = crate::egress_pool::gzip_compress_bytes(&raw)?;
                let mut req = agent
                    .post(&chat_url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("Content-Encoding", "gzip")
                    .config()
                    .max_redirects(0)
                    .max_redirects_will_error(false)
                    .build();
                if let Some((k, v)) = auth {
                    req = req.header(k, v);
                }
                let r = req
                    .send(gz.as_slice())
                    .map_err(|e| transport_err("UC-FW-05", e))?;
                let st = r.status().as_u16();
                let d = match st {
                    200..=299 => GzipAcceptDisposition::Accepted,
                    415 => GzipAcceptDisposition::RejectedUnsupportedMediaType,
                    other => GzipAcceptDisposition::OtherStatus(other),
                };
                (
                    r,
                    Some(d),
                    format!(
                        "UNVERIFIED_CONTRACT(UC-FW-05) gzip {}B->{}B HTTP {st}",
                        raw.len(),
                        gz.len()
                    ),
                )
            }
        };
        finish_probe(id, resp, gzip, detail)
    }
}
