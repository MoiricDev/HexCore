//! Zero-dependency HTTP/1.1 client for Acumen's ragged endpoints
//! (`/v1/embeddings`, `/v1/rerank`, `/v1/expand`).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::composite::{LocalProposalText, ProposalExpansionPort, RerankPort};
use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::model::ModelPortError;

use crate::http_dev::{ParsedMeshEndpoint, validate_bearer_material, validate_mesh_http_endpoint};

const MAX_RAGGED_RESP_BYTES: usize = 16 * 1024 * 1024;

/// Output of one ragged embedding request (`full_l2` + truncated `mrl_f16` bits).
#[derive(Clone, Debug, PartialEq)]
pub struct RaggedEmbedding {
    pub full_l2: Vec<f32>,
    pub mrl_l2_f16: Vec<u16>,
}

/// Zero-dependency HTTP/1.1 client talking to Acumen's ragged inference surface over
/// loopback or encrypted WireGuard `wg0` (`SplitLoom6G4G`).
pub struct AcumenRaggedClient {
    parsed: ParsedMeshEndpoint,
    bearer_token: Option<SecretLeaseMaterial>,
    timeout_ms: u64,
}

impl AcumenRaggedClient {
    /// Creates a validated ragged client (`O(|endpoint|)`).
    pub fn new(
        endpoint: &str,
        bearer_token: Option<SecretLeaseMaterial>,
        timeout_ms: u64,
    ) -> Result<Self, ModelPortError> {
        let parsed = validate_mesh_http_endpoint(endpoint)?;
        if let Some(ref secret) = bearer_token {
            validate_bearer_material(secret)?;
        }
        Ok(Self {
            parsed,
            bearer_token,
            timeout_ms: timeout_ms.max(100),
        })
    }

    fn send_http(
        &self,
        method: &str,
        suffix: &str,
        body: Option<&str>,
    ) -> Result<Json, ModelPortError> {
        let addr = (self.parsed.host.as_str(), self.parsed.port)
            .to_socket_addrs()
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("resolve {}: {e}", self.parsed.host),
            })?
            .next()
            .ok_or_else(|| ModelPortError::ProviderFault {
                status: 0,
                message: String::from("no socket address resolved"),
            })?;
        let timeout = Duration::from_millis(self.timeout_ms);
        let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| {
            ModelPortError::ProviderFault {
                status: 0,
                message: format!("connect {}: {e}", self.parsed.host_header),
            }
        })?;
        stream
            .set_nodelay(true)
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("TCP_NODELAY: {e}"),
            })?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("read timeout: {e}"),
            })?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("write timeout: {e}"),
            })?;
        let path = format!("{}{suffix}", self.parsed.root_prefix);
        let payload_len = body.map_or(0, str::len);
        let mut req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {payload_len}\r\nConnection: close\r\n",
                self.parsed.host_header
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
                self.parsed.host_header
            )
        };
        if let Some(secret) = &self.bearer_token {
            let val = std::str::from_utf8(&secret.raw_value).map_err(|_| {
                ModelPortError::CredentialBoundaryViolation(String::from("non-utf8 bearer token"))
            })?;
            req.push_str(&secret.header_name);
            req.push_str(": ");
            req.push_str(val);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        if let Some(b) = body {
            req.push_str(b);
        }
        stream
            .write_all(req.as_bytes())
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("write HTTP request: {e}"),
            })?;
        let mut resp_bytes = Vec::new();
        stream
            .take(MAX_RAGGED_RESP_BYTES as u64)
            .read_to_end(&mut resp_bytes)
            .map_err(|e| ModelPortError::ProviderFault {
                status: 0,
                message: format!("read HTTP response: {e}"),
            })?;
        let resp_str = String::from_utf8(resp_bytes).map_err(|e| {
            ModelPortError::MalformedProtocolFrame(format!("non-utf8 ragged response: {e}"))
        })?;
        let (head, payload) = resp_str.split_once("\r\n\r\n").ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from("missing HTTP header terminator"))
        })?;
        let status_line = head.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(format!("invalid status `{status_line}`"))
            })?;
        if !(200..300).contains(&status) {
            return Err(ModelPortError::ProviderFault {
                status,
                message: payload.chars().take(256).collect(),
            });
        }
        Json::parse(payload).map_err(ModelPortError::MalformedProtocolFrame)
    }

    fn post_json(&self, suffix: &str, body: &str) -> Result<Json, ModelPortError> {
        self.send_http("POST", suffix, Some(body))
    }

    /// Queries `GET /health` with optional bearer authentication and returns `ok`.
    pub fn health(&self) -> Result<bool, ModelPortError> {
        let json = self.send_http("GET", "/health", None)?;
        Ok(json.field("ok").and_then(Json::as_bool).unwrap_or(false))
    }

    /// Queries `GET /health` returning the full JSON health payload.
    pub fn health_json(&self) -> Result<Json, ModelPortError> {
        self.send_http("GET", "/health", None)
    }

    /// Calls `POST /v1/embeddings` returning full L2 vectors and truncated f16 MRL bits.
    pub fn embed(
        &mut self,
        inputs: &[String],
        mrl_dim: usize,
    ) -> Result<Vec<RaggedEmbedding>, ModelPortError> {
        let mut body = String::from("{\"inputs\":[");
        for (i, s) in inputs.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            push_json_escaped(&mut body, s);
        }
        body.push_str(&format!("],\"mrl_dim\":{mrl_dim}}}"));
        let json = self.post_json("/v1/embeddings", &body)?;
        let emb_arr = json
            .field("embeddings")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from("missing `embeddings` array"))
            })?;
        let mrl_arr = json.field("mrl_f16").and_then(Json::as_array);
        let mut out = Vec::with_capacity(emb_arr.len());
        for (idx, row) in emb_arr.iter().enumerate() {
            let vals = row.as_array().ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from("embedding row not array"))
            })?;
            let full_l2 = vals
                .iter()
                .map(|v| match v {
                    Json::Float(f) => Ok(*f as f32),
                    Json::Uint(u) => Ok(*u as f32),
                    Json::Int(i) => Ok(*i as f32),
                    _ => Err(ModelPortError::MalformedProtocolFrame(String::from(
                        "non-numeric embedding value",
                    ))),
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mrl_l2_f16 = match mrl_arr.and_then(|a| a.get(idx)).and_then(Json::as_array) {
                Some(mvals) => mvals
                    .iter()
                    .filter_map(Json::as_u64)
                    .filter_map(|u| u16::try_from(u).ok())
                    .collect(),
                None => Vec::new(),
            };
            out.push(RaggedEmbedding {
                full_l2,
                mrl_l2_f16,
            });
        }
        Ok(out)
    }
}

impl RerankPort for AcumenRaggedClient {
    fn rerank(
        &mut self,
        instruction: &str,
        query: &str,
        documents: &[String],
        stage: &str,
    ) -> Result<Vec<f32>, ModelPortError> {
        let mut body = String::from("{\"query\":");
        push_json_escaped(&mut body, query);
        body.push_str(",\"instruction\":");
        push_json_escaped(&mut body, instruction);
        body.push_str(",\"stage\":");
        push_json_escaped(&mut body, stage);
        body.push_str(",\"documents\":[");
        for (i, d) in documents.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            push_json_escaped(&mut body, d);
        }
        body.push_str("]}");
        let json = self.post_json("/v1/rerank", &body)?;
        let arr = json
            .field("scores")
            .and_then(Json::as_array)
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from("missing `scores` array"))
            })?;
        arr.iter()
            .map(|v| match v {
                Json::Float(f) => Ok(*f as f32),
                Json::Uint(u) => Ok(*u as f32),
                Json::Int(i) => Ok(*i as f32),
                _ => Err(ModelPortError::MalformedProtocolFrame(String::from(
                    "non-numeric rerank score",
                ))),
            })
            .collect()
    }
}

impl ProposalExpansionPort for AcumenRaggedClient {
    fn expand_proposal(
        &mut self,
        prompt: &str,
        max_blocks: u8,
    ) -> Result<LocalProposalText, ModelPortError> {
        let mut body = String::from("{\"prompt\":");
        push_json_escaped(&mut body, prompt);
        body.push_str(&format!(",\"max_blocks\":{max_blocks}}}"));
        let json = self.post_json("/v1/expand", &body)?;
        let text = json.field("text").and_then(Json::as_str).ok_or_else(|| {
            ModelPortError::MalformedProtocolFrame(String::from("missing `text` field"))
        })?;
        let tokens = json
            .field("tokens")
            .and_then(Json::as_u64)
            .and_then(|u| u32::try_from(u).ok())
            .ok_or_else(|| {
                ModelPortError::MalformedProtocolFrame(String::from("missing `tokens` field"))
            })?;
        Ok(LocalProposalText::from_raw(text.to_owned(), tokens))
    }
}
