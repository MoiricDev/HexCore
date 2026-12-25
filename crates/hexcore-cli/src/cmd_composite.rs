//! Daily-driver CLI surface for the sovereign composite stack (`hexcore composite <health|index|query>`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use hexcore_app::{SystemProfileId, push_json_escaped};
use hexcore_ports::composite::CodeIndexPort as _;
use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_runtime::{
    AcumenRaggedClient, AstChunkMeta, CompositeOrchestrator, CompositeRetrievalPipeline,
    ComputeTopology, DrexGateConfig, FunnelServices, PureCodeIndex, chunk_rust_source,
};
#[cfg(feature = "cloud-openai")]
use hexcore_ports::model::StratifiedPrompt;
#[cfg(feature = "cloud-openai")]
use hexcore_ports::provider::{FIREWORKS_BASE_URL, ReasoningEffort, ServiceTier};
#[cfg(feature = "cloud-openai")]
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig, RetryPolicy};

const DEFAULT_ACUMEN_URL: &str = "http://127.0.0.1:8091";
const EMBED_BATCH_SIZE: usize = 16;

pub(crate) fn run(args: &[String]) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("usage: hexcore composite <health|index|query> [options]");
        return ExitCode::from(2);
    };
    let res = match sub.as_str() {
        "health" => cmd_health(rest),
        "index" => cmd_index(rest),
        "query" => cmd_query(rest),
        other => Err((2, format!("unknown composite subcommand `{other}`"))),
    };
    match res {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("hexcore composite error: {msg}");
            ExitCode::from(code)
        }
    }
}

fn parse_kv_args(args: &[String]) -> Result<BTreeMap<String, String>, (u8, String)> {
    let mut out = BTreeMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") {
            return Err((2, format!("unexpected positional `{key}`")));
        }
        let Some(val) = args.get(i + 1) else {
            return Err((2, format!("flag `{key}` requires a value")));
        };
        if out.insert(key.to_owned(), val.clone()).is_some() {
            return Err((2, format!("duplicate flag `{key}`")));
        }
        i += 2;
    }
    Ok(out)
}

fn req<'a>(flags: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, (u8, String)> {
    flags.get(key).map(String::as_str).ok_or_else(|| (2, format!("missing required `{key}`")))
}

fn make_client(flags: &BTreeMap<String, String>) -> Result<(String, AcumenRaggedClient), (u8, String)> {
    let url = flags.get("--acumen-url").map_or(DEFAULT_ACUMEN_URL, String::as_str).to_owned();
    let bearer = if let Some(p) = flags.get("--auth-token-file") {
        let tok = fs::read_to_string(p).map_err(|e| (1, format!("read token `{p}`: {e}")))?;
        let t = tok.trim();
        if t.is_empty() {
            return Err((1, format!("auth token file `{p}` is empty")));
        }
        Some(SecretLeaseMaterial { header_name: String::from("Authorization"), raw_value: format!("Bearer {t}").into_bytes() })
    } else {
        None
    };
    let timeout_ms = flags.get("--timeout-ms").map(|s| s.parse::<u64>().map_err(|_| (2, format!("invalid --timeout-ms `{s}`")))).transpose()?.unwrap_or(60_000);
    let client = AcumenRaggedClient::new(&url, bearer, timeout_ms).map_err(|e| (1, format!("client init: {e:?}")))?;
    Ok((url, client))
}

fn json_str(s: &str) -> String {
    let mut out = String::new();
    push_json_escaped(&mut out, s);
    out
}

fn parse_bool(flags: &BTreeMap<String, String>, key: &str, default: bool) -> Result<bool, (u8, String)> {
    match flags.get(key).map(String::as_str) {
        None => Ok(default),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        Some(other) => Err((2, format!("invalid bool `{other}` for `{key}`"))),
    }
}

fn walk_rs(root: &Path, dir: &Path, acc: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("dir entry: {e}"))?.path();
        if path.is_dir() {
            let name = path.file_name().map(|n| n.to_string_lossy());
            let skip = name
                .as_deref()
                .is_some_and(|s| matches!(s, "target" | ".git" | ".jj" | "node_modules"));
            if !skip {
                walk_rs(root, &path, acc)?;
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let rel = path.strip_prefix(root).map_err(|e| format!("strip_prefix: {e}"))?.to_string_lossy().into_owned();
            acc.push((rel, path));
        }
    }
    Ok(())
}

fn cmd_health(args: &[String]) -> Result<String, (u8, String)> {
    let flags = parse_kv_args(args)?;
    let (url, client) = make_client(&flags)?;
    let t0 = Instant::now();
    let ok = client.health().map_err(|e| (1, format!("health failed: {e:?}")))?;
    Ok(format!("{{\"ok\":{ok},\"endpoint\":{},\"latency_ms\":{}}}", json_str(&url), t0.elapsed().as_millis()))
}

fn cmd_index(args: &[String]) -> Result<String, (u8, String)> {
    let flags = parse_kv_args(args)?;
    let (ws, wal) = (req(&flags, "--workspace")?, req(&flags, "--wal")?);
    let repo_rev = flags.get("--repo-rev").map_or("HEAD", String::as_str);
    let (_, mut client) = make_client(&flags)?;
    let mut files = Vec::new();
    walk_rs(Path::new(ws), Path::new(ws), &mut files).map_err(|e| (1, e))?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let t0 = Instant::now();
    let mut idx = PureCodeIndex::new();
    let mut pending = Vec::new();
    let mut next_id = 1u64;
    for (rel, full) in &files {
        let Ok(src) = fs::read_to_string(full) else { continue };
        let mod_prefix = rel.trim_end_matches(".rs").replace('/', "::");
        for chunk in chunk_rust_source(&mod_prefix, &src) {
            if chunk.text.trim().is_empty() { continue; }
            pending.push((AstChunkMeta {
                chunk_id: next_id,
                repo_rev: repo_rev.to_owned(),
                file_path: rel.clone(),
                symbol_path: chunk.symbol_path,
                byte_start: chunk.byte_start,
                byte_end: chunk.byte_end,
                content_sha256: chunk.content_sha256,
                token_count: (chunk.text.len() / 4).max(1) as u32,
            }, chunk.text));
            next_id += 1;
        }
    }
    for batch in pending.chunks(EMBED_BATCH_SIZE) {
        let texts: Vec<String> = batch.iter().map(|(_, t)| t.clone()).collect();
        let embs = client.embed(&texts, 256).map_err(|e| (1, format!("embed failed: {e:?}")))?;
        for ((meta, text), emb) in batch.iter().zip(embs) {
            idx.upsert_chunk(meta.clone(), text, &emb.full_l2).map_err(|e| (1, format!("upsert: {e}")))?;
        }
    }
    idx.persist_wal(Path::new(wal)).map_err(|e| (1, format!("persist WAL: {e}")))?;
    Ok(format!("{{\"ok\":true,\"files\":{},\"chunks\":{},\"latency_ms\":{},\"wal\":{}}}", files.len(), idx.len(), t0.elapsed().as_millis(), json_str(wal)))
}

fn cmd_query(args: &[String]) -> Result<String, (u8, String)> {
    let flags = parse_kv_args(args)?;
    let (ws, wal, query) = (req(&flags, "--workspace")?, req(&flags, "--wal")?, req(&flags, "--query")?);
    let repo_rev = flags.get("--repo-rev").map_or("HEAD", String::as_str);
    let do_expand = parse_bool(&flags, "--expand", false)?;
    let do_drex = parse_bool(&flags, "--drex", false)?;

    let (_, mut client) = make_client(&flags)?;
    let t0 = Instant::now();
    let mut idx = PureCodeIndex::load_wal(Path::new(wal)).map_err(|e| (1, format!("load WAL `{wal}`: {e}")))?;
    let mut files = Vec::new();
    walk_rs(Path::new(ws), Path::new(ws), &mut files).map_err(|e| (1, e))?;
    let file_texts: BTreeMap<String, String> = files.into_iter().filter_map(|(rel, p)| fs::read_to_string(p).ok().map(|s| (rel, s))).collect();
    let q_emb = client.embed(&[query.to_owned()], 256).map_err(|e| (1, format!("query embed: {e:?}")))?;
    let q_vec = q_emb.first().ok_or_else(|| (1, String::from("empty query embedding")))?.full_l2.clone();

    let mut rerank_client = make_client(&flags)?.1;
    let mut expand_client = make_client(&flags)?.1;
    let profile = if do_drex { SystemProfileId::Tandem } else { SystemProfileId::Sovereign };
    let orch = CompositeOrchestrator::new(profile, ComputeTopology::SingleNode6G, DrexGateConfig::default()).map_err(|e| (1, e))?;
    let mut pipe = CompositeRetrievalPipeline::new(orch);
    let receipt = pipe.run_turn_funnel(repo_rev, query, &q_vec, FunnelServices {
        index: &mut idx,
        reranker: &mut rerank_client,
        expander: do_expand.then_some(&mut expand_client as _),
        file_texts: &file_texts,
    }).map_err(|e| (1, format!("funnel failed: {e}")))?;

    let anchor_text = String::from_utf8_lossy(receipt.anchor.encoded_bytes());
    let gate1 = run_optional_drex(do_drex, &pipe, query, &anchor_text)?;
    let files_json = format!("[{}]", receipt.anchor.files().iter().map(|f| json_str(&f.file_path)).collect::<Vec<_>>().join(","));
    let gate1_json = gate1.map_or_else(|| String::from("null"), |g| json_str(&g));
    Ok(format!(
        "{{\"ok\":true,\"used_expansion\":{},\"hybrid_candidates\":{},\"l1_cache_hits\":{},\"l2_cache_hits\":{},\"anchored_files\":{files_json},\"gate1_route\":{gate1_json},\"latency_ms\":{}}}",
        receipt.used_expansion, receipt.hybrid_candidates, receipt.l1_cache_hits, receipt.l2_cache_hits, t0.elapsed().as_millis(),
    ))
}

#[cfg(feature = "cloud-openai")]
fn run_optional_drex(enabled: bool, pipe: &CompositeRetrievalPipeline, query: &str, context_text: &str) -> Result<Option<String>, (u8, String)> {
    if !enabled { return Ok(None); }
    let api_key = crate::credentials::resolve_api_key_noninteractive(hexcore_ports::provider::ProviderPreset::Fireworks)
        .map_err(|e| (1, format!("fireworks creds: {e}")))?
        .ok_or_else(|| (1, String::from("missing fireworks API key")))?;
    let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: String::from(FIREWORKS_BASE_URL),
        model: String::from("accounts/fireworks/models/drex"),
        api_key: Some(api_key),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Low,
        retry_policy: RetryPolicy::default(),
        timeout_secs: 30,
    }).map_err(|e| (1, format!("drex init: {e:?}")))?;
    let prompt = StratifiedPrompt {
        zone1_immutable_prefix: b"Evaluate repository context sufficiency and route class.".to_vec(),
        zone2_event_surface: context_text.as_bytes().to_vec(),
        zone3_volatile_tail: query.as_bytes().to_vec(),
        cache_breakpoint_id: 1,
        active_turn_id: Some(1),
        sealed_zone2_bytes_len: context_text.len(),
        max_output_tokens: 0,
        attempt_id: 1,
        dialect: hexcore_ports::model::ModelDialect::generic(),
        session_affinity_key: Some(String::from("composite-cli:drex")),
        structured: None,
    };
    let route = pipe.evaluate_preflight_gate1(&prompt, Some(&mut adapter)).map_err(|e| (1, format!("drex gate1: {e:?}")))?;
    Ok(Some(format!("{route:?}")))
}

#[cfg(not(feature = "cloud-openai"))]
fn run_optional_drex(enabled: bool, _p: &CompositeRetrievalPipeline, _q: &str, _c: &str) -> Result<Option<String>, (u8, String)> {
    if enabled { return Err((1, String::from("--drex true requires `--features cloud-openai`"))); }
    Ok(None)
}
