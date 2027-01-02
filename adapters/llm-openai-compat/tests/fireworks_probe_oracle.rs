#![forbid(unsafe_code)]

//! Room-1 verifier oracle for Wave H2b: `FireworksProbeAdapter` (`UNVERIFIED_CONTRACT`:
//! `FW-RESPONSES-01`, `FW-DEPLOYMENT-02`, `UC-FW-05`) and hardening regressions.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hexcore_ports::inference_probe::{
    AltSvcCapability, GzipAcceptDisposition, InferenceProbePort, UnverifiedContractId,
};
use hexcore_ports::model::ModelPortError;
use hexcore_ports::provider::{ProviderPreset, RetryPolicy, SpotFallback};
use llm_openai_compat::fireworks_probe::FireworksProbeAdapter;
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

fn serve_once(
    status_line: &'static str,
    extra_headers: &'static str,
    body: &'static str,
) -> (
    std::net::SocketAddr,
    Arc<AtomicBool>,
    thread::JoinHandle<String>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
        let mut req = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = sock.read(&mut chunk) {
            if n == 0 {
                break;
            }
            req.extend_from_slice(&chunk[..n]);
            if req.len() > 64 * 1024 || n < chunk.len() {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes());
        let _ = sock.flush();
        let t0 = Instant::now();
        while !done_srv.load(Ordering::Relaxed) && t0.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(5));
        }
        String::from_utf8_lossy(&req).into_owned()
    });
    (addr, done, handle)
}

fn local_adapter(addr: std::net::SocketAddr, model: &str) -> OpenAiCompatAdapter {
    let mut cfg = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    cfg.base_url = format!("http://{addr}/v1");
    cfg.model = model.to_owned();
    cfg.timeout_secs = 2;
    cfg.retry_policy = RetryPolicy {
        max_capacity_retries: 0,
        base_backoff_ms: 5,
        max_backoff_ms: 20,
        spot_fallback: SpotFallback::None,
    };
    OpenAiCompatAdapter::new(cfg).expect("adapter")
}

#[test]
fn fireworks_probe_adapter_covers_all_unverified_contracts_and_alt_svc_rules() {
    let (addr404, done404, srv404) = serve_once("404 Not Found", "", r#"{"error":"missing"}"#);
    let a404 = local_adapter(addr404, "m1");
    let mut p404 = FireworksProbeAdapter::new(&a404, 1024);
    let r404 = p404
        .probe_contract(UnverifiedContractId::FwResponses01)
        .expect("404 finding");
    done404.store(true, Ordering::Relaxed);
    let _ = srv404.join().expect("srv");
    assert_eq!(r404.status, 404);
    assert!(!r404.verified);

    let (addr_dep, done_dep, srv_dep) =
        serve_once("200 OK", "", r#"{"id":"m1","context_length":131072}"#);
    let a_dep = local_adapter(addr_dep, "m1");
    let mut p_dep = FireworksProbeAdapter::new(&a_dep, 1024);
    let r_dep = p_dep
        .probe_contract(UnverifiedContractId::FwDeployment02)
        .expect("dep finding");
    done_dep.store(true, Ordering::Relaxed);
    let _ = srv_dep.join().expect("srv");
    assert_eq!(r_dep.status, 200);
    assert!(r_dep.verified);
    assert!(
        r_dep
            .observed_keys
            .contains(&String::from("context_length"))
    );

    // UC-FW-05: exact `h3` Alt-Svc + 415 on gzip, plus oversized probe_gzip_body_bytes clamp.
    let (addr_h3, done_h3, srv_h3) = serve_once(
        "415 Unsupported Media Type",
        "Alt-Svc: h2=\":443\", h3=\":443\"; ma=86400\r\n",
        r#"{"error":"no gzip"}"#,
    );
    let a_h3 = local_adapter(addr_h3, "m1");
    let mut p_h3 = FireworksProbeAdapter::new(&a_h3, usize::MAX);
    let r_h3 = p_h3
        .probe_contract(UnverifiedContractId::UcFw05)
        .expect("uc finding");
    done_h3.store(true, Ordering::Relaxed);
    let _ = srv_h3.join().expect("srv");
    assert_eq!(
        r_h3.gzip,
        Some(GzipAcceptDisposition::RejectedUnsupportedMediaType)
    );
    assert!(matches!(r_h3.alt_svc, AltSvcCapability::AdvertisedH3(_)));

    // False-positive Alt-Svc cases: hostname containing "h3", draft h3-29, ma=0, clear.
    for hdr in [
        "Alt-Svc: h2=\"h3.example.com:443\"; ma=86400\r\n",
        "Alt-Svc: h3-29=\":443\"; ma=86400\r\n",
        "Alt-Svc: h3=\":443\"; ma=0\r\n",
        "Alt-Svc: h3=\":443\"; ma=86400\r\nAlt-Svc: clear\r\n",
    ] {
        let (addr, done, srv) = serve_once("200 OK", hdr, r#"{"ok":true}"#);
        let a = local_adapter(addr, "m1");
        let mut p = FireworksProbeAdapter::new(&a, 64);
        let r = p
            .probe_contract(UnverifiedContractId::FwResponses01)
            .expect("finding");
        done.store(true, Ordering::Relaxed);
        let _ = srv.join().expect("srv");
        assert_eq!(
            r.alt_svc,
            AltSvcCapability::NotAdvertised,
            "header `{hdr}` must not advertise RFC 9114 h3"
        );
    }
}

#[test]
fn fireworks_probe_rejects_bad_model_paths_and_does_not_follow_redirects() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy");
    let addr_dummy = listener.local_addr().expect("addr");
    for bad in ["/", "../secret", "accounts/./m"] {
        let a = local_adapter(addr_dummy, bad);
        let mut p = FireworksProbeAdapter::new(&a, 64);
        assert!(
            matches!(
                p.probe_contract(UnverifiedContractId::FwDeployment02),
                Err(ModelPortError::InvalidSchema(_))
            ),
            "model `{bad}` must fail closed"
        );
    }

    let (addr_enc, done_enc, srv_enc) = serve_once("200 OK", "", r#"{"id":"m"}"#);
    let a_enc = local_adapter(addr_enc, "accounts/fw/m?x=1#y");
    let mut p_enc = FireworksProbeAdapter::new(&a_enc, 64);
    let _ = p_enc
        .probe_contract(UnverifiedContractId::FwDeployment02)
        .expect("encoded ok");
    done_enc.store(true, Ordering::Relaxed);
    let req_enc = srv_enc.join().expect("srv");
    assert!(
        req_enc.starts_with("GET /v1/models/accounts/fw/m%3Fx%3D1%23y "),
        "unexpected encoded req: {req_enc}"
    );

    let (addr_302, done_302, srv_302) =
        serve_once("302 Found", "Location: http://127.0.0.1:1/never\r\n", r#""#);
    let a_302 = local_adapter(addr_302, "m1");
    let mut p_302 = FireworksProbeAdapter::new(&a_302, 64);
    let r_302 = p_302
        .probe_contract(UnverifiedContractId::FwResponses01)
        .expect("302 finding");
    done_302.store(true, Ordering::Relaxed);
    let _ = srv_302.join().expect("srv");
    assert_eq!(r_302.status, 302);
    assert!(!r_302.verified);
}
