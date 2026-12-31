#![forbid(unsafe_code)]

//! Room-1 black-box oracle suite for `AcumenTransportMode::AuthenticatedMeshHttp`,
//! fail-closed loopback/mesh IP allowlisting, `TCP_NODELAY`, true line-by-line
//! incremental SSE token streaming before server EOF, `X-Acumen-*` / SSE edge
//! telemetry (`draft_tau`, `capsule_epoch`, `gpu_nvml_uj`, `cpu_rapl_uj`,
//! `utf8_fffd == 0`), and `GET /health` + `GET /v1/edge/status` verification.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use hexcore_ports::containment::SecretLeaseMaterial;
use hexcore_ports::model::{ModelStreamDelta, ModelStreamPort, StopReason, StratifiedPrompt};
use hexcore_ports::provider::{ProviderPreset, bearer_secret};
use llm_acumen::{
    AcumenClient, AcumenConfig, AcumenTransportMode, is_allowed_mesh_ip,
    is_allowed_mesh_or_loopback_ip, validate_mesh_http_endpoint,
};

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut header_block = String::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read req line");
        if n == 0 {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
        header_block.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    if content_len > 0 {
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).expect("read req body");
        header_block.push_str(&String::from_utf8_lossy(&body));
    }
    header_block
}

#[test]
fn provider_preset_acumen_contract_and_endpoint_allowlist_fail_closed() {
    assert_eq!(ProviderPreset::Acumen.as_str(), "acumen");
    assert_eq!(ProviderPreset::Acumen.env_var_name(), "ACUMEN_API_KEY");
    assert!(ProviderPreset::Acumen.requires_api_key());
    assert_eq!(ProviderPreset::parse("acumen"), Ok(ProviderPreset::Acumen));
    assert_eq!(ProviderPreset::parse("ACUMEN"), Ok(ProviderPreset::Acumen));

    // Loopback + wg-nomos encrypted private mesh IPs allowed (fc00::/7 ULA and 10.77.0.0/24)
    for allowed_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 77, 0, 254)),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fd4e:6f6d:6f73:1::2".parse().unwrap()),
    ] {
        assert!(
            is_allowed_mesh_or_loopback_ip(allowed_ip),
            "must permit {allowed_ip}"
        );
    }

    // Mesh-only IP check for *.nomos.internal / *.mesh.mosoti.dev excludes loopback, CGNAT, & LAN/public
    assert!(is_allowed_mesh_ip(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 9))));
    assert!(is_allowed_mesh_ip(IpAddr::V6(
        "fd4e:6f6d:6f73:1::42".parse().unwrap()
    )));
    assert!(!is_allowed_mesh_ip(IpAddr::V4(Ipv4Addr::new(
        100, 64, 5, 9
    ))));
    assert!(!is_allowed_mesh_ip(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 10
    ))));
    assert!(!is_allowed_mesh_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    // Wildcards, RFC 1918 LAN, RFC 6598 CGNAT (100.64.0.0/10), public internet,
    // and IPv4-mapped IPv6 bypass attempts MUST be rejected fail-closed.
    for forbidden_ip in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 77, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V6("::ffff:100.64.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:192.168.1.5".parse().unwrap()),
        IpAddr::V6("::ffff:8.8.8.8".parse().unwrap()),
        IpAddr::V6("::ffff:0.0.0.0".parse().unwrap()),
    ] {
        assert!(
            !is_allowed_mesh_or_loopback_ip(forbidden_ip),
            "must reject {forbidden_ip}"
        );
    }

    // Valid endpoints (loopback + wg-nomos ULA / 10.77.0.0/24 / *.nomos.internal / *.mesh.mosoti.dev)
    for valid in [
        "http://127.0.0.1:8080/v1",
        "http://[::1]:8080/v1",
        "http://localhost:8080/v1",
        "http://[fd4e:6f6d:6f73:1::2]:8080/v1",
        "http://10.77.0.7:8080/v1",
        "http://g15-01.nomos.internal:8080/v1",
        "http://blade.mesh.mosoti.dev:8080/v1",
    ] {
        assert!(
            validate_mesh_http_endpoint(valid).is_ok(),
            "expected valid mesh endpoint `{valid}`"
        );
    }

    // Forbidden endpoints (including retired Tailscale *.ts.net and 100.64.0.0/10 CGNAT)
    for invalid in [
        "",
        "http://0.0.0.0:8080/v1",
        "http://[::]:8080/v1",
        "http://192.168.1.50:8080/v1",
        "http://100.64.10.20:8080/v1",
        "http://10.0.0.2:8080/v1",
        "http://10.77.1.2:8080/v1",
        "http://8.8.8.8:8080/v1",
        "http://example.com:8080/v1",
        "http://g15-01.tail1234.ts.net:8080/v1",
        "http://g15-01.nomos.internal.evil.com:8080/v1",
        "http://.nomos.internal:8080/v1",
        "http://.mesh.mosoti.dev:8080/v1",
        "https://[fd4e:6f6d:6f73:1::2]:8080/v1",
        "http://user:pass@127.0.0.1:8080/v1",
        "http://127.0.0.1:0/v1",
        "http://127.0.0.1:08080/v1",
        "http://127.0.0.1:8080/v1\r\nX-Evil: 1",
    ] {
        assert!(
            validate_mesh_http_endpoint(invalid).is_err(),
            "must reject endpoint `{invalid}` fail-closed"
        );
    }

    // Reject empty or CRLF-smuggling bearer token fail-closed
    for bad_token in [
        SecretLeaseMaterial {
            header_name: String::from("Authorization"),
            raw_value: Vec::new(),
        },
        SecretLeaseMaterial {
            header_name: String::from("Authorization"),
            raw_value: b"Bearer ".to_vec(),
        },
        SecretLeaseMaterial {
            header_name: String::from("Authorization"),
            raw_value: b"Bearer bad\r\nX-Injected: yes".to_vec(),
        },
    ] {
        let res = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::AuthenticatedMeshHttp {
                endpoint: String::from("http://127.0.0.1:8080/v1"),
                bearer_token: bad_token,
            },
            model_id: String::from("acumen-test"),
            read_timeout_ms: 2_000,
        });
        assert!(res.is_err(), "must reject invalid bearer token");
    }
}

#[test]
fn stream_chat_and_model_stream_port_yield_sse_chunks_incrementally_before_eof() {
    // Test BOTH raw SSE streaming (Connection: close) AND Transfer-Encoding: chunked SSE!
    for use_chunked in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let (chunk1_seen_tx, chunk1_seen_rx) = mpsc::channel::<()>();
        let (req_auth_tx, req_auth_rx) = mpsc::channel::<String>();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let req = read_http_request(&mut stream);
            req_auth_tx.send(req).unwrap();

            let header = if use_chunked {
                concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "X-Acumen-Draft-Tau: 2.75\r\n",
                    "X-Acumen-Capsule-Epoch: 42\r\n",
                    "X-Acumen-Gpu-Nvml-Uj: 125000\r\n",
                    "X-Acumen-Cpu-Rapl-Uj: 45000\r\n",
                    "Connection: close\r\n\r\n"
                )
            } else {
                concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/event-stream\r\n",
                    "X-Acumen-Draft-Tau: 2.75\r\n",
                    "X-Acumen-Capsule-Epoch: 42\r\n",
                    "X-Acumen-Gpu-Nvml-Uj: 125000\r\n",
                    "X-Acumen-Cpu-Rapl-Uj: 45000\r\n",
                    "Connection: close\r\n\r\n"
                )
            };
            stream.write_all(header.as_bytes()).unwrap();

            let burst1 = "data: {\"choices\":[{\"delta\":{\"content\":\"chunk-one \"}}]}\n\n";
            if use_chunked {
                write!(stream, "{:x}\r\n{}\r\n", burst1.len(), burst1).unwrap();
            } else {
                stream.write_all(burst1.as_bytes()).unwrap();
            }
            stream.flush().unwrap();

            // Synchronization barrier: server REFUSES to send chunk 2 or EOF until the
            // client has ALREADY received and processed burst 1! If the client buffered
            // body_str to EOF, this barrier would time out and fail the oracle.
            chunk1_seen_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("client must deliver burst 1 BEFORE server sends burst 2 / EOF");

            let burst2 = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"chunk-two\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":2,\"cached_tokens\":6}}\n\n",
                "data: [DONE]\n\n"
            );
            if use_chunked {
                write!(stream, "{:x}\r\n{}\r\n0\r\n\r\n", burst2.len(), burst2).unwrap();
            } else {
                stream.write_all(burst2.as_bytes()).unwrap();
            }
            stream.flush().unwrap();
        });

        let mut client = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::AuthenticatedMeshHttp {
                endpoint: format!("http://{addr}/v1"),
                bearer_token: bearer_secret("acumen_test_secret_42"),
            },
            model_id: String::from("acumen-edge-model"),
            read_timeout_ms: 4_000,
        })
        .expect("construct AuthenticatedMeshHttp AcumenClient");

        let prompt =
            StratifiedPrompt::flat(b"sys".to_vec(), b"user".to_vec(), 1, Vec::new(), 64, 1);

        let mut received = Vec::new();
        let mut released_barrier = false;

        if use_chunked {
            // Exercise ModelStreamPort::stream lazy iterator incrementally
            let iter = client
                .stream(&prompt)
                .expect("start ModelStreamPort stream");
            for item in iter {
                let delta = item.expect("delta ok");
                if let ModelStreamDelta::VisibleTextDelta(ref s) = delta {
                    received.push(s.clone());
                    if s == "chunk-one " && !released_barrier {
                        released_barrier = true;
                        chunk1_seen_tx.send(()).unwrap();
                    }
                }
            }
        } else {
            // Exercise stream_chat callback incrementally
            let meta = client
                .stream_chat(&prompt, |delta| {
                    if let ModelStreamDelta::VisibleTextDelta(s) = delta {
                        if s == "chunk-one " && !released_barrier {
                            released_barrier = true;
                            chunk1_seen_tx.send(()).unwrap();
                        }
                        received.push(s);
                    }
                    Ok(())
                })
                .expect("stream_chat ok");
            assert_eq!(meta.draft_tau_micro, Some(2_750_000));
            assert_eq!(meta.capsule_epoch, Some(42));
            assert_eq!(meta.gpu_nvml_uj, Some(125_000));
            assert_eq!(meta.cpu_rapl_uj, Some(45_000));
            assert_eq!(meta.utf8_fffd_count, 0);
        }

        server.join().expect("join server");
        let captured_req = req_auth_rx.recv().unwrap();
        assert!(
            captured_req.contains("Authorization: Bearer acumen_test_secret_42\r\n"),
            "missing bearer auth header in request:\n{captured_req}"
        );
        assert!(released_barrier, "chunk-one barrier must have fired");
        assert_eq!(received, vec!["chunk-one ", "chunk-two"]);

        let meta = client.last_edge_metadata();
        assert_eq!(meta.draft_tau_micro, Some(2_750_000));
        assert_eq!(meta.capsule_epoch, Some(42));
        assert_eq!(meta.gpu_nvml_uj, Some(125_000));
        assert_eq!(meta.cpu_rapl_uj, Some(45_000));
        assert_eq!(meta.utf8_fffd_count, 0);
    }
}

#[test]
fn sse_stream_parses_inline_edge_metadata_tracks_fffd_and_rejects_invalid_utf8() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Request 1: SSE metadata in JSON + explicit \uFFFD character in text
        let (mut s1, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s1);
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"ok\\ufffd\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":2,\"draft_tau\":2.25,\"capsule_epoch\":17,\"gpu_nvml_uj\":90000,\"cpu_rapl_uj\":30000}}\n\n",
            "data: [DONE]\n\n"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sse.len(),
            sse
        );
        s1.write_all(resp.as_bytes()).unwrap();
        s1.flush().unwrap();

        // Request 2: Raw invalid UTF-8 bytes on the wire -> must fail closed!
        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s2);
        let mut bad_resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"choices\":[{\"delta\":{\"content\":\"".to_vec();
        bad_resp.extend_from_slice(&[0xff, 0xfe]);
        bad_resp.extend_from_slice(b"\"}}]}\n\n");
        s2.write_all(&bad_resp).unwrap();
        s2.flush().unwrap();
    });

    let mut client = AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::AuthenticatedMeshHttp {
            endpoint: format!("http://{addr}/v1"),
            bearer_token: bearer_secret("tok"),
        },
        model_id: String::from("acumen-edge"),
        read_timeout_ms: 2_000,
    })
    .unwrap();
    let prompt = StratifiedPrompt::flat(b"s".to_vec(), b"u".to_vec(), 1, vec![], 32, 1);

    let mut saw_sealed = false;
    let meta = client
        .stream_chat(&prompt, |delta| {
            if let ModelStreamDelta::TurnSealed(r) = delta {
                assert_eq!(r.output, StopReason::EndTurn);
                saw_sealed = true;
            }
            Ok(())
        })
        .expect("stream 1 ok");
    assert!(saw_sealed);
    assert_eq!(meta.draft_tau_micro, Some(2_250_000));
    assert_eq!(meta.capsule_epoch, Some(17));
    assert_eq!(meta.gpu_nvml_uj, Some(90_000));
    assert_eq!(meta.cpu_rapl_uj, Some(30_000));
    assert_eq!(meta.utf8_fffd_count, 1);

    let bad_res = client.stream_chat(&prompt, |_| Ok(()));
    assert!(
        bad_res.is_err(),
        "invalid raw UTF-8 wire bytes must fail closed"
    );

    server.join().unwrap();
}

#[test]
fn verify_edge_status_queries_health_and_edge_status_and_enforces_invariants() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // Pair 1: healthy serving edge node
        let (mut h1, _) = listener.accept().unwrap();
        let req_h1 = read_http_request(&mut h1);
        assert!(req_h1.starts_with("GET /health HTTP/1.1\r\n"));
        assert!(req_h1.contains("Authorization: Bearer edge_verify_key\r\n"));
        let hb = r#"{"ok":true,"status":"ok"}"#;
        let hr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            hb.len(),
            hb
        );
        h1.write_all(hr.as_bytes()).unwrap();

        let (mut s1, _) = listener.accept().unwrap();
        let req_s1 = read_http_request(&mut s1);
        assert!(req_s1.starts_with("GET /v1/edge/status HTTP/1.1\r\n"));
        assert!(req_s1.contains("Authorization: Bearer edge_verify_key\r\n"));
        let sb = r#"{"appliance_state":"serving","mesh_bind_scope":"authenticated_mesh","t0_vram_used_mib":3400,"t0_vram_total_mib":4096,"t1_ram_used_mib":4200,"t2_nvme_cold_fetches":12,"t2_queue_slack_skipped":3,"active_capsule_epoch":9,"draft_accepted_tau_micro":2450000,"turn_gpu_nvml_uj":420000,"turn_cpu_rapl_uj":180000}"#;
        let sr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sb.len(),
            sb
        );
        s1.write_all(sr.as_bytes()).unwrap();

        // Pair 2: VRAM headroom < 256 MiB while serving -> MUST fail closed
        let (mut h2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut h2);
        h2.write_all(hr.as_bytes()).unwrap();

        let (mut s2, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s2);
        let bad_vram = r#"{"appliance_state":"serving","t0_vram_used_mib":3950,"t0_vram_total_mib":4096,"t1_ram_used_mib":4200,"t2_nvme_cold_fetches":0,"active_capsule_epoch":9,"draft_accepted_tau_micro":2450000,"turn_gpu_nvml_uj":420000,"turn_cpu_rapl_uj":180000}"#;
        let sr2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_vram.len(),
            bad_vram
        );
        s2.write_all(sr2.as_bytes()).unwrap();

        // Pair 3: JSON null / duplicate key in /v1/edge/status -> MUST fail closed
        let (mut h3, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut h3);
        h3.write_all(hr.as_bytes()).unwrap();

        let (mut s3, _) = listener.accept().unwrap();
        let _ = read_http_request(&mut s3);
        let bad_null = r#"{"appliance_state":"serving","t0_vram_used_mib":3400,"t0_vram_total_mib":4096,"t1_ram_used_mib":null,"t2_nvme_cold_fetches":0,"active_capsule_epoch":9,"draft_accepted_tau_micro":2450000,"turn_gpu_nvml_uj":420000,"turn_cpu_rapl_uj":180000}"#;
        let sr3 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_null.len(),
            bad_null
        );
        s3.write_all(sr3.as_bytes()).unwrap();
    });

    let client = AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::AuthenticatedMeshHttp {
            endpoint: format!("http://{addr}/v1"),
            bearer_token: bearer_secret("edge_verify_key"),
        },
        model_id: String::from("acumen-edge"),
        read_timeout_ms: 2_000,
    })
    .unwrap();

    let report = client.verify_edge_status().expect("healthy edge status");
    assert!(report.health_ok);
    assert!(report.verified);
    assert_eq!(report.appliance_state, "serving");
    assert_eq!(report.t0_vram_used_mib, 3400);
    assert_eq!(report.t0_vram_total_mib, 4096);
    assert_eq!(report.t0_vram_headroom_mib, 696);
    assert_eq!(report.t1_ram_used_mib, 4200);
    assert_eq!(report.t2_nvme_cold_fetches, 12);
    assert_eq!(report.t2_queue_slack_skipped, 3);
    assert_eq!(report.active_capsule_epoch, 9);
    assert_eq!(report.draft_accepted_tau_micro, 2_450_000);
    assert_eq!(report.turn_gpu_nvml_uj, 420_000);
    assert_eq!(report.turn_cpu_rapl_uj, 180_000);
    assert_eq!(report.turn_total_uj, 600_000);

    assert!(
        client.verify_edge_status().is_err(),
        "VRAM headroom < 256 MiB while serving must fail closed"
    );
    assert!(
        client.verify_edge_status().is_err(),
        "JSON null in /v1/edge/status must fail closed"
    );

    server.join().unwrap();
}
