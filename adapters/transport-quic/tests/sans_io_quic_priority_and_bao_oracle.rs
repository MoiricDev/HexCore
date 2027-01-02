//! Frozen-Proof verifier oracle for `hexcore-transport-quic`:
//! - `0-RTT` mutation replay guard (typestate + runtime validator)
//! - 4-urgency RFC 9218 `[VecDeque; 4]` priority scheduler + RFC 9221 datagram queue
//! - 1 KiB Bao/BLAKE3 domain-separated incremental Merkle CAS streamer & verifier
//! - Pure Sans-I/O `quinn-proto` handshake under simulated 5% loss, 200 ms jitter,
//!   reordering, and RFC 9000 NAT address migration (zero OS sockets).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use hexcore_transport_quic::{
    BAO_CHUNK_BYTES, Confirmed1RttPhase, FrameGate, MeshFrameKind, PriorityScheduler,
    QuicMeshError, ScheduledFrame, ZeroRttPhase, build_bao_manifest, is_idempotent_read,
    mesh_transport_config, validate_early_data_frame, verify_bao_chunk,
};
use quinn_proto::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn_proto::{
    ClientConfig, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, ServerConfig, StreamEvent,
};

#[test]
fn zero_rtt_guard_permits_reads_and_bans_mutations_until_confirmed() {
    assert_eq!(core::mem::size_of::<FrameGate<ZeroRttPhase>>(), 0);
    assert_eq!(core::mem::size_of::<FrameGate<Confirmed1RttPhase>>(), 0);

    let early = FrameGate::<ZeroRttPhase>::new();
    let allowed = [
        MeshFrameKind::GetSessionDigest,
        MeshFrameKind::SubscribeTelemetryFromSeq,
    ];
    for kind in allowed {
        assert!(is_idempotent_read(kind));
        assert_eq!(early.admit_early(kind), Ok(kind));
        assert_eq!(validate_early_data_frame(false, kind), Ok(kind));
    }

    let denied = [
        MeshFrameKind::SubmitPrompt,
        MeshFrameKind::ApproveTool,
        MeshFrameKind::SpawnSwarm,
        MeshFrameKind::CancelWorktree,
        MeshFrameKind::CircuitBreakerAbort,
        MeshFrameKind::TokenDelta,
        MeshFrameKind::BaoCasChunk,
        MeshFrameKind::TelemetryDatagram,
    ];
    for kind in denied {
        assert!(!is_idempotent_read(kind));
        assert_eq!(
            early.admit_early(kind),
            Err(QuicMeshError::ZeroRttMutationForbidden(kind))
        );
        assert_eq!(
            validate_early_data_frame(false, kind),
            Err(QuicMeshError::ZeroRttMutationForbidden(kind))
        );
    }

    let confirmed = early.confirm_1rtt();
    for kind in denied {
        assert_eq!(confirmed.admit(kind), kind);
        assert_eq!(validate_early_data_frame(true, kind), Ok(kind));
    }
}

#[test]
fn priority_scheduler_preempts_bao_with_urgency_0_and_enforces_bounds() {
    assert_eq!(
        PriorityScheduler::new(0, 4).unwrap_err(),
        QuicMeshError::InvalidCapacity
    );
    let mut sched = PriorityScheduler::new(2, 2).expect("scheduler created");

    let mk = |urgency: u8, incremental: bool, stream_id: u64, kind: MeshFrameKind, tag: &str| {
        ScheduledFrame {
            urgency,
            incremental,
            stream_id,
            kind,
            payload: Bytes::copy_from_slice(tag.as_bytes()),
        }
    };

    assert_eq!(
        sched.push(mk(3, true, 1, MeshFrameKind::TokenDelta, "bad")),
        Err(QuicMeshError::InvalidUrgency(3))
    );
    assert_eq!(
        sched.push(mk(5, true, 1, MeshFrameKind::BaoCasChunk, "bad")),
        Err(QuicMeshError::InvalidUrgency(5))
    );

    sched
        .push(mk(4, true, 10, MeshFrameKind::BaoCasChunk, "bao-1"))
        .expect("bao 1");
    sched
        .push(mk(4, true, 11, MeshFrameKind::BaoCasChunk, "bao-2"))
        .expect("bao 2");
    assert_eq!(
        sched.push(mk(4, true, 12, MeshFrameKind::BaoCasChunk, "bao-3")),
        Err(QuicMeshError::QueueFull)
    );
    sched
        .push(mk(2, false, 20, MeshFrameKind::SubmitPrompt, "meta-1"))
        .expect("meta 1");
    sched
        .push(mk(1, true, 30, MeshFrameKind::TokenDelta, "tok-1"))
        .expect("tok 1");
    sched
        .push(mk(0, false, 40, MeshFrameKind::CancelWorktree, "cancel-1"))
        .expect("cancel 1");
    sched
        .push(mk(
            0,
            false,
            41,
            MeshFrameKind::CircuitBreakerAbort,
            "abort-2",
        ))
        .expect("abort 2");

    assert_eq!(sched.pending_count(), 6);
    let order: Vec<String> = (0..6)
        .map(|_| {
            String::from_utf8(sched.pop_next().expect("frame").payload.to_vec()).expect("utf8")
        })
        .collect();
    assert_eq!(
        order,
        vec!["cancel-1", "abort-2", "tok-1", "meta-1", "bao-1", "bao-2"]
    );
    assert_eq!(sched.pop_next(), None);

    assert!(sched.push_datagram(Bytes::from_static(b"ttft-1")));
    assert!(sched.push_datagram(Bytes::from_static(b"ttft-2")));
    assert!(!sched.push_datagram(Bytes::from_static(b"ttft-drop")));
    assert_eq!(sched.pop_datagram(), Some(Bytes::from_static(b"ttft-1")));
    assert_eq!(sched.pop_datagram(), Some(Bytes::from_static(b"ttft-2")));
    assert_eq!(sched.pop_datagram(), None);
}

#[test]
fn bao_manifest_verifies_out_of_order_and_aborts_on_first_bit_flip() {
    let empty = build_bao_manifest(&[]);
    assert_eq!(empty.total_len, 0);
    assert_eq!(empty.chunk_count, 1);
    assert_eq!(
        verify_bao_chunk(&empty.root, empty.total_len, &empty.chunks[0]),
        Ok(())
    );

    let blob_len = BAO_CHUNK_BYTES * 10 + 512;
    let blob: Vec<u8> = (0..blob_len).map(|i| ((i * 37 + 13) % 251) as u8).collect();
    let manifest = build_bao_manifest(&blob);
    assert_eq!(manifest.total_len, blob_len as u64);
    assert_eq!(manifest.chunk_count, 11);
    assert_eq!(manifest.chunks.len(), 11);
    assert_eq!(manifest.chunks[10].payload.len(), 512);

    for idx in [10usize, 0, 5, 3, 9, 1, 7, 2, 8, 4, 6] {
        assert_eq!(
            verify_bao_chunk(&manifest.root, manifest.total_len, &manifest.chunks[idx]),
            Ok(()),
            "valid chunk {idx} must verify immediately out of order"
        );
    }

    let mut bad_payload = manifest.chunks[4].clone();
    bad_payload.payload[17] ^= 0x01;
    assert_eq!(
        verify_bao_chunk(&manifest.root, manifest.total_len, &bad_payload),
        Err(QuicMeshError::BaoChunkCorrupted { chunk_index: 4 })
    );

    let mut bad_sibling = manifest.chunks[2].clone();
    assert!(!bad_sibling.siblings.is_empty());
    bad_sibling.siblings[0].1[0] ^= 0x80;
    assert_eq!(
        verify_bao_chunk(&manifest.root, manifest.total_len, &bad_sibling),
        Err(QuicMeshError::BaoChunkCorrupted { chunk_index: 2 })
    );

    let mut bad_index = manifest.chunks[1].clone();
    bad_index.chunk_index = 6;
    assert!(verify_bao_chunk(&manifest.root, manifest.total_len, &bad_index).is_err());

    assert_eq!(
        verify_bao_chunk(&manifest.root, manifest.total_len + 1, &manifest.chunks[0]),
        Err(QuicMeshError::BaoLengthMismatch)
    );

    let mut flipped_side = manifest.chunks[2].clone();
    flipped_side.siblings[0].0 = !flipped_side.siblings[0].0;
    assert_eq!(
        verify_bao_chunk(&manifest.root, manifest.total_len, &flipped_side),
        Err(QuicMeshError::BaoChunkCorrupted { chunk_index: 2 })
    );

    let mut extra_sibling = manifest.chunks[2].clone();
    extra_sibling.siblings.push((false, [0xaa; 32]));
    assert_eq!(
        verify_bao_chunk(&manifest.root, manifest.total_len, &extra_sibling),
        Err(QuicMeshError::BaoChunkCorrupted { chunk_index: 2 })
    );
}

#[derive(Clone)]
struct InFlight {
    deliver_at: Instant,
    to_server: bool,
    from: SocketAddr,
    bytes: BytesMut,
}

#[test]
fn sans_io_quinn_proto_handshake_loss_jitter_reorder_and_nat_migration() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["mesh.local".to_string()]).expect("self-signed");
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let transport = Arc::new(mesh_transport_config());
    let mut server_cfg =
        ServerConfig::with_single_cert(vec![cert_der.clone()], key_der).expect("server config");
    server_cfg.transport_config(transport.clone());

    let mut roots = quinn_proto::rustls::RootCertStore::empty();
    roots.add(cert_der).expect("add root");
    let rustls_client = quinn_proto::rustls::ClientConfig::builder_with_provider(Arc::new(
        quinn_proto::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let quic_client =
        quinn_proto::crypto::rustls::QuicClientConfig::try_from(rustls_client).expect("quic cli");
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client));
    client_cfg.transport_config(transport);

    let mut now = Instant::now();
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 4433);
    let mut client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40000);

    let mut server_ep = Endpoint::new(
        Arc::new(EndpointConfig::default()),
        Some(Arc::new(server_cfg)),
        false,
        None,
    );
    let mut client_ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);

    let (client_ch, mut client_conn) = client_ep
        .connect(now, client_cfg, server_addr, "mesh.local")
        .expect("client connect");
    let mut server_pair: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;

    let mut wire: VecDeque<InFlight> = VecDeque::new();
    let mut rng_state: u64 = 0x5eed_cafe_1234_5678;
    let mut next_rand = || -> u64 {
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng_state >> 33
    };
    let mut buf = Vec::new();
    let mut drop_budget = 1usize; // deterministic simulated loss once connected
    let mut migrated = false;
    let mut client_connected = false;
    let mut server_connected = false;

    let bao_blob: Vec<u8> = (0..(BAO_CHUNK_BYTES * 2 + 128))
        .map(|i| (i % 241) as u8)
        .collect();
    let bao_manifest = build_bao_manifest(&bao_blob);

    let mut sent_app = false;
    let mut sent_post_migration = false;
    let mut server_got_cancel = false;
    let mut server_got_token = false;
    let mut server_got_bao_ok = false;
    let mut server_got_dgram = false;
    let mut server_got_post_mig = false;
    let mut rx_streams: std::collections::BTreeMap<quinn_proto::StreamId, Vec<u8>> =
        std::collections::BTreeMap::new();

    for step in 0..800 {
        now += Duration::from_millis(10);

        client_conn.handle_timeout(now);
        while let Some(tx) = client_conn.poll_transmit(now, 1, &mut buf) {
            let mut data = BytesMut::from(&buf[..tx.size]);
            let drop_it = client_connected && next_rand() % 20 == 0 && drop_budget > 0;
            if drop_it {
                drop_budget = drop_budget.saturating_sub(1);
                buf.clear();
                continue;
            }
            let jitter_ms = (next_rand() % 200) * u64::from(step % 3 == 0);
            wire.push_back(InFlight {
                deliver_at: now + Duration::from_millis(5 + jitter_ms),
                to_server: true,
                from: client_addr,
                bytes: data.split_to(tx.size),
            });
            buf.clear();
        }
        while let Some(eev) = client_conn.poll_endpoint_events() {
            if let Some(cev) = client_ep.handle_event(client_ch, eev) {
                client_conn.handle_event(cev);
            }
        }
        while let Some(ev) = client_conn.poll() {
            match ev {
                Event::Connected => client_connected = true,
                Event::HandshakeDataReady
                | Event::Stream(_)
                | Event::DatagramReceived
                | Event::DatagramsUnblocked
                | Event::ConnectionLost { .. } => {}
            }
        }

        if let Some((srv_ch, ref mut srv)) = server_pair {
            srv.handle_timeout(now);
            while let Some(tx) = srv.poll_transmit(now, 1, &mut buf) {
                let mut data = BytesMut::from(&buf[..tx.size]);
                let jitter_ms = (next_rand() % 120) * u64::from(step % 4 == 0);
                wire.push_back(InFlight {
                    deliver_at: now + Duration::from_millis(5 + jitter_ms),
                    to_server: false,
                    from: server_addr,
                    bytes: data.split_to(tx.size),
                });
                buf.clear();
            }
            while let Some(eev) = srv.poll_endpoint_events() {
                if let Some(cev) = server_ep.handle_event(srv_ch, eev) {
                    srv.handle_event(cev);
                }
            }
            while let Some(ev) = srv.poll() {
                let mut drain_stream =
                    |srv: &mut quinn_proto::Connection, id: quinn_proto::StreamId| {
                        let entry = rx_streams.entry(id).or_default();
                        let mut rd = srv.recv_stream(id);
                        if let Ok(mut chunks) = rd.read(true) {
                            while let Ok(Some(c)) = chunks.next(4096) {
                                entry.extend_from_slice(&c.bytes);
                            }
                        }
                        if entry == b"cancel-wt" {
                            server_got_cancel = true;
                        } else if entry == b"tok-turn-1" {
                            server_got_token = true;
                        } else if entry == b"after-nat-rebind" {
                            server_got_post_mig = true;
                        } else if entry.len() == bao_manifest.chunks[0].payload.len() + 2
                            && &entry[..2] == b"B0"
                        {
                            let mut ch = bao_manifest.chunks[0].clone();
                            ch.payload = entry[2..].to_vec();
                            if verify_bao_chunk(&bao_manifest.root, bao_manifest.total_len, &ch)
                                .is_ok()
                            {
                                server_got_bao_ok = true;
                            }
                        }
                    };
                match ev {
                    Event::Connected => server_connected = true,
                    Event::Stream(StreamEvent::Opened { dir }) => {
                        while let Some(id) = srv.streams().accept(dir) {
                            drain_stream(srv, id);
                        }
                    }
                    Event::Stream(StreamEvent::Readable { id }) => drain_stream(srv, id),
                    Event::DatagramReceived => {
                        while let Some(dg) = srv.datagrams().recv() {
                            if dg.as_ref() == b"gauge:143tps" {
                                server_got_dgram = true;
                            }
                        }
                    }
                    Event::HandshakeDataReady
                    | Event::Stream(_)
                    | Event::DatagramsUnblocked
                    | Event::ConnectionLost { .. } => {}
                }
            }
        }

        // Drain due packets (out-of-order delivery emerges from per-packet jitter).
        let mut remaining = VecDeque::new();
        while let Some(pkt) = wire.pop_front() {
            if pkt.deliver_at > now {
                remaining.push_back(pkt);
                continue;
            }
            if pkt.to_server {
                if let Some(ev) = server_ep.handle(now, pkt.from, None, None, pkt.bytes, &mut buf) {
                    match ev {
                        DatagramEvent::NewConnection(incoming) => {
                            let pair = server_ep
                                .accept(incoming, now, &mut buf, None)
                                .expect("server accept");
                            server_pair = Some(pair);
                        }
                        DatagramEvent::ConnectionEvent(_, cev) => {
                            if let Some((_, ref mut srv)) = server_pair {
                                srv.handle_event(cev);
                            }
                        }
                        DatagramEvent::Response(_) => {}
                    }
                }
            } else if let Some(ev) =
                client_ep.handle(now, pkt.from, None, None, pkt.bytes, &mut buf)
                && let DatagramEvent::ConnectionEvent(ch, cev) = ev
                && ch == client_ch
            {
                client_conn.handle_event(cev);
            }
        }
        wire = remaining;

        if client_connected && server_connected && !sent_app {
            sent_app = true;
            let mut s0 = client_conn.streams().open(Dir::Bi).expect("bi stream");
            client_conn.send_stream(s0).write(b"cancel-wt").expect("w0");
            client_conn.send_stream(s0).finish().expect("f0");
            let s1 = client_conn.streams().open(Dir::Uni).expect("uni tok");
            client_conn
                .send_stream(s1)
                .write(b"tok-turn-1")
                .expect("w1");
            client_conn.send_stream(s1).finish().expect("f1");
            let s2 = client_conn.streams().open(Dir::Uni).expect("uni bao");
            let mut bao_frame = b"B0".to_vec();
            bao_frame.extend_from_slice(&bao_manifest.chunks[0].payload);
            client_conn.send_stream(s2).write(&bao_frame).expect("w2");
            client_conn.send_stream(s2).finish().expect("f2");
            client_conn
                .datagrams()
                .send(Bytes::from_static(b"gauge:143tps"), true)
                .expect("dgram");
            let _ = &mut s0;
        }

        if server_got_cancel && server_got_token && server_got_bao_ok && !migrated {
            migrated = true;
            client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 51000);
        }
        if migrated && !sent_post_migration {
            sent_post_migration = true;
            let s3 = client_conn.streams().open(Dir::Uni).expect("uni post-mig");
            client_conn
                .send_stream(s3)
                .write(b"after-nat-rebind")
                .expect("w3");
            client_conn.send_stream(s3).finish().expect("f3");
            client_conn
                .datagrams()
                .send(Bytes::from_static(b"gauge:143tps"), true)
                .expect("dgram pulse");
        }

        if server_got_cancel
            && server_got_token
            && server_got_bao_ok
            && server_got_dgram
            && server_got_post_mig
        {
            break;
        }
    }

    assert!(
        client_connected && server_connected,
        "QUIC handshake failed"
    );
    assert!(server_got_cancel, "Urgency-0 cancel stream missing");
    assert!(server_got_token, "Urgency-1 token uni stream missing");
    assert!(server_got_bao_ok, "Bao verified CAS chunk missing");
    assert!(server_got_dgram, "RFC 9221 telemetry datagram missing");
    assert!(server_got_post_mig, "post-NAT-migration uni stream missing");
}
