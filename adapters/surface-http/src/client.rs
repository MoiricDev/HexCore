#![forbid(unsafe_code)]

//! Remote [`UnixSurfaceClient`] implementing [`SubmissionPort`] and [`EventStreamPort`]
//! over the `0600` local Unix Domain Socket using `hexcore-protocol` v1.
//!
//! Time complexity: `O(|B|)` JSON frame write/read per RPC call.
//! Space complexity: `O(|B|)` bounded single response line buffer (`<= 8 MiB`).

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hexcore_ports::surface::{
    DeltaBatch, EventStreamPort, InboxLane, QueueDepth, StreamError, Submission, SubmissionError,
    SubmissionKind, SubmissionPort, SubmissionReceipt, SurfaceSnapshot, WorkItemId,
};
use hexcore_protocol::{
    MAX_RESPONSE_LINE_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR, RequestEnvelope, RequestOp,
    ResponseBody, ResponseResult, WireError, WireErrorKind, decode_response, encode_request,
};

use crate::uds_fs::{LineRead, read_uds_line_bounded, validate_sun_path};
use crate::v1_events_map::{extract_park_meta, v1_event_to_port, v1_snapshot_to_port};
use crate::v1_map::{
    port_sub_to_v1, v1_submit_res_to_port, v1_wire_err_to_stream_err, v1_wire_err_to_sub_err,
};

struct V1Stream {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
    buf: Vec<u8>,
}

impl core::fmt::Debug for V1Stream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("V1Stream").finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct V1ConnState {
    io: Option<V1Stream>,
    next_id: u64,
    stream_epoch: Option<String>,
    last_park: Option<(u64, u64, String)>,
}

/// Client adapter implementing [`SubmissionPort`] and [`EventStreamPort`] over UDS v1.
#[derive(Clone, Debug)]
pub struct UnixSurfaceClient {
    socket_path: PathBuf,
    conn: Arc<Mutex<V1ConnState>>,
}

impl UnixSurfaceClient {
    /// Creates a client bound to `socket_path` (`O(1)`).
    #[must_use]
    pub fn new(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            conn: Arc::new(Mutex::new(V1ConnState::default())),
        }
    }

    /// Probes whether the resident daemon socket is reachable (`O(1)`).
    #[must_use]
    pub fn is_reachable(&self) -> bool {
        validate_sun_path(&self.socket_path).is_ok()
            && UnixStream::connect(&self.socket_path).is_ok()
    }

    /// Requests a fresh 6-digit LAN pairing code from the running daemon over v1 (`O(1)`).
    pub fn request_pair_code(&self) -> Result<String, String> {
        let mut st = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        match send_v1_op(&mut st, &self.socket_path, RequestOp::MintPair)? {
            Ok(ResponseResult::MintPair { code, .. }) => Ok(code),
            Ok(other) => Err(format!("unexpected mint_pair response: {other:?}")),
            Err(err) => Err(format!(
                "daemon mint_pair failed ({}): {}",
                err.code().as_str(),
                err.detail.as_deref().unwrap_or("")
            )),
        }
    }
}

fn write_and_read_frame(
    st: &mut V1ConnState,
    op: RequestOp,
) -> Result<Result<ResponseResult, WireError>, String> {
    st.next_id = st.next_id.saturating_add(1);
    let req = RequestEnvelope { id: st.next_id, op };
    let wire_line = encode_request(&req);
    let io_conn = st
        .io
        .as_mut()
        .ok_or_else(|| String::from("UDS client not connected"))?;
    let write_res = io_conn
        .writer
        .write_all(wire_line.as_bytes())
        .and_then(|()| io_conn.writer.write_all(b"\n"))
        .and_then(|()| io_conn.writer.flush());
    if let Err(err) = write_res {
        st.io = None;
        st.stream_epoch = None;
        return Err(format!("UDS write error: {err}"));
    }
    let read_res = read_uds_line_bounded(
        &mut io_conn.reader,
        &mut io_conn.buf,
        MAX_RESPONSE_LINE_BYTES,
    );
    let line = match read_res {
        Ok(LineRead::Line) => String::from_utf8(io_conn.buf.clone())
            .map_err(|e| format!("invalid UTF-8 response from daemon: {e}"))?,
        Ok(LineRead::TooLong) => {
            st.io = None;
            st.stream_epoch = None;
            return Err(String::from("daemon response exceeded 8 MiB limit"));
        }
        Ok(LineRead::Eof | LineRead::Timeout) => {
            st.io = None;
            st.stream_epoch = None;
            return Err(String::from("daemon closed UDS connection"));
        }
        Err(err) => {
            st.io = None;
            st.stream_epoch = None;
            return Err(format!("UDS read error: {err}"));
        }
    };
    let env = decode_response(line.trim()).map_err(|e| format!("invalid v1 response: {e}"))?;
    match env.body {
        ResponseBody::Ok(res) => Ok(Ok(res)),
        ResponseBody::Err(err) => Ok(Err(err)),
    }
}

fn ensure_hello(st: &mut V1ConnState, sock_path: &Path) -> Result<String, String> {
    validate_sun_path(sock_path)?;
    if st.io.is_some()
        && let Some(ref ep) = st.stream_epoch
    {
        return Ok(ep.clone());
    }
    let stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to daemon socket {}: {e}",
            sock_path.display()
        )
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| format!("failed to set UDS read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("failed to set UDS write timeout: {e}"))?;
    let writer = stream
        .try_clone()
        .map_err(|e| format!("failed to clone UDS stream: {e}"))?;
    st.io = Some(V1Stream {
        reader: BufReader::new(stream),
        writer,
        buf: Vec::with_capacity(4096),
    });
    st.stream_epoch = None;

    let hello_op = RequestOp::Hello {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
        client_kind: String::from("hexcore-attach"),
        caps: vec![String::from("soft_interrupt")],
    };
    match write_and_read_frame(st, hello_op)? {
        Ok(ResponseResult::Hello { stream_epoch, .. }) => {
            st.stream_epoch = Some(stream_epoch.clone());
            Ok(stream_epoch)
        }
        Ok(other) => {
            st.io = None;
            Err(format!("unexpected hello response: {other:?}"))
        }
        Err(err) => {
            st.io = None;
            Err(format!(
                "hello rejected ({}): {}",
                err.code().as_str(),
                err.detail.as_deref().unwrap_or("")
            ))
        }
    }
}

fn send_v1_op(
    st: &mut V1ConnState,
    sock_path: &Path,
    op: RequestOp,
) -> Result<Result<ResponseResult, WireError>, String> {
    let _epoch = ensure_hello(st, sock_path)?;
    write_and_read_frame(st, op)
}

impl SubmissionPort for UnixSurfaceClient {
    fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
        let mut st = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut expected_seq = 0u64;
        let mut parked_tool = None;
        if let SubmissionKind::ResolvePark { turn_id, .. } = submission.kind {
            if let Some((tid, seq, ref tool)) = st.last_park
                && tid == turn_id.0
            {
                expected_seq = seq;
                parked_tool = Some(tool.clone());
            } else if let Ok(Ok(res)) = send_v1_op(
                &mut st,
                &self.socket_path,
                RequestOp::Snapshot {
                    work_item_id: submission.work_item_id.0,
                },
            ) && let Ok(out) = v1_snapshot_to_port(res)
            {
                st.stream_epoch = Some(out.stream_epoch);
                if let Some((tid, seq, tool)) = out.park_meta {
                    st.last_park = Some((tid, seq, tool.clone()));
                    if tid == turn_id.0 {
                        expected_seq = seq;
                        parked_tool = Some(tool);
                    }
                }
            }
        }
        let v1_sub = port_sub_to_v1(&submission, expected_seq, parked_tool.as_deref(), true)
            .map_err(SubmissionError::Transport)?;
        match send_v1_op(
            &mut st,
            &self.socket_path,
            RequestOp::Submit { submission: v1_sub },
        )
        .map_err(SubmissionError::Transport)?
        {
            Ok(res) => v1_submit_res_to_port(res),
            Err(err) => Err(v1_wire_err_to_sub_err(err)),
        }
    }

    fn queue_depth(&self, _lane: InboxLane) -> QueueDepth {
        QueueDepth {
            len: 0,
            capacity: 32,
        }
    }
}

impl EventStreamPort for UnixSurfaceClient {
    fn snapshot(&self, work_item_id: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
        let mut st = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        match send_v1_op(
            &mut st,
            &self.socket_path,
            RequestOp::Snapshot {
                work_item_id: work_item_id.0,
            },
        )
        .map_err(StreamError::Transport)?
        {
            Ok(res) => {
                let out = v1_snapshot_to_port(res)?;
                st.stream_epoch = Some(out.stream_epoch);
                if let Some(pm) = out.park_meta {
                    st.last_park = Some(pm);
                }
                Ok(out.snap)
            }
            Err(err) => Err(v1_wire_err_to_stream_err(work_item_id, err)),
        }
    }

    fn poll_deltas(
        &mut self,
        work_item_id: WorkItemId,
        since_seq: u64,
        max_batch: usize,
    ) -> Result<DeltaBatch, StreamError> {
        let mut st = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = ensure_hello(&mut st, &self.socket_path).map_err(StreamError::Transport)?;
        let op = RequestOp::PollDeltas {
            work_item_id: work_item_id.0,
            since_seq,
            stream_epoch: epoch,
            max_batch: (max_batch as u32).clamp(1, 256),
            wait_ms: None,
        };
        match write_and_read_frame(&mut st, op).map_err(StreamError::Transport)? {
            Ok(ResponseResult::PollDeltasEvents { head_seq, events }) => {
                for ev in &events {
                    if let Some(pm) = extract_park_meta(ev) {
                        st.last_park = Some(pm);
                    }
                }
                Ok(DeltaBatch::Events {
                    events: events.iter().filter_map(v1_event_to_port).collect(),
                    head_seq,
                })
            }
            Ok(ResponseResult::PollDeltasSnapshotRequired {
                earliest_retained_seq,
                head_seq,
            }) => Ok(DeltaBatch::SnapshotRequired {
                earliest_retained_seq,
                head_seq,
            }),
            Ok(other) => Err(StreamError::Transport(format!(
                "unexpected poll_deltas response: {other:?}"
            ))),
            Err(WireError {
                kind: WireErrorKind::StreamEpochChanged { stream_epoch },
                ..
            }) => {
                st.stream_epoch = Some(stream_epoch);
                Ok(DeltaBatch::SnapshotRequired {
                    earliest_retained_seq: 0,
                    head_seq: 0,
                })
            }
            Err(err) => Err(v1_wire_err_to_stream_err(work_item_id, err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    use hexcore_ports::surface::{
        BoundedSurfaceQueue, InboxLane, QueueDepth, RequestId, SubmissionKind, SurfaceEvent, TurnId,
    };
    use hexcore_protocol::{EventPayload, Lane, SequencedEvent as V1Ev, TurnLifecycleStatus};

    use super::*;
    use crate::auth::PairingAuth;
    use crate::server::{StaticWebAsset, SurfaceDaemonConfig, SurfaceDaemonHandle};
    use crate::uds_v1::ProtocolV1Port;

    #[derive(Clone)]
    struct SharedQueueHandle(Arc<Mutex<BoundedSurfaceQueue>>);

    impl SubmissionPort for SharedQueueHandle {
        fn submit(&mut self, submission: Submission) -> Result<SubmissionReceipt, SubmissionError> {
            self.0.lock().unwrap().submit(submission)
        }

        fn queue_depth(&self, lane: InboxLane) -> QueueDepth {
            self.0.lock().unwrap().queue_depth(lane)
        }
    }

    impl EventStreamPort for SharedQueueHandle {
        fn snapshot(&self, work_item_id: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
            self.0.lock().unwrap().snapshot(work_item_id)
        }

        fn poll_deltas(
            &mut self,
            work_item_id: WorkItemId,
            since_seq: u64,
            max_batch: usize,
        ) -> Result<DeltaBatch, StreamError> {
            self.0
                .lock()
                .unwrap()
                .poll_deltas(work_item_id, since_seq, max_batch)
        }
    }

    struct TestV1Port(SharedQueueHandle);

    impl ProtocolV1Port for TestV1Port {
        fn dispatch_v1(
            &self,
            _client_id: Option<&str>,
            op: &RequestOp,
        ) -> Option<Result<ResponseResult, WireError>> {
            let epoch = String::from("0123456789abcdef0123456789abcdef");
            match op {
                RequestOp::Hello { .. } => Some(Ok(ResponseResult::Hello {
                    client_id: String::from("c-1"),
                    server_major: 1,
                    server_minor: 0,
                    stream_epoch: epoch,
                    server_caps: vec![String::from("soft_interrupt")],
                    active_work_item_id: 1,
                    head_seq: BTreeMap::from([(1, 1)]),
                })),
                RequestOp::PollDeltas {
                    work_item_id,
                    since_seq,
                    max_batch,
                    ..
                } => {
                    let batch = self
                        .0
                        .0
                        .lock()
                        .unwrap()
                        .poll_deltas(WorkItemId(*work_item_id), *since_seq, *max_batch as usize)
                        .expect("poll");
                    let res = match batch {
                        DeltaBatch::Events { events, head_seq } => {
                            ResponseResult::PollDeltasEvents {
                                head_seq,
                                events: events
                                    .into_iter()
                                    .map(|ev| V1Ev {
                                        seq: ev.seq,
                                        work_item_id: ev.work_item_id.0,
                                        payload: match ev.payload {
                                            SurfaceEvent::TextDelta { turn_id, delta } => {
                                                EventPayload::TextDelta {
                                                    turn_id: turn_id.0,
                                                    delta,
                                                }
                                            }
                                            _ => EventPayload::Gated,
                                        },
                                    })
                                    .collect(),
                            }
                        }
                        DeltaBatch::SnapshotRequired {
                            earliest_retained_seq,
                            head_seq,
                        } => ResponseResult::PollDeltasSnapshotRequired {
                            earliest_retained_seq,
                            head_seq,
                        },
                    };
                    Some(Ok(res))
                }
                RequestOp::Snapshot { work_item_id } => Some(Ok(ResponseResult::Snapshot {
                    snapshot_seq: 1,
                    stream_epoch: epoch,
                    work_item_id: *work_item_id,
                    turn_status: TurnLifecycleStatus::Idle,
                    active_head: None,
                    visible_records: Vec::new(),
                    in_flight: None,
                    parked: None,
                })),
                RequestOp::Submit { submission } => {
                    let mut q = self.0.0.lock().unwrap();
                    let port_sub = Submission {
                        request_id: RequestId(submission.request_id),
                        work_item_id: WorkItemId(submission.work_item_id),
                        kind: SubmissionKind::new_turn("from attached tui"),
                    };
                    let rec = q.submit(port_sub).expect("submit");
                    Some(Ok(ResponseResult::Submit {
                        request_id: rec.request_id.0,
                        accepted_seq: rec.accepted_seq,
                        lane: match rec.lane {
                            InboxLane::ImmediateTurn => Lane::Immediate,
                            InboxLane::Steer => Lane::Steer,
                            InboxLane::FollowUp => Lane::Followup,
                            InboxLane::Control => Lane::Control,
                        },
                    }))
                }
                _ => None,
            }
        }
    }

    fn private_test_sock_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hexcore-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        dir
    }

    #[test]
    fn uds_client_and_http_pairing_endpoints_round_trip_over_live_daemon() {
        let wid = WorkItemId(1);
        let shared = SharedQueueHandle(Arc::new(Mutex::new(BoundedSurfaceQueue::new(wid, 8, 32))));
        shared
            .0
            .lock()
            .unwrap()
            .push_event(SurfaceEvent::TextDelta {
                turn_id: TurnId(1),
                delta: String::from("hello over daemon wire"),
            });

        let sock_dir = private_test_sock_dir("uds-test");
        let sock_path = sock_dir.join("daemon.sock");
        let auth = Arc::new(PairingAuth::new([0x99; 32], true));
        let mut assets = BTreeMap::new();
        assets.insert(
            String::from("/tokens.css"),
            StaticWebAsset {
                content_type: String::from("text/css"),
                body: b":root{}".to_vec(),
            },
        );

        let v1_port = Arc::new(TestV1Port(shared.clone()));
        let mut daemon = SurfaceDaemonHandle::start_v1(
            SurfaceDaemonConfig {
                unix_socket_path: Some(sock_path.clone()),
                tcp_bind_addr: Some(String::from("127.0.0.1:0")),
                auth: Arc::clone(&auth),
                static_assets: assets,
                render_index_html: Arc::new(|| String::from("<html>HexCore</html>")),
            },
            shared.clone(),
            v1_port,
        )
        .expect("daemon start");

        // 1. UnixSurfaceClient implements SubmissionPort + EventStreamPort over v1
        let mut uds = UnixSurfaceClient::new(&sock_path);
        assert!(uds.is_reachable());
        let receipt = uds
            .submit(Submission {
                request_id: RequestId(77),
                work_item_id: wid,
                kind: SubmissionKind::new_turn("from attached tui"),
            })
            .expect("UDS submit");
        assert_eq!(receipt.lane, InboxLane::ImmediateTurn);

        let batch = uds.poll_deltas(wid, 0, 16).expect("UDS poll_deltas");
        assert!(matches!(batch, DeltaBatch::Events { ref events, .. } if events.len() == 1));

        // 2. Mint 6-digit pairing code over v1 UDS, verify HTTP 401 without token & 303 + 200 with pairing!
        let code = uds.request_pair_code().expect("mint_pair_code");
        let tcp_addr = daemon.endpoints().tcp_addr.expect("bound tcp");

        let mut unauth = TcpStream::connect(tcp_addr).unwrap();
        unauth
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut unauth_resp = String::new();
        unauth.read_to_string(&mut unauth_resp).unwrap();
        assert!(unauth_resp.starts_with("HTTP/1.1 401"));

        let mut pair_conn = TcpStream::connect(tcp_addr).unwrap();
        write!(
            pair_conn,
            "GET /pair?code={code} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut pair_resp = String::new();
        pair_conn.read_to_string(&mut pair_resp).unwrap();
        assert!(pair_resp.starts_with("HTTP/1.1 303"));
        let cookie_tok = pair_resp
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: hx_session="))
            .and_then(|v| v.split(';').next())
            .expect("hx_session cookie")
            .to_owned();

        let mut authed = TcpStream::connect(tcp_addr).unwrap();
        write!(
            authed,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {cookie_tok}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut authed_resp = String::new();
        authed.read_to_string(&mut authed_resp).unwrap();
        assert!(authed_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(authed_resp.contains("<html>HexCore</html>"));

        daemon.shutdown();
        let _ = fs::remove_dir_all(&sock_dir);
    }

    fn raw_http(addr: std::net::SocketAddr, request: &str) -> String {
        let mut conn = TcpStream::connect(addr).unwrap();
        let _ = conn.write_all(request.as_bytes());
        let mut resp = String::new();
        let _ = conn.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn tokenless_loopback_daemon_refuses_foreign_host_cross_origin_and_oversized_requests() {
        let wid = WorkItemId(1);
        let shared = SharedQueueHandle(Arc::new(Mutex::new(BoundedSurfaceQueue::new(wid, 8, 32))));
        let sock_dir = private_test_sock_dir("csrf-test");
        let sock_path = sock_dir.join("daemon.sock");
        let mut daemon = SurfaceDaemonHandle::start(
            SurfaceDaemonConfig {
                unix_socket_path: Some(sock_path),
                tcp_bind_addr: Some(String::from("127.0.0.1:0")),
                auth: Arc::new(PairingAuth::new([0x55; 32], false)),
                static_assets: BTreeMap::new(),
                render_index_html: Arc::new(|| String::from("<html>HexCore</html>")),
            },
            shared,
        )
        .expect("daemon start");
        let addr = daemon.endpoints().tcp_addr.expect("bound tcp");

        let ok = raw_http(addr, &format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n"));
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");

        // DNS rebinding: attacker-controlled hostname resolving to 127.0.0.1.
        let rebind = raw_http(addr, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n");
        assert!(rebind.starts_with("HTTP/1.1 403"), "{rebind}");

        // CSRF: cross-origin "simple" POST from a web page to the loopback daemon.
        let csrf = raw_http(
            addr,
            &format!(
                "POST /api/v1/submit HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        );
        assert!(csrf.starts_with("HTTP/1.1 403"), "{csrf}");

        let big = raw_http(
            addr,
            &format!(
                "POST /api/v1/submit HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 999999999\r\n\r\n"
            ),
        );
        assert!(big.starts_with("HTTP/1.1 413"), "{big}");

        // Unbounded request line must drop the connection without a response.
        let long = raw_http(
            addr,
            &format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(64 * 1024)),
        );
        assert!(long.is_empty(), "{long}");

        daemon.shutdown();
        let _ = fs::remove_dir_all(&sock_dir);
    }

    #[test]
    fn client_rejects_overlong_sun_path_before_connect() {
        let long_sock = PathBuf::from(format!("/{}/daemon.sock", "x".repeat(100)));
        let mut client = UnixSurfaceClient::new(&long_sock);
        assert!(!client.is_reachable());
        let err = client.snapshot(WorkItemId(1)).unwrap_err();
        let StreamError::Transport(msg) = err else {
            panic!("expected transport error, got {err:?}");
        };
        assert!(msg.contains("108"), "{msg}");
        assert!(msg.contains("daemon.sock"), "{msg}");
        let sub_err = client
            .submit(Submission {
                request_id: RequestId(1),
                work_item_id: WorkItemId(1),
                kind: SubmissionKind::new_turn("hi"),
            })
            .unwrap_err();
        assert!(matches!(sub_err, SubmissionError::Transport(m) if m.contains("108")));
    }
}
