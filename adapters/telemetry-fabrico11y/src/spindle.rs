//! Non-blocking bounded-channel [`DirectSpindleSink`] (`SyncSender::try_send`, `C = 1,024`).
//!
//! Time complexity: `O(1)` caller enqueue via `SyncSender::try_send`; `O(B)` writer frame I/O.
//! Space complexity: `O(C * B_max)` bounded by `DEFAULT_PIPELINE_CAPACITY`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexcore_ports::telemetry::{
    CustodyReceipt, SessionObservation, TelemetryErrorCode, TelemetryPort, TelemetrySinkError,
    ToolObservation, TurnObservation,
};

use crate::encode::{
    encode_metric_json, encode_session_log_json, encode_session_trace_json,
    encode_stored_observation_v2, encode_tool_log_json, encode_tool_trace_json,
    encode_turn_log_json, encode_turn_metrics_json,
};
use crate::transport::{SpindleFrameTransport, UnixSpindleTransport, validate_spindle_socket_path};

/// Default bounded pipeline queue capacity between the agent loop and writer thread.
pub const DEFAULT_PIPELINE_CAPACITY: usize = 1_024;

enum PipelineMsg {
    Record {
        sequence: u64,
        timestamp_ns: u64,
        data_json: String,
    },
    Flush(SyncSender<Result<u64, String>>),
    Shutdown,
}

/// Non-blocking bounded-channel [`TelemetryPort`] writing binary-framed `StoredObservation` v2
/// directly to FabricO11y Spindle over `UnixStream` (zero child-process spawning).
pub struct DirectSpindleSink {
    tx: Option<SyncSender<PipelineMsg>>,
    worker: Option<JoinHandle<()>>,
    socket: PathBuf,
    queued_seq: AtomicU64,
    dropped_backpressure: AtomicU64,
    last_error: Arc<Mutex<Option<String>>>,
}

impl DirectSpindleSink {
    /// Connects directly to a local Spindle Unix socket (`O(D)` path check + `O(1)` connect).
    pub fn connect(socket: &Path, producer: &str) -> Result<Self, String> {
        validate_spindle_socket_path(socket)?;
        let transport = UnixSpindleTransport::connect(socket)?;
        Ok(Self::with_transport(
            Box::new(transport),
            socket.to_path_buf(),
            producer,
            DEFAULT_PIPELINE_CAPACITY,
        ))
    }

    /// Constructs a sink over an explicit [`SpindleFrameTransport`] and bounded channel (`O(C)` space).
    #[must_use]
    pub fn with_transport(
        transport: Box<dyn SpindleFrameTransport>,
        socket: PathBuf,
        producer: &str,
        capacity: usize,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<PipelineMsg>(capacity.max(1));
        let last_error = Arc::new(Mutex::new(None));
        let err_ref = Arc::clone(&last_error);
        let producer_owned = producer.to_owned();
        let generation = format!("hexcore-{}", std::process::id());
        let worker = thread::spawn(move || {
            run_writer_loop(transport, rx, err_ref, producer_owned, generation);
        });
        Self {
            tx: Some(tx),
            worker: Some(worker),
            socket,
            queued_seq: AtomicU64::new(0),
            dropped_backpressure: AtomicU64::new(0),
            last_error,
        }
    }

    /// Returns the configured Spindle Unix socket path (`O(1)`).
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Returns total observations dropped due to bounded-channel backpressure (`O(1)`).
    #[must_use]
    pub fn dropped_backpressure(&self) -> u64 {
        self.dropped_backpressure.load(Ordering::Relaxed)
    }

    /// Enqueues a flat FabricO11y `Data::JsonLog` observation carrying sovereign telemetry fields
    /// (`acumen.*`, `hexcore.*`) non-blockingly (`O(F)` encoding, `O(1)` caller `try_send`).
    pub fn record_sovereign_json_log(
        &self,
        str_fields: &[(&str, &str)],
        u64_fields: &[(&str, u64)],
    ) -> CustodyReceipt {
        self.record_sovereign_json_log_with_f64(str_fields, u64_fields, &[])
    }

    /// Enqueues a flat FabricO11y `Data::JsonLog` observation with string, `u64`, and finite `f64`
    /// fields (e.g. `energy.joules_per_token`, `energy.joules_per_warrant`) (`O(F)` encoding, `O(1)` enqueue).
    pub fn record_sovereign_json_log_with_f64(
        &self,
        str_fields: &[(&str, &str)],
        u64_fields: &[(&str, u64)],
        f64_fields: &[(&str, f64)],
    ) -> CustodyReceipt {
        let total = str_fields.len() + u64_fields.len() + f64_fields.len();
        if total == 0 || total > crate::encode::MAX_JSON_LOG_FIELDS {
            return err_receipt(format!(
                "sovereign json_log field count {total} out of 1..={}",
                crate::encode::MAX_JSON_LOG_FIELDS
            ));
        }
        let mut out = String::with_capacity(256 + total * 24);
        out.push_str("{\"kind\":\"json_log\",\"fields\":{");
        let mut first = true;
        for &(k, v) in str_fields {
            if !first {
                out.push(',');
            }
            first = false;
            hexcore_ports::json::push_json_escaped(&mut out, k);
            out.push(':');
            hexcore_ports::json::push_json_escaped(&mut out, v);
        }
        for &(k, v) in u64_fields {
            if !first {
                out.push(',');
            }
            first = false;
            hexcore_ports::json::push_json_escaped(&mut out, k);
            out.push(':');
            out.push_str(&v.to_string());
        }
        for &(k, v) in f64_fields {
            if !v.is_finite() {
                return err_receipt(format!("non-finite f64 field `{k}` in sovereign json_log"));
            }
            if !first {
                out.push(',');
            }
            first = false;
            hexcore_ports::json::push_json_escaped(&mut out, k);
            out.push(':');
            out.push_str(&format!("{v:.6}"));
        }
        out.push_str("}}");
        self.enqueue_data(out)
    }

    fn enqueue_data(&self, data_json: String) -> CustodyReceipt {
        let seq = self.queued_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let t0 = Instant::now();
        let Some(tx) = &self.tx else {
            return CustodyReceipt {
                accepted: false,
                sequence_id: seq,
                error: Some(String::from("telemetry pipeline shut down")),
                ..CustodyReceipt::default()
            };
        };
        let res = tx.try_send(PipelineMsg::Record {
            sequence: seq,
            timestamp_ns: now_ns_u64(),
            data_json,
        });
        let queue_wait_ns = t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        match res {
            Ok(()) => CustodyReceipt {
                accepted: true,
                sequence_id: seq,
                queue_wait_ns,
                dropped_backpressure: false,
                error: self.last_error.lock().ok().and_then(|g| g.clone()),
            },
            Err(TrySendError::Full(_)) => {
                self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
                CustodyReceipt {
                    accepted: false,
                    sequence_id: seq,
                    queue_wait_ns,
                    dropped_backpressure: true,
                    error: Some(String::from("telemetry channel full")),
                }
            }
            Err(TrySendError::Disconnected(_)) => CustodyReceipt {
                accepted: false,
                sequence_id: seq,
                queue_wait_ns,
                dropped_backpressure: false,
                error: Some(String::from("telemetry worker disconnected")),
            },
        }
    }
}

impl TelemetryPort for DirectSpindleSink {
    /// Non-blocking enqueue of turn log + metrics (`O(1)` caller enqueue).
    fn record_turn(&self, obs: &TurnObservation) -> CustodyReceipt {
        let mut receipt = match encode_turn_log_json(obs) {
            Ok(log_json) => self.enqueue_data(log_json),
            Err(e) => err_receipt(e),
        };
        for metric_json in encode_turn_metrics_json(obs) {
            receipt = receipt.merge(self.enqueue_data(metric_json));
        }
        receipt
    }

    /// Non-blocking enqueue of tool trace + log (`O(1)` caller enqueue).
    fn record_tool(&self, obs: &ToolObservation) -> CustodyReceipt {
        let mut receipt = self.enqueue_data(encode_tool_trace_json(obs));
        match encode_tool_log_json(obs) {
            Ok(log_json) => receipt = receipt.merge(self.enqueue_data(log_json)),
            Err(e) => receipt = receipt.merge(err_receipt(e)),
        }
        receipt
    }

    /// Non-blocking enqueue of session trace, log, and cost metric (`O(1)` caller enqueue).
    fn record_session(&self, obs: &SessionObservation) -> CustodyReceipt {
        let mut receipt = self.enqueue_data(encode_session_trace_json(obs));
        match encode_session_log_json(obs) {
            Ok(log_json) => receipt = receipt.merge(self.enqueue_data(log_json)),
            Err(e) => receipt = receipt.merge(err_receipt(e)),
        }
        if let Ok(cost) = encode_metric_json(
            "hexcore.session.cost_micro_usd",
            "micro_usd",
            obs.cost_micro_usd as f64,
            "counter",
        ) {
            receipt = receipt.merge(self.enqueue_data(cost));
        }
        receipt
    }

    /// Drains all previously enqueued frames through the writer thread (`O(Q)`).
    fn flush(&self) -> Result<u64, TelemetrySinkError> {
        let Some(tx) = &self.tx else {
            return Err(TelemetrySinkError {
                code: TelemetryErrorCode::Disconnected,
                detail: String::from("telemetry pipeline shut down"),
            });
        };
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        tx.send(PipelineMsg::Flush(ack_tx))
            .map_err(|_| TelemetrySinkError {
                code: TelemetryErrorCode::Disconnected,
                detail: String::from("telemetry worker disconnected before flush"),
            })?;
        ack_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|e| TelemetrySinkError {
                code: TelemetryErrorCode::Timeout,
                detail: format!("telemetry flush wait failed: {e}"),
            })?
            .map_err(|detail| TelemetrySinkError {
                code: TelemetryErrorCode::Disconnected,
                detail,
            })
    }
}

impl Drop for DirectSpindleSink {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(PipelineMsg::Shutdown);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn err_receipt(err: String) -> CustodyReceipt {
    CustodyReceipt {
        accepted: false,
        error: Some(err),
        ..CustodyReceipt::default()
    }
}

fn run_writer_loop(
    mut transport: Box<dyn SpindleFrameTransport>,
    rx: mpsc::Receiver<PipelineMsg>,
    last_error: Arc<Mutex<Option<String>>>,
    producer: String,
    generation: String,
) {
    let mut accepted_count: u64 = 0;
    while let Ok(msg) = rx.recv() {
        match msg {
            PipelineMsg::Record {
                sequence,
                timestamp_ns,
                data_json,
            } => {
                let framed = encode_stored_observation_v2(
                    &producer,
                    &generation,
                    sequence,
                    timestamp_ns,
                    "hexcore",
                    &data_json,
                )
                .and_then(|json| {
                    let reply = transport.send_frame(json.as_bytes())?;
                    let reply_str = String::from_utf8_lossy(&reply);
                    if reply_str.contains("\"error\"") {
                        return Err(format!("spindle refused frame: {reply_str}"));
                    }
                    Ok(())
                });
                match framed {
                    Ok(()) => accepted_count += 1,
                    Err(e) => {
                        if let Ok(mut g) = last_error.lock() {
                            *g = Some(e);
                        }
                    }
                }
            }
            PipelineMsg::Flush(ack) => {
                let res = if accepted_count == 0
                    && let Ok(g) = last_error.lock()
                    && let Some(err) = g.as_ref()
                {
                    Err(err.clone())
                } else {
                    Ok(accepted_count)
                };
                let _ = ack.send(res);
            }
            PipelineMsg::Shutdown => break,
        }
    }
}

fn now_ns_u64() -> u64 {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    ns.min(u128::from(u64::MAX)).max(1) as u64
}
