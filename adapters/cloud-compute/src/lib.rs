#![forbid(unsafe_code)]

//! Driven [`CloudComputePort`] adapter for `nomos-ctl` Spot offload admission,
//! budgeting, and lease hygiene auditing, plus [`FakeCloudComputeAdapter`] for
//! zero-spend offline verification.
//!
//! Time complexity: `O(P + B)` where `P` is the profile count and `B` is CLI stdout size.
//! Space complexity: `O(P + B)`.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use hexcore_kernel::cloud_policy::{
    BudgetSnapshot, CloudBudgetEnvelope, OffloadDecision, evaluate_cloud_offload,
};
use hexcore_kernel::json::Json;
use hexcore_ports::cloud_compute::{
    AdmittedLease, CloudComputeError, CloudComputePort, CloudJobSpec, ComputeProfile, LeaseAudit,
};

/// Environment variable overriding the default `nomos-ctl` SQLite ledger path.
pub const ENV_NOMOS_DB: &str = "HEXCORE_NOMOS_DB";

/// Environment variable overriding the `nomos-ctl` executable path.
pub const ENV_NOMOS_BIN: &str = "HEXCORE_NOMOS_BIN";

/// Driven adapter shelling out to `nomos-ctl` with `Stdio::null()` stdin and
/// mandatory `--db` ledger path (never under `/tmp`).
#[derive(Clone, Debug)]
pub struct NomosCloudComputeAdapter {
    bin_path: PathBuf,
    db_path: PathBuf,
    envelope: CloudBudgetEnvelope,
}

impl Default for NomosCloudComputeAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl NomosCloudComputeAdapter {
    /// Creates an adapter using `HEXCORE_NOMOS_BIN` / `~/.local/bin/nomos-ctl` / `nomos-ctl`
    /// and `HEXCORE_NOMOS_DB` / `~/.local/state/nomos/offload.sqlite3`.
    #[must_use]
    pub fn new() -> Self {
        let bin_path = env::var_os(ENV_NOMOS_BIN)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_nomos_bin);
        let db_path = env::var_os(ENV_NOMOS_DB)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_nomos_db_path);
        Self {
            bin_path,
            db_path,
            envelope: CloudBudgetEnvelope::default(),
        }
    }

    /// Creates an adapter with explicit binary path, ledger `--db` path, and budget envelope.
    pub fn with_paths(
        bin_path: impl Into<PathBuf>,
        db_path: impl Into<PathBuf>,
        envelope: CloudBudgetEnvelope,
    ) -> Result<Self, CloudComputeError> {
        let db_path = db_path.into();
        validate_db_path(&db_path)?;
        Ok(Self {
            bin_path: bin_path.into(),
            db_path,
            envelope,
        })
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    #[must_use]
    pub const fn envelope(&self) -> &CloudBudgetEnvelope {
        &self.envelope
    }

    fn run_nomos(&self, args: &[&str]) -> Result<String, CloudComputeError> {
        use std::io::Read;
        use std::sync::mpsc::sync_channel;
        use std::time::{Duration, Instant};

        const NOMOS_TIMEOUT: Duration = Duration::from_secs(30);
        const NOMOS_MAX_CAPTURE_BYTES: usize = 1_048_576;

        fn drain_bounded<R: Read>(mut r: R, cap: usize) -> Vec<u8> {
            let mut captured = Vec::with_capacity(cap.min(8_192));
            let mut chunk = [0u8; 8_192];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let rem = cap.saturating_sub(captured.len());
                        if rem > 0 {
                            captured.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            captured
        }

        validate_db_path(&self.db_path)?;
        let mut child = Command::new(&self.bin_path)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                CloudComputeError::Io(format!(
                    "failed to execute `{}`: {e}",
                    self.bin_path.display()
                ))
            })?;

        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let (out_tx, out_rx) = sync_channel(1);
        let (err_tx, err_rx) = sync_channel(1);
        std::thread::spawn(move || {
            let buf = out_pipe.map_or_else(Vec::new, |r| drain_bounded(r, NOMOS_MAX_CAPTURE_BYTES));
            let _ = out_tx.send(buf);
        });
        std::thread::spawn(move || {
            let buf = err_pipe.map_or_else(Vec::new, |r| drain_bounded(r, NOMOS_MAX_CAPTURE_BYTES));
            let _ = err_tx.send(buf);
        });

        let deadline = Instant::now() + NOMOS_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_rx.recv_timeout(Duration::from_millis(50));
                        let _ = err_rx.recv_timeout(Duration::from_millis(50));
                        return Err(CloudComputeError::Io(String::from(
                            "`nomos-ctl` subprocess timed out after 30s (fail-closed)",
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CloudComputeError::Io(format!(
                        "`nomos-ctl` wait failed: {e}"
                    )));
                }
            }
        };

        let raw_out = out_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();
        let raw_err = err_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();
        if !status.success() {
            return Err(CloudComputeError::CommandFailed {
                code: status.code(),
                stderr: String::from_utf8_lossy(&raw_err).trim().to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&raw_out).into_owned())
    }
}

impl CloudComputePort for NomosCloudComputeAdapter {
    fn profiles(&self) -> Result<Vec<ComputeProfile>, CloudComputeError> {
        let stdout = self.run_nomos(&["profiles", "--json"])?;
        parse_profiles_json(&stdout)
    }

    fn budget_snapshot(&self) -> Result<BudgetSnapshot, CloudComputeError> {
        let db = self.db_path.to_string_lossy().into_owned();
        let stdout = self.run_nomos(&["budget", "--db", &db])?;
        parse_budget_output(&stdout)
    }

    fn audit_leases(&self) -> Result<LeaseAudit, CloudComputeError> {
        let db = self.db_path.to_string_lossy().into_owned();
        let stdout = self.run_nomos(&["audit", "--db", &db])?;
        parse_audit_output(&stdout)
    }

    fn plan_and_admit(&self, spec: &CloudJobSpec) -> Result<AdmittedLease, CloudComputeError> {
        validate_job_spec(spec)?;
        let profiles = self.profiles()?;
        let profile = profiles
            .iter()
            .find(|p| p.machine_type == spec.profile)
            .ok_or_else(|| CloudComputeError::UnknownProfile(spec.profile.clone()))?;
        if spec.mins > profile.max_mins {
            return Err(CloudComputeError::InvalidSpec(format!(
                "requested {} mins exceeds max {} mins for {}",
                spec.mins, profile.max_mins, profile.machine_type
            )));
        }

        let worst_case_uusd = profile.worst_case_uusd(spec.mins);
        let mut snapshot = self.budget_snapshot()?;
        let audit = self.audit_leases()?;
        snapshot.suspect_unreaped_count = snapshot
            .suspect_unreaped_count
            .max(audit.suspect_unreaped_count);

        let decision = evaluate_cloud_offload(&self.envelope, &snapshot, worst_case_uusd);
        if decision != OffloadDecision::Allow {
            return Err(CloudComputeError::AdmissionRejected(decision));
        }

        let db = self.db_path.to_string_lossy().into_owned();
        let mins_str = spec.mins.to_string();
        let stdout = if let Some(ref drv) = spec.drv_path {
            self.run_nomos(&[
                "burst",
                "build-closure",
                "--drv",
                drv,
                "--profile",
                &spec.profile,
                "--mins",
                &mins_str,
                "--job-id",
                &spec.job_id,
                "--db",
                &db,
            ])?
        } else {
            self.run_nomos(&[
                "burst",
                "plan",
                "--profile",
                &spec.profile,
                "--mins",
                &mins_str,
                "--job-id",
                &spec.job_id,
                "--db",
                &db,
            ])?
        };
        let lease_id = parse_lease_id(&stdout).unwrap_or_else(|| format!("nomos-{}", spec.job_id));
        AdmittedLease::from_verified(
            lease_id,
            spec.job_id.clone(),
            spec.profile.clone(),
            worst_case_uusd,
            decision,
        )
    }
}

fn default_nomos_bin() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        let local = PathBuf::from(home).join(".local/bin/nomos-ctl");
        if local.is_file() {
            return local;
        }
    }
    PathBuf::from("nomos-ctl")
}

fn default_nomos_db_path() -> PathBuf {
    if let Ok(home) = env::var("HOME") {
        return PathBuf::from(home).join(".local/state/nomos/offload.sqlite3");
    }
    PathBuf::from(".local/state/nomos/offload.sqlite3")
}

fn validate_db_path(path: &Path) -> Result<(), CloudComputeError> {
    if path.as_os_str().is_empty() {
        return Err(CloudComputeError::InvalidSpec(String::from(
            "nomos ledger --db path must be non-empty",
        )));
    }
    if path.starts_with(Path::new("/tmp")) {
        return Err(CloudComputeError::InvalidSpec(String::from(
            "nomos ledger --db path must never live under /tmp",
        )));
    }
    Ok(())
}

fn validate_job_spec(spec: &CloudJobSpec) -> Result<(), CloudComputeError> {
    if spec.job_id.trim().is_empty() {
        return Err(CloudComputeError::InvalidSpec(String::from(
            "job_id must be non-empty",
        )));
    }
    if spec.profile.trim().is_empty() {
        return Err(CloudComputeError::InvalidSpec(String::from(
            "profile must be non-empty",
        )));
    }
    if spec.mins == 0 {
        return Err(CloudComputeError::InvalidSpec(String::from(
            "mins must be >= 1",
        )));
    }
    Ok(())
}

/// Parses `nomos-ctl profiles --json` output into [`ComputeProfile`] records (`O(P)`).
pub fn parse_profiles_json(raw: &str) -> Result<Vec<ComputeProfile>, CloudComputeError> {
    let parsed = Json::parse(raw.trim()).map_err(CloudComputeError::Parse)?;
    let arr = parsed
        .field("profiles")
        .and_then(Json::as_array)
        .or_else(|| parsed.as_array())
        .ok_or_else(|| CloudComputeError::Parse(String::from("missing `profiles` array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let machine_type = item
            .field("machine_type")
            .and_then(Json::as_str)
            .ok_or_else(|| CloudComputeError::Parse(String::from("missing `machine_type`")))?
            .to_owned();
        let vcpus = item
            .field("vcpus")
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| CloudComputeError::Parse(String::from("missing `vcpus`")))?;
        let ram_gib = item
            .field("ram_gib")
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| CloudComputeError::Parse(String::from("missing `ram_gib`")))?;
        let rate_uusd_per_sec = item
            .field("spot_uusd_per_sec")
            .or_else(|| item.field("rate_uusd_per_sec"))
            .and_then(Json::as_u64)
            .ok_or_else(|| CloudComputeError::Parse(String::from("missing `spot_uusd_per_sec`")))?;
        let default_mins = item
            .field("default_mins")
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(60);
        let max_mins = item
            .field("hard_cap_mins")
            .or_else(|| item.field("max_mins"))
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(180);
        out.push(ComputeProfile {
            machine_type,
            vcpus,
            ram_gib,
            rate_uusd_per_sec,
            default_mins,
            max_mins,
        });
    }
    Ok(out)
}

/// Parses `nomos-ctl budget --db <db>` output from JSON or key-value text (`O(B)`).
pub fn parse_budget_output(raw: &str) -> Result<BudgetSnapshot, CloudComputeError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let doc = Json::parse(trimmed).map_err(CloudComputeError::Parse)?;
        let today_spend_uusd = json_uusd(&doc, &["today_spend_uusd", "today_uusd", "today_spend"])
            .ok_or_else(|| {
                CloudComputeError::Parse(String::from(
                    "missing required `today_spend_uusd` in budget JSON (fail-closed)",
                ))
            })?;
        let month_spot_spend_uusd = json_uusd(
            &doc,
            &[
                "month_spot_spend_uusd",
                "month_spend_uusd",
                "mtd_spot_uusd",
                "month_spot_spend",
            ],
        )
        .ok_or_else(|| {
            CloudComputeError::Parse(String::from(
                "missing required `month_spot_spend_uusd` in budget JSON (fail-closed)",
            ))
        })?;
        let remaining_headroom_uusd = json_uusd(
            &doc,
            &[
                "remaining_headroom_uusd",
                "headroom_uusd",
                "remaining_uusd",
                "remaining_headroom",
            ],
        )
        .ok_or_else(|| {
            CloudComputeError::Parse(String::from(
                "missing required `remaining_headroom_uusd` in budget JSON (fail-closed)",
            ))
        })?;
        return Ok(BudgetSnapshot {
            today_spend_uusd,
            month_spot_spend_uusd,
            remaining_headroom_uusd,
            day_of_month: doc
                .field("day_of_month")
                .and_then(Json::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1)
                .max(1),
            suspect_unreaped_count: doc
                .field("suspect_unreaped_count")
                .or_else(|| doc.field("suspect_orphans"))
                .and_then(Json::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
        });
    }

    let mut day_of_month: u32 = 1;
    let mut suspect_unreaped_count: u32 = 0;
    let mut today_opt: Option<u64> = None;
    let mut month_opt: Option<u64> = None;
    let mut headroom_opt: Option<u64> = None;
    for line in trimmed.lines() {
        let Some((k, v)) = split_kv(line) else {
            continue;
        };
        let key = k.to_ascii_lowercase();
        let val = v.trim();
        if key.contains("day_of_month") || key == "day" {
            if let Some(d) = parse_leading_u64(val).and_then(|n| u32::try_from(n).ok()) {
                day_of_month = d.max(1);
            }
        } else if key.contains("today") {
            if let Some(u) = parse_amount_uusd(val) {
                today_opt = Some(u);
            }
        } else if key.contains("month") || key.contains("mtd") {
            if let Some(u) = parse_amount_uusd(val) {
                month_opt = Some(u);
            }
        } else if key.contains("headroom") || key.contains("remaining") {
            if let Some(u) = parse_amount_uusd(val) {
                headroom_opt = Some(u);
            }
        } else if (key.contains("suspect") || key.contains("orphan") || key.contains("unreaped"))
            && let Some(c) = parse_leading_u64(val).and_then(|n| u32::try_from(n).ok())
        {
            suspect_unreaped_count = c;
        }
    }
    let today_spend_uusd = today_opt.ok_or_else(|| {
        CloudComputeError::Parse(String::from(
            "missing required `today_spend` in `nomos-ctl budget` output (fail-closed)",
        ))
    })?;
    let month_spot_spend_uusd = month_opt.ok_or_else(|| {
        CloudComputeError::Parse(String::from(
            "missing required `month_spot_spend` in `nomos-ctl budget` output (fail-closed)",
        ))
    })?;
    let remaining_headroom_uusd = headroom_opt.ok_or_else(|| {
        CloudComputeError::Parse(String::from(
            "missing required `remaining_headroom` in `nomos-ctl budget` output (fail-closed)",
        ))
    })?;
    Ok(BudgetSnapshot {
        today_spend_uusd,
        month_spot_spend_uusd,
        remaining_headroom_uusd,
        day_of_month,
        suspect_unreaped_count,
    })
}

/// Parses `nomos-ctl audit --db <db>` output from JSON or key-value text (`O(B)`).
pub fn parse_audit_output(raw: &str) -> Result<LeaseAudit, CloudComputeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CloudComputeError::Parse(String::from(
            "empty `nomos-ctl audit` output (fail-closed)",
        )));
    }
    if trimmed.starts_with('{') {
        let doc = Json::parse(trimmed).map_err(CloudComputeError::Parse)?;
        let active_leases = doc
            .field("active_leases")
            .or_else(|| doc.field("active_count"))
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let suspect_unreaped_count = doc
            .field("suspect_unreaped_count")
            .or_else(|| doc.field("suspect_orphans"))
            .and_then(Json::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let details = doc
            .field("details")
            .map(Json::as_str_array)
            .unwrap_or_default();
        return Ok(LeaseAudit {
            active_leases,
            suspect_unreaped_count,
            details,
        });
    }

    let mut audit = LeaseAudit::default();
    for line in trimmed.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = split_kv(t) {
            let key = k.to_ascii_lowercase();
            if key.contains("active")
                && let Some(n) = parse_leading_u64(v).and_then(|x| u32::try_from(x).ok())
            {
                audit.active_leases = n;
                continue;
            }
            if (key.contains("suspect") || key.contains("unreaped") || key.contains("orphan"))
                && let Some(n) = parse_leading_u64(v).and_then(|x| u32::try_from(x).ok())
            {
                audit.suspect_unreaped_count = n;
                continue;
            }
        }
        audit.details.push(t.to_owned());
    }
    Ok(audit)
}

fn parse_lease_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{')
        && let Ok(doc) = Json::parse(trimmed)
        && let Some(id) = doc
            .field("lease_id")
            .or_else(|| doc.field("id"))
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty())
    {
        return Some(id.trim().to_owned());
    }
    for line in trimmed.lines() {
        if let Some((k, v)) = split_kv(line)
            && k.to_ascii_lowercase().contains("lease_id")
            && !v.trim().is_empty()
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn json_uusd(doc: &Json, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        if let Some(val) = doc.field(key) {
            if let Some(u) = val.as_u64() {
                return Some(u);
            }
            if let Some(s) = val.as_str()
                && let Some(u) = parse_amount_uusd(s)
            {
                return Some(u);
            }
        }
    }
    None
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    line.split_once('=')
        .or_else(|| line.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
}

fn parse_leading_u64(s: &str) -> Option<u64> {
    let digits: String = s
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Parses either raw integer micro-USD (e.g. `"400000"` or `"400000 uusd"`) or
/// dollar strings (e.g. `"$1.33"` -> `1_330_000`) without floating point (`O(L)`).
fn parse_amount_uusd(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('$') {
        return parse_decimal_usd_to_uusd(rest);
    }
    if s.contains('.') {
        return parse_decimal_usd_to_uusd(s);
    }
    parse_leading_u64(s)
}

fn parse_decimal_usd_to_uusd(raw: &str) -> Option<u64> {
    let token = raw.split_whitespace().next().unwrap_or("");
    let (whole_s, frac_s) = token.split_once('.').unwrap_or((token, ""));
    let whole: u64 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().ok()?
    };
    let mut frac_uusd: u64 = 0;
    let mut scale: u64 = 100_000;
    for ch in frac_s.chars().take(6) {
        let d = ch.to_digit(10)?;
        frac_uusd = frac_uusd.saturating_add(u64::from(d) * scale);
        scale /= 10;
    }
    Some(whole.saturating_mul(1_000_000).saturating_add(frac_uusd))
}

/// Deterministic in-memory [`CloudComputePort`] fake for `$0` offline verification.
#[derive(Clone, Debug)]
pub struct FakeCloudComputeAdapter {
    envelope: CloudBudgetEnvelope,
    profiles: Vec<ComputeProfile>,
    snapshot: BudgetSnapshot,
    audit: LeaseAudit,
}

impl FakeCloudComputeAdapter {
    /// Default authoritative Spot profiles mirroring `nomos-ctl profiles --json`.
    #[must_use]
    pub fn default_profiles() -> Vec<ComputeProfile> {
        vec![
            ComputeProfile {
                machine_type: String::from("c3d-highmem-8-lssd"),
                vcpus: 8,
                ram_gib: 64,
                rate_uusd_per_sec: 40,
                default_mins: 60,
                max_mins: 180,
            },
            ComputeProfile {
                machine_type: String::from("c3d-standard-16-lssd"),
                vcpus: 16,
                ram_gib: 64,
                rate_uusd_per_sec: 56,
                default_mins: 120,
                max_mins: 180,
            },
            ComputeProfile {
                machine_type: String::from("c3-highcpu-22"),
                vcpus: 22,
                ram_gib: 44,
                rate_uusd_per_sec: 92,
                default_mins: 120,
                max_mins: 180,
            },
        ]
    }

    /// Healthy budget with ample daily and monthly headroom and zero orphans.
    #[must_use]
    pub fn normal() -> Self {
        Self {
            envelope: CloudBudgetEnvelope::default(),
            profiles: Self::default_profiles(),
            snapshot: BudgetSnapshot {
                today_spend_uusd: 150_000,           // $0.15
                month_spot_spend_uusd: 3_000_000,    // $3.00
                remaining_headroom_uusd: 28_000_000, // $28.00
                day_of_month: 15,
                suspect_unreaped_count: 0,
            },
            audit: LeaseAudit {
                active_leases: 0,
                suspect_unreaped_count: 0,
                details: Vec::new(),
            },
        }
    }

    /// Simulates a daily spend close to `$1.33/day` so any standard job hits `DailyCapExceeded`.
    #[must_use]
    pub fn daily_cap_hit() -> Self {
        let mut fake = Self::normal();
        fake.snapshot.today_spend_uusd = 1_250_000; // $1.25
        fake
    }

    /// Simulates MTD Spot trajectory crossing `$40.00/mo` (`MonthlyTrajectoryExceeded`).
    #[must_use]
    pub fn monthly_trajectory_hit() -> Self {
        let mut fake = Self::normal();
        fake.snapshot.today_spend_uusd = 0;
        fake.snapshot.month_spot_spend_uusd = 15_400_000; // $15.40 by day 15 -> $30.80 + $9.00 = $39.80
        fake.snapshot.day_of_month = 15;
        fake
    }

    /// Simulates remaining monthly headroom exhausted (`HeadroomExceeded`).
    #[must_use]
    pub fn headroom_exhausted() -> Self {
        let mut fake = Self::normal();
        fake.snapshot.today_spend_uusd = 0;
        fake.snapshot.remaining_headroom_uusd = 100_000; // $0.10 left
        fake
    }

    /// Simulates `suspect_unreaped_count > 0` (`Deny(UnreapedOrphans)`).
    #[must_use]
    pub fn with_unreaped_orphans(count: u32) -> Self {
        let mut fake = Self::normal();
        fake.snapshot.suspect_unreaped_count = count;
        fake.audit.active_leases = count;
        fake.audit.suspect_unreaped_count = count;
        fake.audit.details = vec![format!("{count} suspect unreaped Spot lease(s) in ledger")];
        fake
    }

    /// Fully custom fake for specialized tests.
    #[must_use]
    pub fn custom(
        envelope: CloudBudgetEnvelope,
        profiles: Vec<ComputeProfile>,
        snapshot: BudgetSnapshot,
        audit: LeaseAudit,
    ) -> Self {
        Self {
            envelope,
            profiles,
            snapshot,
            audit,
        }
    }
}

impl CloudComputePort for FakeCloudComputeAdapter {
    fn profiles(&self) -> Result<Vec<ComputeProfile>, CloudComputeError> {
        Ok(self.profiles.clone())
    }

    fn budget_snapshot(&self) -> Result<BudgetSnapshot, CloudComputeError> {
        Ok(self.snapshot)
    }

    fn audit_leases(&self) -> Result<LeaseAudit, CloudComputeError> {
        Ok(self.audit.clone())
    }

    fn plan_and_admit(&self, spec: &CloudJobSpec) -> Result<AdmittedLease, CloudComputeError> {
        validate_job_spec(spec)?;
        let profile = self
            .profiles
            .iter()
            .find(|p| p.machine_type == spec.profile)
            .ok_or_else(|| CloudComputeError::UnknownProfile(spec.profile.clone()))?;
        if spec.mins > profile.max_mins {
            return Err(CloudComputeError::InvalidSpec(format!(
                "requested {} mins exceeds max {} mins for {}",
                spec.mins, profile.max_mins, profile.machine_type
            )));
        }
        let worst_case_uusd = profile.worst_case_uusd(spec.mins);
        let mut snap = self.snapshot;
        snap.suspect_unreaped_count = snap
            .suspect_unreaped_count
            .max(self.audit.suspect_unreaped_count);
        let decision = evaluate_cloud_offload(&self.envelope, &snap, worst_case_uusd);
        AdmittedLease::from_verified(
            format!("lease-fake-{}", spec.job_id),
            spec.job_id.clone(),
            spec.profile.clone(),
            worst_case_uusd,
            decision,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::cloud_policy::{DenyReason, EscalationReason};

    fn sample_spec() -> CloudJobSpec {
        CloudJobSpec {
            job_id: String::from("build-001"),
            profile: String::from("c3d-standard-16-lssd"),
            mins: 60, // 60 * 60 * 56 = 201_600 uusd ($0.2016)
            drv_path: None,
        }
    }

    #[test]
    fn rejects_tmp_db_path() {
        let err = NomosCloudComputeAdapter::with_paths(
            "nomos-ctl",
            "/tmp/offload.sqlite3",
            CloudBudgetEnvelope::default(),
        )
        .unwrap_err();
        assert!(matches!(err, CloudComputeError::InvalidSpec(_)));
    }

    #[test]
    fn parses_real_nomos_profiles_json() {
        let json = r#"{"profiles":[{"machine_type":"c3d-standard-16-lssd","vcpus":16,"ram_gib":64,"spot_uusd_per_sec":56,"default_mins":120,"hard_cap_mins":180}]}"#;
        let profiles = parse_profiles_json(json).expect("valid profiles json");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].machine_type, "c3d-standard-16-lssd");
        assert_eq!(profiles[0].rate_uusd_per_sec, 56);
        assert_eq!(profiles[0].max_mins, 180);
    }

    #[test]
    fn parses_budget_json_and_text() {
        let json = r#"{"today_spend_uusd":120000,"month_spot_spend_uusd":3500000,"remaining_headroom_uusd":27500000,"day_of_month":12,"suspect_unreaped_count":0}"#;
        let snap = parse_budget_output(json).expect("json budget");
        assert_eq!(snap.today_spend_uusd, 120_000);
        assert_eq!(snap.month_spot_spend_uusd, 3_500_000);
        assert_eq!(snap.remaining_headroom_uusd, 27_500_000);
        assert_eq!(snap.day_of_month, 12);

        let text = "today_spend: $0.45\nmonth_spot_spend: $4.20\nremaining_headroom: $26.80\nday_of_month: 14\nsuspect_unreaped_count: 1\n";
        let snap_txt = parse_budget_output(text).expect("text budget");
        assert_eq!(snap_txt.today_spend_uusd, 450_000);
        assert_eq!(snap_txt.month_spot_spend_uusd, 4_200_000);
        assert_eq!(snap_txt.remaining_headroom_uusd, 26_800_000);
        assert_eq!(snap_txt.day_of_month, 14);
        assert_eq!(snap_txt.suspect_unreaped_count, 1);
        assert!(
            parse_budget_output("today_spend: $0.10\n").is_err(),
            "missing month_spot_spend / remaining_headroom must fail closed"
        );
        assert!(
            parse_audit_output("   ").is_err(),
            "empty audit stdout must fail closed"
        );
    }

    #[test]
    fn fake_adapter_covers_allow_and_all_four_fail_closed_paths() {
        let lease = FakeCloudComputeAdapter::normal()
            .plan_and_admit(&sample_spec())
            .expect("normal budget should admit");
        assert_eq!(lease.lease_id(), "lease-fake-build-001");
        assert_eq!(lease.worst_case_uusd(), 201_600);

        let mut fake_at_cap = sample_spec();
        fake_at_cap.mins = 180;
        assert!(
            FakeCloudComputeAdapter::normal()
                .plan_and_admit(&fake_at_cap)
                .is_ok()
        );
        let mut fake_over_cap = sample_spec();
        fake_over_cap.mins = 181;
        assert!(matches!(
            FakeCloudComputeAdapter::normal().plan_and_admit(&fake_over_cap),
            Err(CloudComputeError::InvalidSpec(_))
        ));
        let mut fake_unknown = sample_spec();
        fake_unknown.profile = String::from("unknown-profile");
        assert!(matches!(
            FakeCloudComputeAdapter::normal().plan_and_admit(&fake_unknown),
            Err(CloudComputeError::UnknownProfile(_))
        ));

        let daily_err = FakeCloudComputeAdapter::daily_cap_hit()
            .plan_and_admit(&sample_spec())
            .unwrap_err();
        assert_eq!(
            daily_err,
            CloudComputeError::AdmissionRejected(OffloadDecision::EscalateToHuman(
                EscalationReason::DailyCapExceeded
            ))
        );

        let month_err = FakeCloudComputeAdapter::monthly_trajectory_hit()
            .plan_and_admit(&sample_spec())
            .unwrap_err();
        assert_eq!(
            month_err,
            CloudComputeError::AdmissionRejected(OffloadDecision::EscalateToHuman(
                EscalationReason::MonthlyTrajectoryExceeded
            ))
        );

        let head_err = FakeCloudComputeAdapter::headroom_exhausted()
            .plan_and_admit(&sample_spec())
            .unwrap_err();
        assert_eq!(
            head_err,
            CloudComputeError::AdmissionRejected(OffloadDecision::EscalateToHuman(
                EscalationReason::HeadroomExceeded
            ))
        );

        let orphan_err = FakeCloudComputeAdapter::with_unreaped_orphans(2)
            .plan_and_admit(&sample_spec())
            .unwrap_err();
        assert_eq!(
            orphan_err,
            CloudComputeError::AdmissionRejected(OffloadDecision::Deny(
                DenyReason::UnreapedOrphans { count: 2 }
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn nomos_cli_adapter_enforces_policy_gate_max_mins_and_live_parsing() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("target"))
            .join(format!("hexcore-nomos-mock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        let db_path = base.join("offload.sqlite3");
        let mock_bin = base.join("mock-nomos-ctl");

        fs::write(
            &mock_bin,
            concat!(
                "#!/bin/sh\n",
                "if [ \"$1\" = \"profiles\" ]; then echo '{\"profiles\":[{\"machine_type\":\"c3d-standard-16-lssd\",\"vcpus\":16,\"ram_gib\":64,\"spot_uusd_per_sec\":56,\"default_mins\":120,\"hard_cap_mins\":180}]}'; exit 0; fi\n",
                "if [ \"$1\" = \"budget\" ]; then echo '{\"today_spend_uusd\":100000,\"month_spot_spend_uusd\":2000000,\"remaining_headroom_uusd\":28000000,\"day_of_month\":15,\"suspect_unreaped_count\":0}'; exit 0; fi\n",
                "if [ \"$1\" = \"audit\" ]; then echo '{\"active_leases\":1,\"suspect_unreaped_count\":0,\"details\":\"clean\"}'; exit 0; fi\n",
                "if [ \"$1\" = \"burst\" ]; then echo '{\"lease_id\":\"lease-live-001\"}'; exit 0; fi\n",
                "echo 'bad subcommand' >&2; exit 2\n",
            ),
        )
        .expect("write mock nomos-ctl");
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).expect("chmod");

        let adapter = NomosCloudComputeAdapter::with_paths(
            &mock_bin,
            &db_path,
            CloudBudgetEnvelope::default(),
        )
        .expect("valid adapter");

        let profiles = adapter.profiles().expect("profiles");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].machine_type, "c3d-standard-16-lssd");

        let budget = adapter.budget_snapshot().expect("budget");
        assert_eq!(budget.today_spend_uusd, 100_000);
        assert_eq!(budget.day_of_month, 15);

        let audit = adapter.audit_leases().expect("audit");
        assert_eq!(audit.active_leases, 1);
        assert_eq!(audit.suspect_unreaped_count, 0);

        // Exact max_mins boundary (180) allowed, 181 rejected.
        let mut at_cap = sample_spec();
        at_cap.mins = 180;
        let lease = adapter.plan_and_admit(&at_cap).expect("180 mins allowed");
        assert_eq!(lease.lease_id(), "lease-live-001");

        let mut over_cap = sample_spec();
        over_cap.mins = 181;
        assert!(matches!(
            adapter.plan_and_admit(&over_cap),
            Err(CloudComputeError::InvalidSpec(_))
        ));

        // Unknown profile rejected.
        let mut unknown = sample_spec();
        unknown.profile = String::from("n2-unknown-99");
        assert!(matches!(
            adapter.plan_and_admit(&unknown),
            Err(CloudComputeError::UnknownProfile(_))
        ));

        // Tight budget envelope forces AdmissionRejected before invoking `burst`.
        let tight = NomosCloudComputeAdapter::with_paths(
            &mock_bin,
            &db_path,
            CloudBudgetEnvelope {
                monthly_cap_uusd: 40_000_000,
                daily_cap_uusd: 150_000,
                fixed_overhead_uusd: 9_000_000,
            },
        )
        .expect("tight adapter");
        assert_eq!(
            tight.plan_and_admit(&sample_spec()),
            Err(CloudComputeError::AdmissionRejected(
                OffloadDecision::EscalateToHuman(EscalationReason::DailyCapExceeded)
            ))
        );

        let _ = fs::remove_dir_all(&base);
    }
}
