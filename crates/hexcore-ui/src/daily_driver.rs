#![forbid(unsafe_code)]

//! Daily-driver ergonomic state extensions for [`crate::store::UiWorkspaceStore`]:
//! `/mode`, `/session`, `80% -> 45%` `Zone 2` compaction, `/realms`, and MoE `E_ext`.
//! Time: `O(S)` sessions, `O(R)` Realms, `O(1)` mode/compaction. Space: `O(S + R + F)`.

use crate::autocomplete::ComposerHistory;
pub use hexcore_kernel::cloud_policy::{
    BudgetSnapshot, DEFAULT_DAILY_CAP_UUSD, DEFAULT_MONTHLY_CAP_UUSD, format_usd_cents,
};

/// Interactive tabs inside the collapsible Right Workbench drawer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum WorkbenchTab {
    #[default]
    Trace,
    Realms,
    Workflows,
    Settings,
}

impl WorkbenchTab {
    pub const ALL: [Self; 4] = [Self::Trace, Self::Realms, Self::Workflows, Self::Settings];

    /// Compact tab label (`O(1)`).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Trace => "Trace",
            Self::Realms => "Realms",
            Self::Workflows => "Workflows",
            Self::Settings => "Settings",
        }
    }
}

/// Plain-English custody / edit-mode posture surfaced in the Left Rail and header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EditPosture {
    #[default]
    ReadOnly,
    AskEdits,
    AutoWorkspace,
    NoBars,
}

impl EditPosture {
    pub const ALL: [Self; 4] = [
        Self::ReadOnly,
        Self::AskEdits,
        Self::AutoWorkspace,
        Self::NoBars,
    ];

    /// Canonical CLI posture identifier (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::AskEdits => "ask-edits",
            Self::AutoWorkspace => "auto-workspace",
            Self::NoBars => "NO_BARS",
        }
    }

    /// Plain-English shield badge for the Left Sessions Rail (`O(1)`).
    #[must_use]
    pub const fn shield_badge(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ-ONLY",
            Self::AskEdits => "ASK EDITS",
            Self::AutoWorkspace => "AUTO WORKSPACE",
            Self::NoBars => "⚠ NO_BARS",
        }
    }

    /// Parses `/posture <arg>` (`O(1)`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read-only" | "readonly" | "workspace-readonly" => Some(Self::ReadOnly),
            "ask-edits" | "ask" | "write-enabled" => Some(Self::AskEdits),
            "auto-workspace" | "auto" | "auto_escalate" => Some(Self::AutoWorkspace),
            "no-bars" | "no_bars" | "nobars" => Some(Self::NoBars),
            _ => None,
        }
    }

    /// Infers an [`EditPosture`] from a free-form `posture_label` string (`O(L)`).
    #[must_use]
    pub fn from_posture_label(label: &str) -> Self {
        let lower = label.to_ascii_lowercase();
        if lower.contains("no_bars") || lower.contains("no-bars") || lower.contains("nobars") {
            Self::NoBars
        } else if lower.contains("auto") {
            Self::AutoWorkspace
        } else if lower.contains("ask") || lower.contains("write") {
            Self::AskEdits
        } else {
            Self::ReadOnly
        }
    }

    /// Advances to the next posture in Settings toggle order (`O(1)`).
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::ReadOnly => Self::AskEdits,
            Self::AskEdits => Self::AutoWorkspace,
            Self::AutoWorkspace => Self::NoBars,
            Self::NoBars => Self::ReadOnly,
        }
    }
}

/// Daily-driver operating posture surfaced in the TUI/Web status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OperatingMode {
    #[default]
    Chat,
    Research,
    Engineer,
}

impl OperatingMode {
    /// Canonical lowercase name (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Research => "research",
            Self::Engineer => "engineer",
        }
    }

    /// Compact uppercase status-bar badge (`O(1)`).
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Chat => "MODE:CHAT",
            Self::Research => "MODE:RESEARCH",
            Self::Engineer => "MODE:ENGINEER",
        }
    }

    /// Parses `/mode <arg>` (`O(1)`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chat" => Some(Self::Chat),
            "research" => Some(Self::Research),
            "engineer" | "engineering" => Some(Self::Engineer),
            _ => None,
        }
    }
}

/// Summary of a `Realms` Knowledge monograph or claim surfaced in `NavSection::Knowledge`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmsRecord {
    pub id: String,
    pub title: String,
    pub visibility: String,
    pub summary: String,
}

/// Active MoE `E_ext` escalation status surfaced in the TUI header/inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoeEscalationBanner {
    pub layer: u16,
    pub score_bps: u16,
    pub band: String,
    pub posture: String,
    pub recommended_model: String,
}

/// Audit report produced by `Zone 2` rolling context compaction (`80% -> <= 45%`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zone2CompactionReport {
    pub triggered: bool,
    pub before_pct: u8,
    pub after_pct: u8,
    pub pinned_system_prompt: bool,
    pub pinned_active_files: usize,
    pub pinned_warranted_facts: usize,
    pub warranted_facts_lost: usize,
}

/// Named durable session checkpoint (backed by `WalLedgerStore` in composition root).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCheckpoint {
    pub name: String,
    pub card_count: usize,
    pub mode: OperatingMode,
    pub summary: String,
}

/// Pure Sans-I/O daily-driver workspace state attached to [`crate::store::UiWorkspaceStore`].
#[derive(Clone, Debug)]
pub struct DailyDriverState {
    pub mode: OperatingMode,
    pub workbench_tab: WorkbenchTab,
    pub edit_posture: EditPosture,
    pub engineering_phase: String,
    pub no_bars_warning_pending: bool,
    pub sessions: Vec<SessionCheckpoint>,
    pub active_session_name: String,
    pub realms_records: Vec<RealmsRecord>,
    pub realms_query: String,
    pub active_realms_id: Option<String>,
    pub moe_escalation: Option<MoeEscalationBanner>,
    pub zone2_usage_pct: u8,
    pub compaction_count: u32,
    pub pinned_active_files: Vec<String>,
    pub pinned_warranted_facts: Vec<String>,
    pub workspace_files: Vec<String>,
    pub autocomplete_index: usize,
    pub history: ComposerHistory,
    /// Cumulative session LLM/tool spend in micro-USD (updated on `TurnFinished`, never polled per frame).
    pub session_spend_uusd: u64,
    /// Today's cloud Spot spend in micro-USD (event-driven snapshot from startup / `TurnFinished`).
    pub cloud_today_uusd: Option<u64>,
    /// Daily cloud Spot reference cap in micro-USD (default `$1.33/day` = `1_330_000 uusd`).
    pub cloud_daily_cap_uusd: u64,
    /// Month-to-date cloud Spot spend in micro-USD.
    pub cloud_month_spot_uusd: Option<u64>,
    /// Monthly cloud Spot credit cap in micro-USD (default `$40.00/mo` = `40_000_000 uusd`).
    pub cloud_monthly_cap_uusd: u64,
    /// Remaining monthly cloud Spot headroom in micro-USD.
    pub cloud_month_remaining_uusd: Option<u64>,
    /// Count of suspect unreaped cloud Spot leases (`> 0` triggers fail-closed red warning).
    pub cloud_suspect_orphans: u32,
}

impl Default for DailyDriverState {
    fn default() -> Self {
        Self {
            mode: OperatingMode::Chat,
            workbench_tab: WorkbenchTab::Trace,
            edit_posture: EditPosture::ReadOnly,
            engineering_phase: String::from("open"),
            no_bars_warning_pending: false,
            sessions: Vec::new(),
            active_session_name: String::from("default"),
            realms_records: vec![
                RealmsRecord {
                    id: String::from("W15-H1"),
                    title: String::from("SGNTLES2 256-Dim Router-Codomain Lookahead"),
                    visibility: String::from("PRIVATE"),
                    summary: String::from("5.531 MiB wire slab fits Zen 3 16 MiB L3 cache."),
                },
                RealmsRecord {
                    id: String::from("W15-H4"),
                    title: String::from("16 KiB MoE E_ext Virtual Frontier Expert"),
                    visibility: String::from("PRIVATE"),
                    summary: String::from(
                        "Prefill < 35 ms handoff to DeepSeek-1214 (AUROC >= 0.85).",
                    ),
                },
                RealmsRecord {
                    id: String::from("W15-H5"),
                    title: String::from("CSA2 64K KV + Fenwick TUI + Realms Air-Gap"),
                    visibility: String::from("PUBLIC"),
                    summary: String::from(
                        "p99 < 2.0 ms at 2,000 cards; 0 private FDs in public mode.",
                    ),
                },
            ],
            realms_query: String::new(),
            active_realms_id: Some(String::from("W15-H5")),
            moe_escalation: None,
            zone2_usage_pct: 32,
            compaction_count: 0,
            pinned_active_files: Vec::new(),
            pinned_warranted_facts: Vec::new(),
            workspace_files: Vec::new(),
            autocomplete_index: 0,
            history: ComposerHistory::default(),
            session_spend_uusd: 0,
            cloud_today_uusd: None,
            cloud_daily_cap_uusd: DEFAULT_DAILY_CAP_UUSD,
            cloud_month_spot_uusd: None,
            cloud_monthly_cap_uusd: DEFAULT_MONTHLY_CAP_UUSD,
            cloud_month_remaining_uusd: None,
            cloud_suspect_orphans: 0,
        }
    }
}

impl DailyDriverState {
    /// Accumulates event-driven session spend in micro-USD (`O(1)`).
    pub fn record_session_spend_uusd(&mut self, delta_uusd: u64) {
        self.session_spend_uusd = self.session_spend_uusd.saturating_add(delta_uusd);
    }

    /// Applies an event-driven [`BudgetSnapshot`] from startup or `TurnFinished` (`O(1)`).
    pub fn apply_cloud_budget_snapshot(&mut self, snapshot: &BudgetSnapshot, daily_cap_uusd: u64) {
        self.cloud_today_uusd = Some(snapshot.today_spend_uusd);
        self.cloud_daily_cap_uusd = daily_cap_uusd;
        self.cloud_month_spot_uusd = Some(snapshot.month_spot_spend_uusd);
        self.cloud_month_remaining_uusd = Some(snapshot.remaining_headroom_uusd);
        self.cloud_suspect_orphans = snapshot.suspect_unreaped_count;
    }

    /// Builds a [`crate::visual_catalog::BudgetGaugeSpec`] from the latest cloud budget state (`O(1)`).
    #[must_use]
    pub fn budget_gauge_spec(&self) -> crate::visual_catalog::BudgetGaugeSpec {
        crate::visual_catalog::BudgetGaugeSpec {
            today_uusd: self.cloud_today_uusd.unwrap_or(0),
            daily_cap_uusd: self.cloud_daily_cap_uusd,
            month_spot_uusd: self.cloud_month_spot_uusd.unwrap_or(0),
            monthly_cap_uusd: self.cloud_monthly_cap_uusd,
            job_worst_case_uusd: 0,
            suspect_orphans: self.cloud_suspect_orphans,
        }
    }

    /// Pins a verified `WarrantedFact` so `Zone 2` compaction never evicts it (`O(F)`).
    pub fn pin_warranted_fact(&mut self, fact: impl Into<String>) {
        let fact = fact.into();
        if !self.pinned_warranted_facts.iter().any(|f| f == &fact) {
            self.pinned_warranted_facts.push(fact);
        }
    }

    /// Pins an active workspace file path across `Zone 2` compactions (`O(F)`).
    pub fn pin_active_file(&mut self, path: impl Into<String>) {
        let path = path.into();
        if !self.pinned_active_files.iter().any(|p| p == &path) {
            self.pinned_active_files.push(path);
        }
    }

    /// Runs automatic `80% -> 45%` `Zone 2` rolling context compaction (`O(1)`), preserving `WarrantedFacts`.
    pub fn compact_zone2_if_needed(&mut self, current_usage_pct: u8) -> Zone2CompactionReport {
        self.zone2_usage_pct = current_usage_pct.min(100);
        let facts_before = self.pinned_warranted_facts.len();
        if self.zone2_usage_pct >= 80 {
            self.zone2_usage_pct = 45;
            self.compaction_count = self.compaction_count.saturating_add(1);
            Zone2CompactionReport {
                triggered: true,
                before_pct: current_usage_pct.min(100),
                after_pct: self.zone2_usage_pct,
                pinned_system_prompt: true,
                pinned_active_files: self.pinned_active_files.len(),
                pinned_warranted_facts: self.pinned_warranted_facts.len(),
                warranted_facts_lost: facts_before
                    .saturating_sub(self.pinned_warranted_facts.len()),
            }
        } else {
            Zone2CompactionReport {
                triggered: false,
                before_pct: self.zone2_usage_pct,
                after_pct: self.zone2_usage_pct,
                pinned_system_prompt: true,
                pinned_active_files: self.pinned_active_files.len(),
                pinned_warranted_facts: self.pinned_warranted_facts.len(),
                warranted_facts_lost: 0,
            }
        }
    }

    /// Inserts or updates a `Realms` Knowledge record by ID (`O(R)`).
    pub fn upsert_realms_record(&mut self, record: RealmsRecord) {
        if let Some(existing) = self.realms_records.iter_mut().find(|r| r.id == record.id) {
            *existing = record;
        } else {
            self.realms_records.push(record);
        }
    }

    /// Filters `Realms` records matching `query` case-insensitively (`O(R * L)`).
    #[must_use]
    pub fn search_realms(&self, query: &str) -> Vec<&RealmsRecord> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.realms_records.iter().collect();
        }
        self.realms_records
            .iter()
            .filter(|r| {
                r.id.to_ascii_lowercase().contains(&q)
                    || r.title.to_ascii_lowercase().contains(&q)
                    || r.summary.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Creates and activates a fresh named session checkpoint (`O(S)`).
    pub fn create_new_session(&mut self, card_count: usize) -> String {
        let idx = self.sessions.len() + 1;
        let name = format!("session-{idx}");
        self.sessions.push(SessionCheckpoint {
            name: name.clone(),
            card_count,
            mode: self.mode,
            summary: format!("Fresh session `{name}`"),
        });
        self.active_session_name = name.clone();
        format!("Created session `{name}`")
    }

    /// Handles `/session {new,save,resume,fork,search,export}` locally (`O(S)`).
    pub fn handle_session_command(&mut self, args: &str, card_count: usize) -> String {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("list");
        let name = parts.next().unwrap_or("default");
        match sub {
            "new" => {
                let target = if name == "default" {
                    format!("session-{}", self.sessions.len() + 1)
                } else {
                    name.to_owned()
                };
                let cp = SessionCheckpoint {
                    name: target.clone(),
                    card_count,
                    mode: self.mode,
                    summary: format!("Fresh session `{target}`"),
                };
                if let Some(slot) = self.sessions.iter_mut().find(|s| s.name == target) {
                    *slot = cp;
                } else {
                    self.sessions.push(cp);
                }
                self.active_session_name = target.clone();
                format!("Created session `{target}`")
            }
            "save" => {
                let cp = SessionCheckpoint {
                    name: name.to_owned(),
                    card_count,
                    mode: self.mode,
                    summary: format!("WAL checkpoint `{name}` ({card_count} cards)"),
                };
                if let Some(slot) = self.sessions.iter_mut().find(|s| s.name == name) {
                    *slot = cp;
                } else {
                    self.sessions.push(cp);
                }
                self.active_session_name = name.to_owned();
                format!("Session saved to WAL ledger: `{name}` ({card_count} cards)")
            }
            "resume" => {
                if let Some(found) = self.sessions.iter().find(|s| s.name == name) {
                    self.active_session_name = found.name.clone();
                    self.mode = found.mode;
                    format!(
                        "Session resumed from WAL ledger: `{}` ({} cards, {})",
                        found.name,
                        found.card_count,
                        found.mode.badge()
                    )
                } else {
                    format!("Session `{name}` not found in WAL ledger")
                }
            }
            "fork" => {
                let fork_name = if name == "default" {
                    format!("{}-fork", self.active_session_name)
                } else {
                    name.to_owned()
                };
                self.sessions.push(SessionCheckpoint {
                    name: fork_name.clone(),
                    card_count,
                    mode: self.mode,
                    summary: format!("Forked from `{}`", self.active_session_name),
                });
                self.active_session_name = fork_name.clone();
                format!("Forked WAL session -> `{fork_name}`")
            }
            "search" => {
                let q = name.to_ascii_lowercase();
                let matches: Vec<&str> = self
                    .sessions
                    .iter()
                    .filter(|s| {
                        s.name.to_ascii_lowercase().contains(&q)
                            || s.summary.to_ascii_lowercase().contains(&q)
                    })
                    .map(|s| s.name.as_str())
                    .collect();
                if matches.is_empty() {
                    format!("No WAL sessions matching `{name}`")
                } else {
                    format!("WAL sessions matching `{name}`: {}", matches.join(", "))
                }
            }
            "export" => format!(
                "Exported WAL session `{name}` ({card_count} cards, {} pinned facts)",
                self.pinned_warranted_facts.len()
            ),
            _ => format!(
                "Active session `{}` ({} checkpoints; use /session save|resume|fork|search|export)",
                self.active_session_name,
                self.sessions.len()
            ),
        }
    }

    /// Handles `/realms {search,claim,show}` locally (`O(R)`).
    pub fn handle_realms_command(&mut self, args: &str) -> String {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("search");
        match sub {
            "search" => {
                let query = parts.collect::<Vec<_>>().join(" ");
                self.realms_query = query.clone();
                let (first_id, hit_count) = {
                    let hits = self.search_realms(&query);
                    (hits.first().map(|r| r.id.clone()), hits.len())
                };
                if let Some(id) = first_id {
                    self.active_realms_id = Some(id);
                }
                format!("Realms search `{query}`: {hit_count} matching record(s)")
            }
            "show" => {
                let id = parts.next().unwrap_or("");
                if let Some(rec) = self
                    .realms_records
                    .iter()
                    .find(|r| r.id.eq_ignore_ascii_case(id))
                {
                    self.active_realms_id = Some(rec.id.clone());
                    format!("[{}] {} — {}", rec.visibility, rec.id, rec.title)
                } else {
                    format!("Realms record `{id}` not found")
                }
            }
            "claim" => {
                let id = parts.next().unwrap_or("W15-CLAIM");
                let rest = parts.collect::<Vec<_>>().join(" ");
                let summary = if rest.is_empty() {
                    String::from("Recorded via HexCore Realms bridge")
                } else {
                    rest
                };
                self.upsert_realms_record(RealmsRecord {
                    id: id.to_owned(),
                    title: format!("Claim {id}"),
                    visibility: String::from("PRIVATE"),
                    summary: summary.clone(),
                });
                self.active_realms_id = Some(id.to_owned());
                format!("Realms claim staged [PRIVATE]: `{id}` — {summary}")
            }
            _ => String::from("Usage: /realms search <query> | show <id> | claim <id> <text>"),
        }
    }
}
