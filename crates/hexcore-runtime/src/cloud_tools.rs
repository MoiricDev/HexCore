#![forbid(unsafe_code)]

//! Read-only & planning cloud-compute tools (`cloud_budget_status`, `cloud_lease_audit`,
//! `cloud_offload_plan`) over [`CloudComputePort`] and [`evaluate_cloud_offload`].
//!
//! Strictly zero VM launch: plans and evaluates budget/orphan gates offline or
//! against the local `nomos-ctl` SQLite ledger (`~/.local/state/nomos/offload.sqlite3`).
//!
//! Time complexity: `O(P + D)` where `P` is profile count and `D` is audit detail lines.
//! Space complexity: `O(P + D)`.

use hexcore_cloud_compute::NomosCloudComputeAdapter;
use hexcore_kernel::cloud_policy::{
    CloudBudgetEnvelope, OffloadDecision, evaluate_cloud_offload, format_usd_cents,
};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::cloud_compute::CloudComputePort;
use hexcore_ports::model::ToolSpec;

use crate::workspace_tools::json_error;

/// Returns `ToolSpec` declarations for the 3 read-only/planning cloud offload tools (`O(1)`).
#[must_use]
pub fn cloud_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: String::from("cloud_budget_status"),
            description: String::from(
                "Reports current Nomos GCP Spot budget snapshot (today spend, MTD spot spend, remaining headroom, daily cap, and suspect unreaped orphan count). Read-only; zero VM launch.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{},\"required\":[]}",
            ),
        },
        ToolSpec {
            name: String::from("cloud_lease_audit"),
            description: String::from(
                "Audits active and suspect unreaped Spot leases in the local Nomos ledger. Read-only; zero VM launch.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{},\"required\":[]}",
            ),
        },
        ToolSpec {
            name: String::from("cloud_offload_plan"),
            description: String::from(
                "Evaluates a candidate cloud Spot offload job against the fail-closed $40/mo ($1.33/day) budget envelope and orphan gate without launching any VM.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"profile\":{\"type\":\"string\"},\"mins\":{\"type\":\"integer\"},\"job_id\":{\"type\":\"string\"},\"drv_path\":{\"type\":\"string\"}},\"required\":[\"profile\"]}",
            ),
        },
    ]
}

/// Dispatches `cloud_budget_status`, `cloud_lease_audit`, and `cloud_offload_plan`
/// against the default [`NomosCloudComputeAdapter`].
pub(crate) fn exec_cloud_tool(name: &str, args_json: &str) -> Option<(String, bool, bool)> {
    if !matches!(
        name,
        "cloud_budget_status" | "cloud_lease_audit" | "cloud_offload_plan"
    ) {
        return None;
    }
    let adapter = NomosCloudComputeAdapter::default();
    let envelope = *adapter.envelope();
    exec_cloud_tool_with_port(&adapter, &envelope, name, args_json)
}

/// Dispatches cloud tools against an injected [`CloudComputePort`] for deterministic
/// `$0` offline verification (`O(P + D)`).
pub fn exec_cloud_tool_with_port(
    port: &dyn CloudComputePort,
    envelope: &CloudBudgetEnvelope,
    name: &str,
    args_json: &str,
) -> Option<(String, bool, bool)> {
    match name {
        "cloud_budget_status" => Some(exec_cloud_budget_status(port, envelope, args_json)),
        "cloud_lease_audit" => Some(exec_cloud_lease_audit(port, args_json)),
        "cloud_offload_plan" => Some(exec_cloud_offload_plan(port, envelope, args_json)),
        _ => None,
    }
}

fn exec_cloud_budget_status(
    port: &dyn CloudComputePort,
    envelope: &CloudBudgetEnvelope,
    args_json: &str,
) -> (String, bool, bool) {
    if Json::parse(args_json).is_err() {
        return (json_error("invalid arguments JSON"), false, true);
    }
    let snap = match port.budget_snapshot() {
        Ok(s) => s,
        Err(e) => return (json_error(&e.to_string()), false, false),
    };
    let mut out = String::from("{\"ok\":true,\"today_spend_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(snap.today_spend_uusd));
    out.push_str(",\"today_spend_uusd\":");
    out.push_str(&snap.today_spend_uusd.to_string());
    out.push_str(",\"month_spot_spend_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(snap.month_spot_spend_uusd));
    out.push_str(",\"month_spot_spend_uusd\":");
    out.push_str(&snap.month_spot_spend_uusd.to_string());
    out.push_str(",\"remaining_headroom_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(snap.remaining_headroom_uusd));
    out.push_str(",\"remaining_headroom_uusd\":");
    out.push_str(&snap.remaining_headroom_uusd.to_string());
    out.push_str(",\"daily_cap_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(envelope.daily_cap_uusd));
    out.push_str(",\"monthly_cap_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(envelope.monthly_cap_uusd));
    out.push_str(",\"day_of_month\":");
    out.push_str(&snap.day_of_month.to_string());
    out.push_str(",\"suspect_unreaped_count\":");
    out.push_str(&snap.suspect_unreaped_count.to_string());
    out.push('}');
    (out, true, false)
}

fn exec_cloud_lease_audit(port: &dyn CloudComputePort, args_json: &str) -> (String, bool, bool) {
    if Json::parse(args_json).is_err() {
        return (json_error("invalid arguments JSON"), false, true);
    }
    let audit = match port.audit_leases() {
        Ok(a) => a,
        Err(e) => return (json_error(&e.to_string()), false, false),
    };
    let clean = audit.suspect_unreaped_count == 0;
    let mut out = format!(
        "{{\"ok\":true,\"clean\":{clean},\"active_leases\":{},\"suspect_unreaped_count\":{},\"details\":[",
        audit.active_leases, audit.suspect_unreaped_count
    );
    for (idx, line) in audit.details.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, line);
    }
    out.push_str("]}");
    (out, true, false)
}

fn exec_cloud_offload_plan(
    port: &dyn CloudComputePort,
    envelope: &CloudBudgetEnvelope,
    args_json: &str,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let Some(profile_name) = parsed
        .field("profile")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            json_error("missing required `profile` argument"),
            false,
            true,
        );
    };
    let profiles = match port.profiles() {
        Ok(p) => p,
        Err(e) => return (json_error(&e.to_string()), false, false),
    };
    let Some(profile) = profiles.iter().find(|p| p.machine_type == profile_name) else {
        return (
            json_error(&format!("unknown compute profile `{profile_name}`")),
            false,
            false,
        );
    };
    let mins = match parsed.field("mins").and_then(Json::as_u64_lenient) {
        Some(0) => return (json_error("`mins` must be >= 1"), false, true),
        Some(m) => match u32::try_from(m) {
            Ok(v) if v <= profile.max_mins => v,
            _ => {
                return (
                    json_error(&format!(
                        "`mins` exceeds max {} for profile `{}`",
                        profile.max_mins, profile.machine_type
                    )),
                    false,
                    true,
                );
            }
        },
        None => profile.default_mins,
    };

    let mut snap = match port.budget_snapshot() {
        Ok(s) => s,
        Err(e) => return (json_error(&e.to_string()), false, false),
    };
    match port.audit_leases() {
        Ok(audit) => {
            snap.suspect_unreaped_count = snap
                .suspect_unreaped_count
                .max(audit.suspect_unreaped_count);
        }
        Err(e) => {
            return (
                json_error(&format!("orphan lease audit failed (fail-closed): {e}")),
                false,
                false,
            );
        }
    }

    let worst_case_uusd = profile.worst_case_uusd(mins);
    let decision = evaluate_cloud_offload(envelope, &snap, worst_case_uusd);
    let allowed = decision == OffloadDecision::Allow;

    let mut out = String::from("{\"ok\":true,\"profile\":");
    push_json_escaped(&mut out, &profile.machine_type);
    out.push_str(",\"mins\":");
    out.push_str(&mins.to_string());
    out.push_str(",\"decision\":");
    push_json_escaped(&mut out, decision.as_str());
    out.push_str(",\"allowed\":");
    out.push_str(if allowed { "true" } else { "false" });
    out.push_str(",\"today_spend_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(snap.today_spend_uusd));
    out.push_str(",\"remaining_headroom_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(snap.remaining_headroom_uusd));
    out.push_str(",\"suspect_unreaped_count\":");
    out.push_str(&snap.suspect_unreaped_count.to_string());
    out.push_str(",\"worst_case_usd\":");
    push_json_escaped(&mut out, &format_usd_cents(worst_case_uusd));
    out.push_str(",\"worst_case_uusd\":");
    out.push_str(&worst_case_uusd.to_string());
    if let Some(job_id) = parsed.field("job_id").and_then(Json::as_str) {
        out.push_str(",\"job_id\":");
        push_json_escaped(&mut out, job_id);
    }
    if let Some(drv) = parsed.field("drv_path").and_then(Json::as_str) {
        out.push_str(",\"drv_path\":");
        push_json_escaped(&mut out, drv);
    }
    out.push('}');
    (out, true, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_cloud_compute::FakeCloudComputeAdapter;

    #[test]
    fn cloud_budget_status_and_audit_work_offline() {
        let env = CloudBudgetEnvelope::default();
        let fake = FakeCloudComputeAdapter::normal();

        let (budget_json, ok, err) =
            exec_cloud_tool_with_port(&fake, &env, "cloud_budget_status", "{}")
                .expect("dispatched");
        assert!(ok && !err);
        let parsed = Json::parse(&budget_json).expect("valid json");
        assert_eq!(
            parsed.field("today_spend_usd").and_then(Json::as_str),
            Some("$0.15")
        );
        assert_eq!(
            parsed
                .field("remaining_headroom_usd")
                .and_then(Json::as_str),
            Some("$28.00")
        );
        assert_eq!(
            parsed
                .field("suspect_unreaped_count")
                .and_then(Json::as_u64),
            Some(0)
        );

        let (audit_json, ok, err) =
            exec_cloud_tool_with_port(&fake, &env, "cloud_lease_audit", "{}").expect("dispatched");
        assert!(ok && !err);
        let audit = Json::parse(&audit_json).expect("valid json");
        assert_eq!(audit.field("clean").and_then(Json::as_bool), Some(true));
        assert_eq!(audit.field("active_leases").and_then(Json::as_u64), Some(0));
    }

    #[test]
    fn cloud_offload_plan_returns_structured_decisions_offline() {
        let env = CloudBudgetEnvelope::default();
        let args = r#"{"profile":"c3d-standard-16-lssd","mins":60,"job_id":"job-test"}"#;

        let (allow_json, ok, _) = exec_cloud_tool_with_port(
            &FakeCloudComputeAdapter::normal(),
            &env,
            "cloud_offload_plan",
            args,
        )
        .expect("dispatched");
        assert!(ok);
        let doc = Json::parse(&allow_json).expect("valid json");
        assert_eq!(doc.field("decision").and_then(Json::as_str), Some("allow"));
        assert_eq!(
            doc.field("worst_case_usd").and_then(Json::as_str),
            Some("$0.20")
        );
        assert_eq!(
            doc.field("today_spend_usd").and_then(Json::as_str),
            Some("$0.15")
        );
        assert_eq!(
            doc.field("remaining_headroom_usd").and_then(Json::as_str),
            Some("$28.00")
        );
        assert_eq!(
            doc.field("suspect_unreaped_count").and_then(Json::as_u64),
            Some(0)
        );

        let (daily_json, ok, _) = exec_cloud_tool_with_port(
            &FakeCloudComputeAdapter::daily_cap_hit(),
            &env,
            "cloud_offload_plan",
            args,
        )
        .expect("dispatched");
        assert!(ok);
        let daily_doc = Json::parse(&daily_json).expect("valid json");
        assert_eq!(
            daily_doc.field("decision").and_then(Json::as_str),
            Some("escalate_daily_cap_exceeded")
        );

        let (orphan_json, ok, _) = exec_cloud_tool_with_port(
            &FakeCloudComputeAdapter::with_unreaped_orphans(3),
            &env,
            "cloud_offload_plan",
            args,
        )
        .expect("dispatched");
        assert!(ok);
        let orphan_doc = Json::parse(&orphan_json).expect("valid json");
        assert_eq!(
            orphan_doc.field("decision").and_then(Json::as_str),
            Some("deny_unreaped_orphans")
        );
        assert_eq!(
            orphan_doc
                .field("suspect_unreaped_count")
                .and_then(Json::as_u64),
            Some(3)
        );
    }
}
