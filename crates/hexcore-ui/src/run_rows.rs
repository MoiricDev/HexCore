//! Inspector Execution-tab rows: run state, real workflow steps, and token versus cache-hit split.

use hexcore_ports::surface::WorkflowStepSnapshot;

use crate::store::UiWorkspaceStore;
use crate::view::HxComponent;

/// Builds the progress, step graph, and token/cache rows for the Execution tab.
pub(crate) fn execution_rows(
    store: &UiWorkspaceStore,
    run_label: &str,
    dag_nodes: Vec<WorkflowStepSnapshot>,
) -> Vec<HxComponent> {
    let rt = &store.runtime;
    vec![
        HxComponent::ProgressBar {
            label: format!("{run_label} · {}%", rt.progress_pct),
            pct: rt.progress_pct,
            amber_meter: false,
        },
        HxComponent::DagNodeList { nodes: dag_nodes },
        HxComponent::KeyValueList {
            rows: vec![
                (String::from("Turn"), format!("#{}", rt.turn_number)),
                (
                    String::from("Tokens"),
                    format!("{} in · {} out", rt.input_tokens, rt.output_tokens),
                ),
                (
                    String::from("Cache hit"),
                    format!("{} tok · {}%", rt.cached_tokens, rt.kv_total_pct),
                ),
                (String::from("Speed"), format!("{}/s", rt.tokens_per_sec)),
                (
                    String::from("Zone 2 context"),
                    format!("{}%", store.daily.zone2_usage_pct),
                ),
            ],
        },
        HxComponent::ProgressBar {
            label: format!("Cache hit {}%", rt.kv_total_pct),
            pct: rt.kv_total_pct,
            amber_meter: true,
        },
    ]
}
