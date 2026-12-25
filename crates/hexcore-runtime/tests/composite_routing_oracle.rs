use hexcore_app::composite_profile::ComputeTopology;
use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::retrieval_funnel::{DrexGateConfig, RoutePolicy, TypedAnswerDist};
use hexcore_runtime::catalog::default_pricing_for_model;
use hexcore_runtime::{
    CompositeOrchestrator, has_error_diagnostics, lane_session_affinity_key,
    parse_rustc_json_diagnostics,
};

#[test]
fn sovereign_profile_pricing_affinity_and_rustc_diag_parser_verify() {
    assert!(
        CompositeOrchestrator::new(
            SystemProfileId::Sovereign,
            ComputeTopology::CloudOnly,
            DrexGateConfig::default(),
        )
        .is_err()
    );

    let sov = CompositeOrchestrator::new(
        SystemProfileId::Sovereign,
        ComputeTopology::SingleNode6G,
        DrexGateConfig::default(),
    )
    .expect("sovereign single node");
    let ok = TypedAnswerDist {
        id: String::from("ok"),
        probs: vec![0.1, 0.9],
    };
    let direct = TypedAnswerDist {
        id: String::from("r"),
        probs: vec![0.9, 0.1],
    };
    let low_blast = TypedAnswerDist {
        id: String::from("b"),
        probs: vec![1.0, 0.0, 0.0, 0.0, 0.0],
    };
    assert_eq!(
        sov.route_preflight(&ok, &direct, &low_blast),
        RoutePolicy::LocalOnly
    );

    let tandem = CompositeOrchestrator::new(
        SystemProfileId::Tandem,
        ComputeTopology::SplitLoom6G4G,
        DrexGateConfig::default(),
    )
    .expect("tandem split");
    assert_eq!(
        tandem.route_preflight(&ok, &direct, &low_blast),
        RoutePolicy::DirectRunner
    );

    let drex_key = lane_session_affinity_key("sess-42", "accounts/fireworks/models/drex");
    let runner_key = lane_session_affinity_key("sess-42", "deepseek-v4p1-flash-1214");
    assert_ne!(drex_key, runner_key);

    let drex_price = default_pricing_for_model("accounts/fireworks/models/drex");
    assert_eq!(
        (
            drex_price.input_nusd_per_token,
            drex_price.cached_input_nusd_per_token,
            drex_price.output_nusd_per_token
        ),
        (35, 7, 0)
    );
    let glm_price = default_pricing_for_model("accounts/fireworks/models/glm-5p4");
    assert_eq!(
        (
            glm_price.input_nusd_per_token,
            glm_price.cached_input_nusd_per_token,
            glm_price.output_nusd_per_token
        ),
        (1_400, 260, 4_200)
    );

    let sample_json = r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0382"},"message":"borrow of moved value","spans":[{"file_name":"src/lib.rs","line_start":12,"line_end":15,"is_primary":true}]}}"#;
    let diags = parse_rustc_json_diagnostics(sample_json);
    assert_eq!(diags.len(), 1);
    assert!(has_error_diagnostics(&diags));
    assert!(
        diags[0]
            .to_summary_line()
            .contains("E0382 src/lib.rs:12-15")
    );
}
