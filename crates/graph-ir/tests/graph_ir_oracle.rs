//! Room-1 verifier oracles for zero-dep `graph-ir` codec, validation, and density budgets.

use graph_ir::{
    Direction, GraphEdge, GraphGroup, GraphNode, LayerBand, LayerItem, MAX_DOCUMENT_BYTES,
    MAX_GRAPH_NODES, MatrixCell, MetricChip, NodeStatus, SeqActor, SeqEvent, StepNode,
    VISUAL_DOCUMENT_JSON_SCHEMA, VisualDocument, VisualSpec, decode_document, encode_document,
    validate_document,
};

#[test]
fn round_trips_and_validates_all_five_visual_spec_variants() {
    let docs = vec![
        VisualDocument {
            title: String::from("Request Pipeline"),
            caption: Some(String::from("End-to-end turn flow")),
            metrics: vec![MetricChip {
                label: String::from("TTFT"),
                value: String::from("180ms"),
                status: NodeStatus::Ok,
            }],
            spec: VisualSpec::Pipeline {
                steps: vec![
                    StepNode {
                        id: String::from("s1"),
                        label: String::from("Plan"),
                        subtitle: Some(String::from("GLM-5.3-Flash")),
                        status: NodeStatus::Ok,
                        detail: Some(String::from("Bounded O(1) QueryPlan")),
                        file_ref: Some(String::from(
                            "crates/hexcore-runtime/src/transducer.rs:245",
                        )),
                    },
                    StepNode {
                        id: String::from("s2"),
                        label: String::from("Execute"),
                        subtitle: Some(String::from("Sticky KV loop")),
                        status: NodeStatus::Active,
                        detail: None,
                        file_ref: None,
                    },
                ],
                direction: Some(Direction::LeftToRight),
            },
        },
        VisualDocument {
            title: String::from("Hexagonal Layers"),
            caption: None,
            metrics: Vec::new(),
            spec: VisualSpec::Layers {
                bands: vec![LayerBand {
                    id: String::from("b1"),
                    label: String::from("Protocol Ring"),
                    subtitle: Some(String::from("Zero deps")),
                    status: NodeStatus::Ok,
                    items: vec![LayerItem {
                        id: String::from("i1"),
                        label: String::from("graph-ir"),
                        subtitle: Some(String::from("no_std")),
                        status: NodeStatus::Ok,
                        detail: Some(String::from("Shared IR across HexCore and Milieu")),
                        file_ref: Some(String::from("crates/graph-ir/src/lib.rs")),
                    }],
                }],
            },
        },
        VisualDocument {
            title: String::from("Engine Tradeoffs"),
            caption: Some(String::from("Pure Rust vs JS worker")),
            metrics: Vec::new(),
            spec: VisualSpec::Matrix {
                rows: vec![String::from("graphlay"), String::from("elkjs")],
                cols: vec![String::from("Bundle"), String::from("Compounds")],
                cells: vec![
                    MatrixCell {
                        row: 0,
                        col: 0,
                        text: String::from("0 KB JS"),
                        status: NodeStatus::Ok,
                        detail: Some(String::from("Runs server-side in Rust")),
                    },
                    MatrixCell {
                        row: 1,
                        col: 0,
                        text: String::from("1.5 MB"),
                        status: NodeStatus::Warn,
                        detail: None,
                    },
                ],
            },
        },
        VisualDocument {
            title: String::from("Arbiter Escalation"),
            caption: None,
            metrics: Vec::new(),
            spec: VisualSpec::Sequence {
                actors: vec![
                    SeqActor {
                        id: String::from("runner"),
                        label: String::from("Runner"),
                        subtitle: None,
                        status: NodeStatus::Active,
                    },
                    SeqActor {
                        id: String::from("arbiter"),
                        label: String::from("Arbiter"),
                        subtitle: None,
                        status: NodeStatus::Ok,
                    },
                ],
                events: vec![SeqEvent {
                    from: String::from("runner"),
                    to: String::from("arbiter"),
                    label: String::from("Blackboard packet"),
                    note: Some(String::from("<= 8k tokens")),
                    status: NodeStatus::Warn,
                }],
            },
        },
        VisualDocument {
            title: String::from("System Topology"),
            caption: None,
            metrics: Vec::new(),
            spec: VisualSpec::Graph {
                nodes: vec![
                    GraphNode {
                        id: String::from("a"),
                        label: String::from("HexCore"),
                        subtitle: Some(String::from("Daemon")),
                        status: NodeStatus::Ok,
                        group: Some(String::from("core")),
                        detail: Some(String::from("Owns durable WAL")),
                        file_ref: None,
                    },
                    GraphNode {
                        id: String::from("b"),
                        label: String::from("Milieu"),
                        subtitle: Some(String::from("PWA + TUI")),
                        status: NodeStatus::Active,
                        group: None,
                        detail: None,
                        file_ref: None,
                    },
                ],
                edges: vec![GraphEdge {
                    from: String::from("a"),
                    to: String::from("b"),
                    label: Some(String::from("UDS v1")),
                    dashed: false,
                    status: NodeStatus::Ok,
                }],
                groups: vec![GraphGroup {
                    id: String::from("core"),
                    label: String::from("Runtime"),
                    parent: None,
                    status: NodeStatus::Neutral,
                }],
                direction: Some(Direction::LeftToRight),
            },
        },
    ];

    for doc in &docs {
        assert!(
            validate_document(doc).is_ok(),
            "expected valid: {:?}",
            doc.title
        );
        let encoded = encode_document(doc);
        let decoded = decode_document(&encoded).expect("decode round-trip");
        assert_eq!(&decoded, doc, "round-trip mismatch for {}", doc.title);
    }
    assert!(VISUAL_DOCUMENT_JSON_SCHEMA.len() <= 1_600);
}

#[test]
fn decodes_flattened_llm_payload_format() {
    let raw = r#"{"title":"Quick Flow","kind":"pipeline","steps":[{"id":"a","label":"Start"},{"id":"b","label":"End","status":"ok"}]}"#;
    let doc = decode_document(raw).expect("decode flattened");
    assert!(validate_document(&doc).is_ok());
    assert_eq!(doc.spec.kind_str(), "pipeline");
    assert_eq!(doc.spec.primary_count(), 2);
}

#[test]
fn rejects_duplicate_ids_dangling_edges_missing_parents_and_group_cycles() {
    let bad_graph = VisualDocument {
        title: String::from("Broken"),
        caption: None,
        metrics: Vec::new(),
        spec: VisualSpec::Graph {
            nodes: vec![
                GraphNode {
                    id: String::from("n1"),
                    label: String::from("One"),
                    subtitle: None,
                    status: NodeStatus::Neutral,
                    group: Some(String::from("missing_grp")),
                    detail: None,
                    file_ref: None,
                },
                GraphNode {
                    id: String::from("n1"),
                    label: String::from("Dup"),
                    subtitle: None,
                    status: NodeStatus::Neutral,
                    group: None,
                    detail: None,
                    file_ref: None,
                },
            ],
            edges: vec![GraphEdge {
                from: String::from("n1"),
                to: String::from("ghost"),
                label: None,
                dashed: false,
                status: NodeStatus::Neutral,
            }],
            groups: vec![
                GraphGroup {
                    id: String::from("g1"),
                    label: String::from("G1"),
                    parent: Some(String::from("g2")),
                    status: NodeStatus::Neutral,
                },
                GraphGroup {
                    id: String::from("g2"),
                    label: String::from("G2"),
                    parent: Some(String::from("g1")),
                    status: NodeStatus::Neutral,
                },
            ],
            direction: None,
        },
    };
    let codes: Vec<&str> = validate_document(&bad_graph)
        .expect_err("must fail")
        .into_iter()
        .map(|e| e.code)
        .collect();
    assert!(codes.contains(&"duplicate_id"), "{codes:?}");
    assert!(codes.contains(&"dangling_edge"), "{codes:?}");
    assert!(codes.contains(&"dangling_group"), "{codes:?}");
    assert!(codes.contains(&"group_cycle"), "{codes:?}");
}

#[test]
fn rejects_matrix_oob_and_oversized_cognitive_budgets() {
    let bad_matrix = VisualDocument {
        title: String::from("Matrix"),
        caption: None,
        metrics: Vec::new(),
        spec: VisualSpec::Matrix {
            rows: vec![String::from("R0")],
            cols: vec![String::from("C0")],
            cells: vec![
                MatrixCell {
                    row: 0,
                    col: 0,
                    text: String::from("A"),
                    status: NodeStatus::Ok,
                    detail: None,
                },
                MatrixCell {
                    row: 0,
                    col: 0,
                    text: String::from("Dup"),
                    status: NodeStatus::Ok,
                    detail: None,
                },
                MatrixCell {
                    row: 2,
                    col: 0,
                    text: String::from("OOB"),
                    status: NodeStatus::Err,
                    detail: None,
                },
            ],
        },
    };
    let mcodes: Vec<&str> = validate_document(&bad_matrix)
        .expect_err("must fail")
        .into_iter()
        .map(|e| e.code)
        .collect();
    assert!(mcodes.contains(&"duplicate_matrix_cell"), "{mcodes:?}");
    assert!(mcodes.contains(&"matrix_cell_oob"), "{mcodes:?}");

    let too_many_nodes = (0..=MAX_GRAPH_NODES)
        .map(|i| GraphNode {
            id: format!("n{i}"),
            label: format!("N{i}"),
            subtitle: None,
            status: NodeStatus::Neutral,
            group: None,
            detail: None,
            file_ref: None,
        })
        .collect();
    let big = VisualDocument {
        title: String::from("Wall of boxes"),
        caption: None,
        metrics: Vec::new(),
        spec: VisualSpec::Graph {
            nodes: too_many_nodes,
            edges: Vec::new(),
            groups: Vec::new(),
            direction: None,
        },
    };
    assert!(
        validate_document(&big)
            .expect_err("must cap nodes")
            .iter()
            .any(|e| e.code == "too_many_nodes")
    );

    let huge = format!("{{\"title\":\"{}\"}}", "x".repeat(MAX_DOCUMENT_BYTES + 16));
    assert!(decode_document(&huge).is_err());
}
