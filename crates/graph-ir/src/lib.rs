#![no_std]
#![forbid(unsafe_code)]

//! Pure Sans-I/O visual diagram intermediate representation (`VisualDocument` / `VisualSpec`),
//! deterministic bounded JSON codec, JSON Schema contract, and referential-integrity validator.
//!
//! Shared across `HexCore` (`emit_visual` tool) and `Milieu` (`milieu-visual` two-tier renderer).
//! Zero external dependencies; compiles cleanly to `wasm32-unknown-unknown`.

extern crate alloc;

pub mod codec;
pub mod encode;
pub mod json;
pub mod schema;
pub mod spec;
pub mod validate;

pub use codec::{CodecError, decode_document};
pub use encode::encode_document;
pub use schema::VISUAL_DOCUMENT_JSON_SCHEMA;
pub use spec::{
    Direction, GraphEdge, GraphGroup, GraphNode, LayerBand, LayerItem, MatrixCell, MetricChip,
    NodeStatus, SeqActor, SeqEvent, StepNode, VisualDocument, VisualSpec,
};
pub use validate::{
    MAX_DOCUMENT_BYTES, MAX_GRAPH_EDGES, MAX_GRAPH_GROUPS, MAX_GRAPH_NODES, MAX_LAYER_BANDS,
    MAX_LAYER_ITEMS, MAX_MATRIX_COLS, MAX_MATRIX_ROWS, MAX_PIPELINE_STEPS, MAX_SEQUENCE_ACTORS,
    MAX_SEQUENCE_EVENTS, ValidationError, validate_document,
};
