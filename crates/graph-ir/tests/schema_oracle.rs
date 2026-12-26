//! Room-1 verifier oracle for `VISUAL_DOCUMENT_JSON_SCHEMA` compactness and matrix cell typing.

use graph_ir::VISUAL_DOCUMENT_JSON_SCHEMA;

#[test]
fn visual_schema_stays_within_zone1_budget_and_types_matrix_cells() {
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA.len() <= 1_600,
        "schema exceeded 1600-byte budget: {} bytes",
        VISUAL_DOCUMENT_JSON_SCHEMA.len()
    );
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA
            .contains(r#""row":{"type":"integer"}"#),
        "matrix cell row must be typed integer: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA
            .contains(r#""col":{"type":"integer"}"#),
        "matrix cell col must be typed integer: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA
            .contains(r#""text":{"type":"string"}"#),
        "matrix cell text must be typed string: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA
            .contains(r#""required":["row","col","text"]"#),
        "matrix cell required must declare row, col, text: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );
}
