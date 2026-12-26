#![forbid(unsafe_code)]

//! Room-1 verifier oracle for `VISUAL_DOCUMENT_JSON_SCHEMA` compactness (`<= 1,850` B),
//! `$ref`-free flat layout, matrix cell typing, required item properties for
//! `timeline` (`bands`), `sequence` (`actors`), and `hierarchy`, and canonical `status` enums.

use std::collections::BTreeMap;

use graph_ir::VISUAL_DOCUMENT_JSON_SCHEMA;

const CANONICAL_STATUS_ENUM: &[&str] = &["neutral", "ok", "warn", "err", "planned", "active"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum SchemaJson {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<SchemaJson>),
    Object(BTreeMap<String, SchemaJson>),
}

impl SchemaJson {
    fn field(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

struct MiniParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> MiniParser<'a> {
    fn parse_doc(raw: &'a str) -> SchemaJson {
        let mut p = Self {
            bytes: raw.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing bytes in schema JSON");
        val
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) {
        self.skip_ws();
        assert!(
            self.pos < self.bytes.len() && self.bytes[self.pos] == expected,
            "expected `{}` at offset {}",
            char::from(expected),
            self.pos
        );
        self.pos += 1;
    }

    fn parse_string(&mut self) -> String {
        self.expect_byte(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    out.push(match esc {
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        other => char::from(other),
                    });
                }
                _ => out.push(char::from(b)),
            }
        }
        panic!("unterminated JSON string in schema");
    }

    fn parse_value(&mut self) -> SchemaJson {
        self.skip_ws();
        match self.bytes[self.pos] {
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                let mut map = BTreeMap::new();
                if self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                    return SchemaJson::Object(map);
                }
                loop {
                    let key = self.parse_string();
                    self.expect_byte(b':');
                    map.insert(key, self.parse_value());
                    self.skip_ws();
                    if self.bytes[self.pos] == b',' {
                        self.pos += 1;
                    } else {
                        self.expect_byte(b'}');
                        return SchemaJson::Object(map);
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                let mut arr = Vec::new();
                if self.bytes[self.pos] == b']' {
                    self.pos += 1;
                    return SchemaJson::Array(arr);
                }
                loop {
                    arr.push(self.parse_value());
                    self.skip_ws();
                    if self.bytes[self.pos] == b',' {
                        self.pos += 1;
                    } else {
                        self.expect_byte(b']');
                        return SchemaJson::Array(arr);
                    }
                }
            }
            b'"' => SchemaJson::Str(self.parse_string()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                SchemaJson::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                SchemaJson::Bool(false)
            }
            b'n' => {
                assert!(self.bytes[self.pos..].starts_with(b"null"));
                self.pos += 4;
                SchemaJson::Null
            }
            c if c.is_ascii_digit() => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii digits");
                SchemaJson::Uint(s.parse::<u64>().expect("valid u64"))
            }
            other => panic!(
                "unexpected JSON byte `{}` at {}",
                char::from(other),
                self.pos
            ),
        }
    }
}

fn has_required_fields(obj_schema: &SchemaJson, expected: &[&str]) -> bool {
    let Some(req) = obj_schema.field("required").and_then(SchemaJson::as_array) else {
        return false;
    };
    let present: Vec<&str> = req.iter().filter_map(SchemaJson::as_str).collect();
    expected.iter().all(|want| present.contains(want))
}

fn collect_status_schemas<'a>(node: &'a SchemaJson, out: &mut Vec<&'a SchemaJson>) {
    match node {
        SchemaJson::Object(map) => {
            if let Some(st) = map
                .get("properties")
                .and_then(SchemaJson::as_object)
                .and_then(|p| p.get("status"))
            {
                out.push(st);
            }
            for child in map.values() {
                collect_status_schemas(child, out);
            }
        }
        SchemaJson::Array(items) => {
            for item in items {
                collect_status_schemas(item, out);
            }
        }
        _ => {}
    }
}

#[test]
fn visual_schema_stays_within_zone1_budget_and_types_all_visual_kinds_and_statuses() {
    assert!(
        VISUAL_DOCUMENT_JSON_SCHEMA.len() <= 1_850,
        "schema exceeded 1850-byte Zone-1 budget: {} bytes",
        VISUAL_DOCUMENT_JSON_SCHEMA.len()
    );
    assert!(
        !VISUAL_DOCUMENT_JSON_SCHEMA.contains("\"$ref\""),
        "schema must remain $ref-free: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );

    let root = MiniParser::parse_doc(VISUAL_DOCUMENT_JSON_SCHEMA);
    assert!(has_required_fields(&root, &["title", "spec"]));
    let spec = root
        .field("properties")
        .and_then(|p| p.field("spec"))
        .expect("root.properties.spec");
    assert!(has_required_fields(spec, &["kind"]));
    let spec_props = spec.field("properties").expect("spec.properties");

    // 1. Matrix cell integer/string typing and required fields.
    let cell_item = spec_props
        .field("cells")
        .and_then(|c| c.field("items"))
        .expect("cells.items");
    let cell_props = cell_item.field("properties").expect("cell properties");
    for (k, ty) in [("row", "integer"), ("col", "integer"), ("text", "string")] {
        assert_eq!(
            cell_props
                .field(k)
                .and_then(|f| f.field("type"))
                .and_then(SchemaJson::as_str),
            Some(ty),
            "matrix cell `{k}` must have type `{ty}`"
        );
    }
    assert!(has_required_fields(cell_item, &["row", "col", "text"]));

    // 2. Spec kind enum includes timeline and hierarchy alongside existing kinds.
    let kinds: Vec<&str> = spec_props
        .field("kind")
        .and_then(|k| k.field("enum"))
        .and_then(SchemaJson::as_array)
        .expect("kind.enum")
        .iter()
        .filter_map(SchemaJson::as_str)
        .collect();
    for want in [
        "pipeline",
        "layers",
        "matrix",
        "sequence",
        "graph",
        "timeline",
        "hierarchy",
    ] {
        assert!(
            kinds.contains(&want),
            "kind.enum missing `{want}`: {kinds:?}"
        );
    }

    // 3. `timeline` (`bands`) and `sequence` (`actors`) require `id` and `label`.
    let band_item = spec_props
        .field("bands")
        .and_then(|b| b.field("items"))
        .expect("bands.items");
    assert!(
        has_required_fields(band_item, &["id", "label"]),
        "timeline/layers `bands.items` must require `id` and `label`: {band_item:?}"
    );
    let actor_item = spec_props
        .field("actors")
        .and_then(|a| a.field("items"))
        .expect("actors.items");
    assert!(
        has_required_fields(actor_item, &["id", "label"]),
        "sequence `actors.items` must require `id` and `label`: {actor_item:?}"
    );

    // 4. `hierarchy` declares required node properties (`id`, `label` + tree/parent carrier).
    let has_dedicated_hierarchy =
        ["root", "roots", "tree", "hierarchy", "items"]
            .iter()
            .any(|key| {
                spec_props.field(key).is_some_and(|prop| {
                    has_required_fields(prop.field("items").unwrap_or(prop), &["id", "label"])
                })
            });
    let has_parent_typed_nodes = spec_props
        .field("nodes")
        .and_then(|n| n.field("items"))
        .is_some_and(|it| {
            has_required_fields(it, &["id", "label"])
                && it
                    .field("properties")
                    .and_then(|p| p.field("parent"))
                    .is_some()
        });
    assert!(
        has_dedicated_hierarchy || has_parent_typed_nodes,
        "hierarchy spec must declare required node properties: {VISUAL_DOCUMENT_JSON_SCHEMA}"
    );

    // 5. Every `status` property declares canonical NodeStatus enum values.
    let mut status_schemas = Vec::new();
    collect_status_schemas(&root, &mut status_schemas);
    assert!(status_schemas.len() >= 2);
    for st in status_schemas {
        let vals: Vec<&str> = st
            .field("enum")
            .and_then(SchemaJson::as_array)
            .unwrap_or_else(|| panic!("status property missing enum: {st:?}"))
            .iter()
            .filter_map(SchemaJson::as_str)
            .collect();
        for tok in CANONICAL_STATUS_ENUM {
            assert!(vals.contains(tok), "status enum missing `{tok}`: {vals:?}");
        }
    }
}
