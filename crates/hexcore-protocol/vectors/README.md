# HexCore Protocol v1 Conformance Vectors

Independent verifier oracle for `docs/specs/hexcore-protocol-v1.md` (r5).
This directory is a `Trust-Boundary: verifier` path (`verification/trust-boundary.toml`); never modify vectors in the same commit as codec or daemon implementation code.

## Directory Layout

- `codec/*.json` — byte-exact encode/decode and rejection cases, split by message family:
  - `envelope.json`, `hello.json`, `queries.json`, `submit.json`, `resolve_park.json`, `errors.json`, `device_admin.json`: full v1 wire frames (request envelopes `{"v":1,"id":...,"op":...}` and response envelopes `{"v":1,"id":...,"ok":...}`).
  - `events.json`: standalone `SequencedEvent` objects (`{"seq":...,"work_item_id":...,"type":...}`).
- `digest.json` — §8.5 approval confirm digest vectors (`cases`) computed independently over `hexcore.confirm.v1\0<rule_id>\0<tool_name>\0<canonical_args_json>\0<confirm_prompt>` plus FIPS 180-4 SHA-256 reference vectors (`sha256_reference`, §2.3).
- `scenarios/*.json` — real-daemon behavioral scenarios executed against `adapters/llm-fake` (§10.2).

## File Formats (§10)

### Codec files (`codec/*.json`)

```json
{"cases":[{"name":"...","json":"...","expect":"roundtrip"|"reject","error_code":"...","canonical":"..."}]}
```

- `json` is the exact wire line as a JSON string.
- `expect: "roundtrip"` asserts `encode(decode(json)) == canonical` when `canonical` is present, or `encode(decode(json)) == json` when `canonical` is omitted, byte for byte.
- `expect: "reject"` asserts `decode(json)` fails with the §4.3 `error_code`.

### Normative Encoder Rules (§10.1)

1. Object keys appear in the exact order shown in these vectors. For fields carried unchanged from v0, key order follows the v0 encoders in `crates/hexcore-ports/src/surface.rs` (`wire` module).
2. Zero whitespace outside JSON string literals; plain decimal integers.
3. Strings escape identically to `crates/hexcore-kernel/src/json.rs::push_json_escaped`: `\"`, `\\`, `\n`, `\r`, `\t`, other `U+0000..=U+001F` as lowercase `\u00xx` (including `\u0008` and `\u000c`), and all other UTF-8 characters (including `/` and non-ASCII) emitted raw.
4. Absent optional fields (`?`) are omitted rather than written as `null`. Explicitly nullable fields (`response.id` on `bad_json`/`bad_request`, `snapshot.active_head`) emit `null` when absent.

### Digest file (`digest.json`)

- `cases`: `[{"name","rule_id","tool_name","canonical_args_json","confirm_prompt","digest"}]` (64 lowercase hex chars).
- `sha256_reference`: `[{"name","input","digest"}]` (FIPS 180-4 vectors for §2.3).

### Scenario files (`scenarios/*.json`)

Each file holds `{"name","description","given","steps":[...]}` using the §10.2 directives (`connect`, `send`, `expect`, `close`, `restart_daemon`, `concurrent`) plus documented harness helpers for §10.2-required scenarios (`send.line_repeat` for >1 MiB lines, `expect.eof`, `expect.capture`, `concurrent.expect_set`, `advance_clock`, and `expect_second_daemon_refused`). When a `poll_deltas` step is followed by an `expect` matching `$contains_event` or `$contains_ordered`, the runner drains batches (advancing `since_seq` to `head_seq`) up to `wait_ms` until the expected event(s) arrive.

## Adding Cases

1. Add cases only in verifier-room commits carrying `Trust-Boundary: verifier`.
2. Verify every `json` (except `bad_json` rejects) and every `canonical` parses as valid JSON, follows `push_json_escaped` escaping and normative key order, and cross-checks any `turn_parked` / `resolve_park` digest against `digest.json`.
3. Never commit ad-hoc generator scripts into the repository.
