# Arrow Blackboard Contract (`GLAWARRW` v2)

Mapping contract from `anti-cheat-scorecard` check findings onto `graphlaw` CanonArrow v2 slab payloads.

Status: contract specification only. Neither `anti-cheat-scorecard` nor `graphlaw::egress::arrow` currently emits or consumes this slab format (`graphlaw/src/egress/arrow.rs` is Phase 1 header-only).

## 1. 128-Byte Header Layout

Defined by `ArrowEgressHeader` (`#[repr(C, align(64))]`, `SIZE = 128`) in `graphlaw/src/egress/arrow.rs`. All integer fields are little-endian on the wire.

| Wire Offset | Size (B) | Field | Type | Value / Constraint |
| --- | --- | --- | --- | --- |
| `0..8` | 8 | `magic` | `[u8; 8]` | `b"GLAWARRW"` |
| `8..10` | 2 | `schema_version` | `u16` | `0x0002` |
| `10..12` | 2 | `flags` | `u16` | Bitmask `FLAGS_MASK = 0x0007` (see below) |
| `12..16` | 4 | `batch_count` | `u32` | Number of record batches in payload |
| `16..20` | 4 | `payload_offset` | `u32` | Always `128` |
| `20..28` | 8 | `payload_byte_len` | `u64` | Length of payload region in bytes |
| `28..36` | 8 | `total_byte_len` | `u64` | Must equal `payload_byte_len + 128 + 64` (header + payload + 64B trailing padding) |
| `36..68` | 32 | `triples_digest` | `[u8; 32]` | `SHA-512[..32]` over triples-side witness |
| `68..100` | 32 | `columnar_digest` | `[u8; 32]` | `SHA-512[..32]` over payload region |
| `100..128` | 28 | `reserved` | zero-filled | Must be all `0x00` bytes on the wire |

Struct-vs-wire note: in Rust memory, `#[repr(C, align(64))]` inserts 4 bytes of alignment padding between `payload_offset: u32` (offset 16) and `payload_byte_len: u64` (offset 24), so the struct field `reserved` is `[u8; 24]`. `to_bytes()` / `from_bytes()` pack integers contiguously without that padding, so the wire reserved region is `100..128` (28 zero bytes).

### Flags (`u16`)

| Bit | Constant | Mask | Meaning |
| --- | --- | --- | --- |
| 0 | `FLAG_HAS_NULLS` | `0x0001` | One or more columns contain null entries |
| 1 | `FLAG_BIG_ENDIAN` | `0x0002` | Payload buffers are big-endian (producers should leave `0` for LE) |
| 2 | `FLAG_STRICT_PROJECTION_ORDER` | `0x0004` | Columns appear in exact contract order (`check_id`, `score`, `risk`, `file_hash`) |
| 3..15 | (undefined) | `0xFFF8` | Must be `0`; rejected with `BadFlags` |

### Header Admission Errors (`ArrowEgressHeaderError`)

`from_bytes()` fails closed on:
- `BadMagic` (`bytes[0..8] != b"GLAWARRW"`)
- `BadSchemaVersion(u16)` (`schema_version != 0x0002`)
- `BadFlags(u16)` (`flags & !0x0007 != 0`)
- `BadPayloadOffset(u32)` (`payload_offset != 128`)
- `BadTotalLen { payload_byte_len, total_byte_len }` (`payload_byte_len.checked_add(192) != Some(total_byte_len)`)
- `ReservedNotZero` (any byte in `bytes[100..128]` is non-zero)

### Empty / Non-Tabular Digest

When a run produces zero rows (`batch_count == 0`, `payload_byte_len == 0`, `total_byte_len == 192`), set `columnar_digest` to `canon_arrow_empty_v1()` = `SHA-512[..32](b"CANON_ARROW_EMPTY_V1")`.

## 2. Slab Column Mapping

One row represents one finding emitted for a check in `anti-cheat-scorecard`. When `FLAG_STRICT_PROJECTION_ORDER` (`0x0004`) is set, columns must appear in the order below.

| # | Column | Arrow Type | Nullable | Source in `anti-cheat-scorecard` | Encoding Rule |
| --- | --- | --- | --- | --- | --- |
| 0 | `check_id` | `Utf8` | No | `checker.CheckResult.Name` ([checker/check_result.go](../checker/check_result.go)) / `finding.Finding.Probe` ([finding/finding.go](../finding/finding.go)) | Check name (e.g. `"Anti-Cheat"` from `checks.CheckAntiCheat` in [checks/anti_cheat.go](../checks/anti_cheat.go)), or `"<CheckName>:<ProbeID>"` when disambiguating probe-level findings. For `AntiCheatMatch` rows ([checker/raw_result.go](../checker/raw_result.go)), use `PatternID` or `"Anti-Cheat:<PatternID>"`. |
| 1 | `score` | `Int8` | No | `checker.CheckResult.Score` ([checker/check_result.go](../checker/check_result.go)) | Exact check score in `[-1, 10]`: `InconclusiveResultScore = -1`, `MinResultScore = 0`, `MaxResultScore = 10`. For `Anti-Cheat`, this is the proportional score across the 9 probes in [checks/evaluation/anti_cheat.go](../checks/evaluation/anti_cheat.go). |
| 2 | `risk` | `UInt8` | No | `CheckDoc.GetRisk()` ([docs/checks/doc.go](../docs/checks/doc.go)) / [docs/checks/internal/checks.yaml](../docs/checks/internal/checks.yaml); weights in `Result.GetAggregateScore()` ([pkg/scorecard/scorecard_result.go](../pkg/scorecard/scorecard_result.go)) | Enum mapping matching `GetAggregateScore` risk labels: `0 = Unknown`, `1 = Low` (weight 2.5), `2 = Medium` (weight 5.0; `Anti-Cheat` default), `3 = High` (weight 7.5), `4 = Critical` (weight 10.0). |
| 3 | `file_hash` | `FixedSizeBinary(32)` | Yes | `finding.Location.Path` ([finding/finding.go](../finding/finding.go)) / `checker.AntiCheatMatch.Path` ([checker/raw_result.go](../checker/raw_result.go)) | `SHA-512[..32]` of raw file bytes at scan time (capped consistently with `maxAntiCheatFileBytes = 2 << 20` in [checks/raw/anti_cheat.go](../checks/raw/anti_cheat.go) when emitted by that collector). Set null (and set `FLAG_HAS_NULLS`) when `Location == nil`, `Location.Path == ""`, or the finding targets a non-file resource (`FileTypeURL`). |

## 3. Gaps / Producer Responsibilities

- `anti-cheat-scorecard` does not currently store per-file content digests in `finding.Location` or `checker.AntiCheatMatch`. The slab writer must compute `file_hash` from the scanned file bytes (or emit null with `FLAG_HAS_NULLS` set).
- `graphlaw/src/egress/arrow.rs` defines only `ArrowEgressHeader` and `canon_arrow_empty_v1()`. Payload framing, record-batch serialization, and `triples_digest` binding are out of scope for this document.
- `docs/checks/internal/checks.yaml` assigns `Anti-Cheat` risk `Medium` (`risk = 2`). Per-pattern `AntiCheatMatch.Severity` strings are distinct from check-level `Risk` and are not mapped to the `risk` column here.

## 4. Referenced Files

- `graphlaw/src/egress/arrow.rs` — `ArrowEgressHeader`, `ArrowEgressHeaderError`, `canon_arrow_empty_v1`
- `anti-cheat-scorecard/checker/check_result.go` — `CheckResult`, `MinResultScore`, `MaxResultScore`, `InconclusiveResultScore`
- `anti-cheat-scorecard/checker/raw_result.go` — `AntiCheatMatch`, `AntiCheatData`
- `anti-cheat-scorecard/finding/finding.go` — `Finding`, `Location`, `FileType`, `Outcome`
- `anti-cheat-scorecard/checks/anti_cheat.go` — `CheckAntiCheat`, `AntiCheat`
- `anti-cheat-scorecard/checks/raw/anti_cheat.go` — `maxAntiCheatFileBytes`, file-scan collector
- `anti-cheat-scorecard/checks/evaluation/anti_cheat.go` — 9-probe proportional scoring for `Anti-Cheat`
- `anti-cheat-scorecard/pkg/scorecard/scorecard_result.go` — `Result`, `GetAggregateScore` risk weights
- `anti-cheat-scorecard/docs/checks/doc.go` — `CheckDoc.GetRisk`
- `anti-cheat-scorecard/docs/checks/internal/checks.yaml` — check risk classifications
