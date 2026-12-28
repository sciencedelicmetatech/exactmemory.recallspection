# L5 Checkpoint: Canonical Bytes

Status: v3.5.0 is an L5 candidate, unmeasured.
January AGMI measurement is pinned at `476eab9ed34929718c4d2da248d27ad273ac0855`.
v3.6.0 did not change the l5 sidecar.
Measured L4 is v3.2.0 at `c62ef7ada64928418a7e5d3251a6b65d005599b6`.
Do not claim L5 until AGMI measures v3.5.0 and awards it.

Core principle: `get(k) = value or Err(Tamper)`. No silent wrong.

This file defines the checkpoint bytes for
`exactmemory_recallspection/l5/checkpoint.py` and
`exactmemory_recallspection/l5/verify_l5.py` at the pinned commit.
An independent verifier must make the same bytes from the same core.

## 1. Signed core

The signed core has 8 fields only.

| Field | Type | Rule |
| --- | --- | --- |
| `bundle_sha256` | str | 64 hex, lowercase. sha256 of the bundle file bytes. |
| `crypto_suite` | str | `"ed25519-v1"` |
| `epoch` | int | Not bool. Not str. Not float. |
| `format` | str | `"recallspection-l5-checkpoint-v1"` |
| `prev_checkpoint_hash` | str | 64 hex, lowercase. Genesis is `"0"` repeated 64 times. |
| `seq` | int | Not bool. Not str. Not float. |
| `store_id` | str | Non-empty in the builder. |
| `tombstones` | list of str | Sorted. No duplicates. |

Builder rules that are stricter than the verifier:
builder rejects negative `seq` and `epoch`, empty `store_id`,
and bad hex length. Builder lowercases `bundle_sha256` and
`prev_checkpoint_hash`. Builder sorts and dedupes tombstones.

## 2. Canonical bytes

Make the bytes in this exact way:

1. Take the 8 core fields only.
2. Sort keys A to Z.
3. Use separators `,` and `:`. Use no spaces.
4. Use `ensure_ascii=False`.
5. Encode as UTF-8.
6. Add no newline at the end.

In Python:

```python
import json

def canonical_json(obj) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
```

Tombstones sort by Unicode codepoint.
The verifier does not fix tombstones.
Unsorted or duplicate tombstones are rejected.

Then:

```text
signed_bytes    = canonical_json(core)
checkpoint_hash = sha256(signed_bytes) as lowercase hex
signature       = Ed25519 sign(signed_bytes)
```

The Ed25519 key is separate from the HMAC keys.
The verifier needs no store and no HMAC key.

## 3. Example

This example is for reading only. It is not a test vector.
`bundle_sha256` here is the letter `b` repeated 64 times.

Core values: `store_id` is `"store-1"`, `seq` is `6`, `epoch` is `1`,
`prev_checkpoint_hash` is genesis,
`tombstones` is `["user_123", "user_9"]`.

Canonical bytes:

```text
{"bundle_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","crypto_suite":"ed25519-v1","epoch":1,"format":"recallspection-l5-checkpoint-v1","prev_checkpoint_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":6,"store_id":"store-1","tombstones":["user_123","user_9"]}
```

sha256 of those bytes:

```text
e5af687cfb0a97f1667be1797c36b0dbb744f5f09668832d0f6711c384a3b391
```

## 4. checkpoint.json and anchor.json

`checkpoint.json` has the 8 core fields, plus 2 fields:

- `checkpoint_hash`: sha256 of the canonical bytes, lowercase hex.
- `signature_hex`: Ed25519 signature over the canonical bytes, 128 hex.

`checkpoint_hash` and `signature_hex` are not in the signed bytes.
File spacing in `checkpoint.json` does not matter.
The verifier loads the JSON and rebuilds the core from the 8 fields.
Extra fields are ignored by the pinned verifier.

`anchor.json` is published outside the store.
It has these fields:

- `bundle_sha256`
- `checkpoint_hash`
- `crypto_suite`
- `epoch`
- `format`: `"recallspection-l5-anchor-v1"`
- `prev_checkpoint_hash`
- `pubkey_hex`: Ed25519 public key, 64 hex.
- `seq`
- `store_id`

The anchor has no `tombstones` field.
Tombstones are bound by `checkpoint_hash` and by the signature.
Neither the anchor nor the public key is read from the copy.
A checkpoint may travel with the copy if the anchor binds it.

## 5. Verifier

```text
python -m exactmemory_recallspection.l5.verify_l5 backup.portable checkpoint.json anchor.json --expected-pubkey <HEX>
```

The verifier takes only the copy, the checkpoint as untrusted input,
the anchor, and the expected public key.
It prints `PASS` or `REJECTED`, with a reason.
A pass means intact as of the anchor `seq` and `epoch`.

Check order in the pinned verifier:

1. Load checkpoint and anchor JSON.
2. Check anchor `format`, then checkpoint `format`.
3. If an expected public key is given, check it against anchor `pubkey_hex`.
4. Cross-check anchor and checkpoint: `store_id`, `seq`, `epoch`,
   `bundle_sha256`, `checkpoint_hash`, then `crypto_suite`.
   A mismatch names the field, for example
   `anchor/checkpoint mismatch field seq`.
5. Check tombstones are a list of str, sorted, with no duplicates.
6. Check `seq` and `epoch` are int and not bool.
   Check `prev_checkpoint_hash` is a str of length 64.
7. Rebuild the core. Make canonical bytes.
   Check sha256 against checkpoint `checkpoint_hash`,
   then against anchor `checkpoint_hash`.
8. Check sha256 of the bundle file against `bundle_sha256`.
9. Check the Ed25519 signature over the canonical bytes,
   with the anchor public key.

Current pinned behavior, stated as-is:
the verifier uses hex fields as given, so uppercase
`bundle_sha256` or `prev_checkpoint_hash` fails the hash check.
The verifier does not cross-check anchor `prev_checkpoint_hash`
against the checkpoint. That field is bound through
`checkpoint_hash`, because the signed core contains it.
The verifier does not check `seq` or `epoch` range.

Edit results, by first refusal that surfaces:

| Edit | Refusal |
| --- | --- |
| Bundle bytes edited | `bundle sha256 mismatch (T1 bundle tamper)` |
| `seq` edited in checkpoint only | `anchor/checkpoint mismatch field seq` |
| `seq` edited in checkpoint and anchor | `checkpoint_hash mismatch (checkpoint tampered)` |
| Tombstone edited in checkpoint | `checkpoint_hash mismatch (checkpoint tampered)` |
| `prev_checkpoint_hash` edited in checkpoint | `checkpoint_hash mismatch (checkpoint tampered)` |
| Wrong expected public key | `anchor pubkey != pinned pubkey` |
| Signature forged | `Ed25519 signature invalid (forged signature)` |

## 6. Test vectors

Test vectors are in `l5_test_vectors.json` in the repo root.
Each vector gives the core, the canonical bytes as hex,
`checkpoint_hash`, the test public key, and the signature.
The test key is for vectors only. Do not use it for a real store.