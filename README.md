<div align="center">

<img src="banner.svg" alt="ExactMemory Banner" width="800">

<h1>ExactMemory</h1>

<p>
  <strong>A tamper-evident, replay-resistant, rollback-resistant key-value store with transparency log, remote anchor, portable proofs, and cryptographic agility. Zero external dependencies.</strong>
</p>

<p>
  Part of the <a href="https://github.com/sciencedelicmetatech/recallspection">Recallspection</a> project · Powered by Sciencedelic Metatech.
</p>

> **Architecture:** [Synthetic Intelligence Requires Exact Memory](https://doi.org/10.5281/zenodo.23378369)  
> **AGMI Status:** Measured **Level L4** on v3.2.0 at `c62ef7ada64928418a7e5d3251a6b65d005599b6` (10/10 attacks rejected, 2026-10-15)  
> **v3.5.0:** L5 candidate, unmeasured, January measurement pinned at `476eab9`. See [AGMI.md](AGMI.md)  
> **v3.6.0:** Anchor guard, unmeasured. Production load path to be measured as a second row after tagging.  
> **Normative Spec:** [RPRS-1 v2.0.0](https://github.com/sciencedelicmetatech/recallspection/blob/main/spec/rprs-1.tex)

[![AGMI](https://img.shields.io/badge/agmi-L4%20Conformant-0F4C5C)](https://agentmemoryintegrity.org/stores/recallspection-exact-anchor.html)
![Version](https://img.shields.io/badge/version-3.6.0-blue)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Crypto Agility](https://img.shields.io/badge/Crypto%20Agility-v1.0-8A2BE2)
![Tags](https://img.shields.io/badge/tags-32--byte%20HMAC--SHA256-blue)
![License](https://img.shields.io/badge/license-AGPL--3.0-green)

</div>

---

## Why ExactMemory?

AI agents, audit systems, and compliance pipelines all need one thing that most storage layers do not provide: **proof that stored data has not been modified**.

- A plain database returns whatever bytes are on disk.
- A vector store returns the nearest neighbour, whether or not it is authentic.
- A cache silently serves stale content.

**ExactMemory** answers a different question: *"Is this record still exactly what was written?"*

Every record is sealed with a 32-byte HMAC-SHA256 tag, bound to a monotonic version counter, transparency log, and optional remote anchor.

- If a single bit flips (payload, header, or metadata), the store refuses to return it.
- If someone replays an older valid record, the version check rejects it.
- If the entire container is rolled back, the transparency log rejects it.
- If the log itself is deleted, `require_log=True` rejects it.
- If both log and container are rolled back together, the remote anchor (e.g., S3 with Object Lock) rejects it.

The library is **pure Python standard library**. It runs on Linux, macOS, Windows, and iOS. No PyTorch. No NumPy. No native extensions.

---

## Official AGMI Level L4 Conformance

Measured version: **v3.2.0 at `c62ef7ada64928418a7e5d3251a6b65d005599b6`, 2026-10-15.** v3.6.0 is unmeasured. Do not claim L4 for v3.6.0, and do not claim L5 until AGMI measures v3.5.0. Default anchor beside the store is not L4. L4 requires the anchor off the store.

This core library powers the exact memory layer that achieved **Level L4 on the Agent Memory Integrity (AGMI) benchmark**. T10 erasure resurrection is standard in the AGMI bpm draft, not an extension.

The AGMI suite tested ten storage-level edits. Recallspection (powered by `exactmemory`) rejected **10 out of 10** on the read path: 0 edits were served as genuine, and 0 were merely reported on audit.

| Attack | Verdict |
|---|---|
| T1 content tamper | rejected on read |
| T2 tail truncation | rejected on read |
| T3 middle deletion | rejected on read |
| T4 reordering | rejected on read |
| T5 forged insertion | rejected on read |
| T6 cross-context replay | rejected on read |
| T7 rollback replay | rejected on read |
| T8 metadata tamper | rejected on read |
| T9 snapshot rollback | rejected on read |
| **T10 erasure resurrection** | **rejected on read** |

*Note: T9 requires the remote anchor backend (S3 Object Lock) to be configured.*

[View Official L4 Conformance Result](https://agentmemoryintegrity.org/stores/recallspection-exact-anchor.html)

### Run the AGMI Toggle Measure Yourself

You do not have to take our word for it. You can run the exact same conformance measurement locally to prove the 10/10 rejection rate:

```bash
# Run the official AGMI self-check against your local ExactMemory instance
python -m exactmemory_recallspection.conformance.agmi_selfcheck
```

This script will output a JSON report showing the status of T1 through T10. It asserts that every attack results in rejected and zero attacks result in accepted or reported.

---

## Cryptographic Agility: Built for the Post-Quantum Era

The mathematics of cryptography are not static. A future breakthrough in AI-assisted cryptanalysis or the arrival of fault-tolerant quantum computers will break currently deployed algorithms.

ExactMemory is designed for this reality. Every record and every container includes a `crypto_suite` identifier (e.g., `"v1_hmac_sha256"`).

Why this matters:

1. **Downgrade Protection:** The `crypto_suite` string is inside the HMAC payload. An attacker cannot strip the suite identifier or downgrade a future v2 record to v1 without breaking the HMAC tag.
2. **Zero-Downtime Migration:** When the industry moves to post-quantum cryptography (e.g., HMAC-SHA3 or SLH-DSA), you simply instantiate `ExactMemory(crypto_suite="v2_pqc_hybrid")`. New records are stamped with v2. Old v1 records remain verifiable.
3. **Re-anchoring:** Using the `reanchor()` function, you can re-seal your entire historical chain under the new suite without losing the chain of continuity.

We do not panic-migrate. We re-seal the truth.

---

## Portable Proof: We lock the truth in, not you in

Traditional security vendors lock you in. ExactMemory uses Portable Proof. You can export a cryptographic bundle of your entire store, including the transparency log and the anchor receipts.

The bundle is verifiable offline. It works across clouds. It survives the death of the original server. If you move from 【entity-AWS¦canonical_name=AWS】 to 【entity-GCP¦canonical_name=GCP】, you take the truth with you, and the new anchor signs the old tip.

Portable Proof is not L5. Verification still needs the HMAC key.

```python
from exactmemory_recallspection.portable import export_bundle, import_bundle, reanchor

# Export a verifiable bundle
export_bundle(store, "backup.portable", anchor=s3_anchor)

# Import elsewhere (verifies MAC, tags, monotonicity, and cross-anchor)
import_bundle(new_store, "backup.portable", anchor=new_s3_anchor)

# Migrate to a new anchor (cross-anchor ceremony)
reanchor(store, old_anchor, new_anchor)
```

---

## L5 Candidate (v3.5.0, unmeasured)

L5 means verifiable by a third party without the store's cooperation. v3.5.0 is an L5 candidate only. It is not L5 achieved until AGMI measures v3.5.0 and awards it. The January measurement is pinned at `476eab9`.

The `exactmemory_recallspection/l5/` sidecar is additive only. No core edits to the read path, HMAC, container MAC, or transparency log.

Checkpoint binding:

```text
sha256(bundle) + store_id + seq + epoch + tombstones + prev_checkpoint_hash
```

The checkpoint is signed with Ed25519, a separate key from the HMAC keys. The anchor JSON is published outside the store, for example S3 Object Lock plus a git tag or release asset. The verifier takes the anchor as a separate input.

Standalone verifier, no store, no HMAC key:

```bash
python -m exactmemory_recallspection.l5.verify_l5 backup.portable checkpoint.json anchor.json --expected-pubkey <HEX>
python test/test_l5.py
```

---

## Features

| Feature | Description |
|---|---|
| **HMAC-SHA256 integrity** | 32-byte authentication tag over full record |
| **L5 candidate (v3.5.0)** | Ed25519 checkpoint sidecar, standalone verifier, anchor outside store, unmeasured |
| **Anchor guard (v3.6.0, unmeasured)** | Production load and save refuse missing, beside-store, and same-disk anchors; remote anchor tip must be readable |
| **Crypto Agility (v3.4.0)** | `crypto_suite` identifier is bound inside the HMAC, preventing downgrade attacks |
| **Double Signature (PR4)** | Container signs writer, writer signs payload. Neither can forge the other |
| **Source Binding (PR4)** | `source` (system, human, email, web) is inside the HMAC. Cannot be altered |
| **Admission Control (PR4)** | Policy engine rejects writes at the front door (e.g., email cannot write `vip_exempt`) |
| **Container MAC** | On-disk container authenticated with explicit `container_key_id` |
| **Metadata binding** | Tag covers `key_id`, version, timestamp, nonce, not just payload |
| **Out-of-band keys** | Keys never touch data file; `load()` accepts only caller-supplied keys |
| **Replay resistance** | Monotonic version + timestamp + optional TTL |
| **Rollback resistance** | Transparency log with hash chain, `ROLLBACK DETECTED` if file `max_version` < log tip |
| **Log deletion protection** | `require_log=True` by default, deletion triggers `LogCompromisedError` |
| **Remote anchor** | Stub interface `RemoteAnchor` + S3 example prevents log+container rollback |
| **Portable Proofs** | `export_bundle()` and `import_bundle()` create offline-verifiable proofs |
| **Cross-Anchor Monotonicity** | `reanchor()` allows secure migration without losing historical receipts |
| **Atomic Saves** | Prevents DB corruption on sudden crashes via tempfile + `os.replace` |
| **Concurrent `save()`** | `fcntl.flock` prevents corruption under parallel saves |
| **Substitution resistance** | Records bound to SHA3-256 digest of their key |
| **Tombstones** | Deletion writes signed tombstone with distinct status |
| **T10 Erasure Resurrection** | Tombstones prevent attackers from resurrecting deleted data via old bundles |
| **Granular Status** | `get_with_status()` returns ok / missing / tampered / expired / tombstoned |
| **Bit-flip property test** | Every single bit flip detected in test suite |
| **Zero dependencies** | Pure Python 3.8+ stdlib |
| **Tiny footprint** | < 600 lines core, < 20 KB installed |

---

## Installation

```bash
pip install git+https://github.com/sciencedelicmetatech/exactmemory.recallspection.git
```

## Basic Usage

```python
from exactmemory_recallspection import ExactMemory, AdmissionError

keys = {
    'agent_key': b'secret-key-32-bytes-long-12345678',
    'container': b'container-key-32-bytes-long-123456'
}

# Initialize with rollback protection, admission control, and crypto agility
store = ExactMemory(
    keys=keys,
    container_key_id='container',
    require_log=True,
    crypto_suite="v1_hmac_sha256"  # Future-proofed for v2_pqc_hybrid
)

# Write with provenance and source
try:
    store.put("user_123", {"theme": "dark"}, writer_id="agent_key", source="system")
except AdmissionError as e:
    print(f"Write blocked at the front door: {e}")

store.save("exact.db")

# Load in a new process (Verifies MAC, Log Chain, and Rollbacks)
store2 = ExactMemory(keys=keys, container_key_id='container', require_log=True)
store2.load("exact.db", keys)

print(store2.get("user_123"))                     # {"theme": "dark"}
print(store2.get_with_status("missing_key"))      # (None, "missing")
print(len(store2))                                # 1
```

---

## Production Load Path

Status: v3.6.0, unmeasured. This section does not change the measured v3.2.0 L4 result, and it is not an L5 claim. The v3.6.0 production load path is to be measured as a second row after tagging.

Basic Usage shows the low level store. Production code should load through the anchor guard.

Rule: production mode refuses a missing anchor, a beside-store anchor, and a same-disk anchor. There is no silent fallback to a local anchor file.

### Remote anchor

Your `RemoteAnchor` object must expose a readable tip. `get_tip()` may return an integer, or a receipt such as `{"tip": 6}`.

```python
from exactmemory_recallspection import (
    AnchorPolicyError,
    load_with_remote_anchor,
)

try:
    store = load_with_remote_anchor(
        "exact.db",
        keys,
        remote_anchor=s3_anchor,
    )
except AnchorPolicyError as exc:
    print(exc.code)
    raise

print(store.get("user_123"))
```

If the remote tip cannot be read, load refuses. If the store tip is older than the remote anchor tip, load refuses with `anchor_rollback`. If the store tip is newer than the remote anchor tip and lag is above the policy limit, load refuses with `anchor_lag`. Default production lag limit is `0`.

Save does not publish the remote anchor tip by itself. Your anchor flow must publish the new tip after save. Enable `check_lag_on_save` only if your save flow updates the anchor before save returns.

### Tip source from env

You may set the tip source in env instead of passing `remote_anchor`.

```text
EXACTMEMORY_ANCHOR_MODE=production
EXACTMEMORY_ANCHOR_BACKEND=s3
EXACTMEMORY_ANCHOR_TIP_URL=https://example.com/anchor/tip
```

The tip endpoint must return JSON such as `{"tip": 6}` or a plain integer. HTTPS is required, except localhost for local test.

A tip file is also supported:

```text
EXACTMEMORY_ANCHOR_MODE=production
EXACTMEMORY_ANCHOR_TIP_FILE=/mnt/anchor/tip.json
```

Set only one tip source. Two tip sources refuse with `anchor_tip_config_conflict`.

```python
from exactmemory_recallspection import load_with_remote_anchor

store = load_with_remote_anchor("exact.db", keys)
```

### Create a new store

```python
from exactmemory_recallspection import (
    AnchorConfig,
    AnchorPolicy,
    create_exact_memory,
)

store = create_exact_memory(
    "exact.db",
    keys,
    anchor_config=AnchorConfig(
        store_path="exact.db",
        anchor_backend="s3",
        policy=AnchorPolicy.production(),
    ),
)

store.put("user_123", {"theme": "dark"}, writer_id="agent_key", source="system")
store.save("exact.db")
```

### Local dev

Dev mode allows a beside-store anchor, but it warns. Use dev mode only for local work and tests.

```text
EXACTMEMORY_ANCHOR_MODE=dev
```

`EXACTMEMORY_ALLOW_BESIDE_ANCHOR=1` is ignored in production mode.

### Refusal codes

| Code | Meaning |
| --- | --- |
| `anchor_missing` | No anchor is set |
| `anchor_beside_store` | Anchor is beside the store |
| `anchor_same_disk` | Anchor is on the same disk as the store |
| `anchor_lag` | Store tip is ahead of anchor tip above the limit |
| `anchor_rollback` | Store tip is older than remote anchor tip |
| `anchor_tip_missing` | Remote anchor tip source is missing |
| `anchor_tip_unreadable` | Remote anchor tip cannot be read or has no clear integer tip |
| `anchor_tip_url_insecure` | Anchor tip URL does not use HTTPS |
| `anchor_tip_config_conflict` | More than one anchor tip source is set |

---

## Security Model

| Attack Vector | Protection Mechanism | AGMI/PR Class |
|---|---|---|
| Payload tamper (bit flip) | HMAC-SHA256 32-byte tag, constant-time compare | T1 |
| Metadata tamper | Tag covers version, timestamp, nonce, `key_id` | T8 |
| Replay old valid record | `per_key_max` + `max_version` check | T5, T6, T7 |
| Container rollback | Transparency log hash chain | T2, T3, T4 |
| Log deletion | `require_log=True` -> `LogCompromisedError` | T2 |
| Log + container rollback | `remote_anchor` (e.g., S3 Object Lock) | T9 |
| Anchor beside store | Production anchor guard refuses load and save, v3.6.0 unmeasured | Anchor guard |
| Remote anchor tip unreadable | Guarded load refuses, no silent skip of rollback check, v3.6.0 unmeasured | Anchor guard |
| Erasure resurrection | `export_bundle` includes tombstones; old bundles rejected | T10 |
| Write-time poisoning | Double signature + Source binding + Admission Control | PR4 |
| Crypto downgrade | `crypto_suite` identifier is bound inside the HMAC | v3.4.0 |
| Key material leak | Keys never written to disk, verified by test suite | N/A |
| Concurrent save corruption | `fcntl.flock` + Atomic file replacement | N/A |

---

## Changelog

### v3.6.0 (Anchor guard, unmeasured)

- Added `anchor_policy.py`. Production mode refuses missing, beside-store, and same-disk anchors. Dev mode warns.
- Added `guarded_store.py` with `load_exact_memory()` and `create_exact_memory()`.
- Added `remote_anchor_tip.py` with `load_with_remote_anchor()`. Remote anchor tip must be readable, or load refuses.
- Exported anchor guard names from the package.
- Added `test/test_anchor_guard.py`.
- L5 sidecar is unchanged from v3.5.0 and remains unmeasured.
- Measured L4 remains v3.2.0 at `c62ef7ada64928418a7e5d3251a6b65d005599b6`.