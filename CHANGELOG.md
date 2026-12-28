# Changelog

## v3.6.0 (Anchor guard, UNMEASURED)

- Added `anchor_policy.py`. Production mode refuses missing, beside-store, and same-disk anchors. Dev mode warns.
- Added `guarded_store.py` with `load_exact_memory()` and `create_exact_memory()`.
- Added `remote_anchor_tip.py` with `load_with_remote_anchor()`. Remote anchor tip must be readable, or load refuses.
- Exported anchor guard names from the package.
- Added `test/test_anchor_guard.py`.
- Version bumped to 3.6.0.
- L5 sidecar is unchanged from v3.5.0. January measurement remains pinned at `476eab9`, unmeasured.
- v3.6.0 production load path to be measured as a second row after tagging.
- Measured L4 remains v3.2.0 at `c62ef7ada64928418a7e5d3251a6b65d005599b6`.
- Do not claim L4 for v3.6.0, and do not claim L5 from this release.

## v3.5.0 (L5 candidate, UNMEASURED)

- ADDITIVE ONLY: exactmemory_recallspection/l5/ sidecar. No core edits to read path, HMAC, container MAC, transparency log.
- L5 checkpoint: sha256(bundle) + store_id + seq + epoch + tombstones + prev_checkpoint_hash, Ed25519 signed, separate key from HMAC keys.
- Anchor JSON published OUTSIDE store (S3 Object Lock + git tag / release asset). Verifier takes anchor as separate input.
- Standalone verifier: python -m exactmemory_recallspection.l5.verify_l5 backup.portable checkpoint.json anchor.json
- Byte-level schema: canonical JSON sort_keys, separators (',',':'), ensure_ascii=False, UTF-8. Tombstones sorted(set). prev hash 0*64 genesis.
- L5 candidate only. Do not claim L5 until AGMI measures v3.5.0.

## v3.4.0 (UNMEASURED) Crypto Agility: crypto_suite bound inside HMAC, reanchor()

## v3.3.0 (UNMEASURED) PR4 double signature, source binding, admission control, get_shadow()

## v3.2.0 (MEASURED L4) Portable Proof, T10