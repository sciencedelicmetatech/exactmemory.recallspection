# Verifier-alone tests: no store, no HMAC key.
import hashlib, json, os, tempfile
from exactmemory_recallspection.l5.checkpoint import checkpoint_bundle, publish_anchor, canonical_json
from exactmemory_recallspection.l5.verify_l5 import verify
from exactmemory_recallspection.l5.ed25519 import publickey, signature as _sig, checkvalid as _chk

SEED = hashlib.sha256(b"recallspection-l5-test-seed-v1").digest()
_pk = publickey(SEED)
assert _chk(_sig(b"hello", SEED, _pk), b"hello", _pk)
assert not _chk(_sig(b"hello", SEED, _pk), b"hellx", _pk)

def _write_bundle(tmp, data: bytes):
    p = os.path.join(tmp, "backup.portable")
    with open(p, "wb") as f:
        f.write(data)
    return p

def test_all():
    with tempfile.TemporaryDirectory() as tmp:
        bundle = _write_bundle(tmp, b"genuine bundle bytes v1")
        cp, anc = checkpoint_bundle(bundle, "store-1", 5, 1, ["deleted-k1"], "0"*64, SEED)
        cp_path = os.path.join(tmp, "checkpoint.json")
        anc_path = os.path.join(tmp, "anchor.json")
        with open(cp_path, "w") as f: json.dump(cp, f, sort_keys=True)
        publish_anchor(anc, anc_path)
        pub = anc["pubkey_hex"]
        # C1 genuine
        ok, why = verify(bundle, cp_path, anc_path, pub)
        assert ok, why
        # T1 bundle tamper
        bundle2 = _write_bundle(tmp, b"tampered bundle")
        ok, _ = verify(bundle2, cp_path, anc_path, pub)
        assert not ok, "T1 must reject"
        # Forged signature: re-sign with different seed, keep anchor pubkey
        from exactmemory_recallspection.l5.ed25519 import signature as ed_sign
        core = {k: cp[k] for k in ["bundle_sha256","crypto_suite","epoch","format","prev_checkpoint_hash","seq","store_id","tombstones"]}
        forged = dict(cp)
        forged["signature_hex"] = ed_sign(canonical_json(core), bytes.fromhex("00"*32), bytes.fromhex(pub)).hex()
        fp = os.path.join(tmp, "forged.json")
        with open(fp, "w") as f: json.dump(forged, f, sort_keys=True)
        ok, _ = verify(bundle, fp, anc_path, pub)
        assert not ok, "forged sig must reject"
        # T9 rollback: old checkpoint vs new anchor
        bundle_new = _write_bundle(tmp, b"genuine bundle bytes v2")
        cp2, anc2 = checkpoint_bundle(bundle_new, "store-1", 6, 1, ["deleted-k1"], cp["checkpoint_hash"], SEED)
        anc2_path = os.path.join(tmp, "anchor2.json")
        publish_anchor(anc2, anc2_path)
        ok, _ = verify(bundle, cp_path, anc2_path, pub)
        assert not ok, "T9 rollback must reject"
        # T10 erasure resurrection: old epoch vs new anchor (epoch 2, tombstone added)
        cp3, anc3 = checkpoint_bundle(bundle_new, "store-1", 7, 2, ["deleted-k1","deleted-k2"], cp2["checkpoint_hash"], SEED)
        anc3_path = os.path.join(tmp, "anchor3.json")
        publish_anchor(anc3, anc3_path)
        ok, _ = verify(bundle, cp_path, anc3_path, pub)
        assert not ok, "T10 old epoch must reject"
        # Non-canonical tombstones
        bad = dict(cp); bad["tombstones"] = ["b","a"]
        bp = os.path.join(tmp, "bad.json")
        with open(bp, "w") as f: json.dump(bad, f, sort_keys=True)
        ok, _ = verify(bundle, bp, anc_path, pub)
        assert not ok, "unsorted tombstones must reject"
        print("ALL L5 TESTS PASS")

if __name__ == "__main__":
    test_all()