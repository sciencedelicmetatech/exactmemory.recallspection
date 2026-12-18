# L5 checkpoint binding - byte-level schema v1
# Canonical JSON: json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8")
# Signed bytes = canonical_json(checkpoint_core)
# checkpoint_hash = sha256(signed_bytes).hex()
# signature = Ed25519_sign(priv, signed_bytes)
# Tombstones: sorted(set(tombstones)), list of str, sorted by Unicode codepoint. Duplicates or unsorted -> REJECTED (non-canonical).
# seq, epoch: int, not str/float. prev_checkpoint_hash: 64 hex lowercase, "0"*64 for genesis.
import hashlib, json
from .ed25519 import signature as ed_sign, publickey as ed_pub, checkvalid as ed_verify

FORMAT = "recallspection-l5-checkpoint-v1"
ANCHOR_FORMAT = "recallspection-l5-anchor-v1"
CRYPTO_SUITE = "ed25519-v1"
GENESIS = "0"*64

def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def canonical_tombstones(tombstones):
    if not isinstance(tombstones, list):
        raise ValueError("tombstones must be list")
    for t in tombstones:
        if not isinstance(t, str):
            raise ValueError("tombstone must be str")
    # Must already be sorted and deduped - verifier rejects non-canonical, builder canonicalizes
    return sorted(set(tombstones))

def checkpoint_core(store_id, seq, epoch, bundle_sha256, tombstones, prev_checkpoint_hash, crypto_suite=CRYPTO_SUITE):
    if not isinstance(store_id, str) or not store_id:
        raise ValueError("store_id must be non-empty str")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("seq must be int >=0")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        raise ValueError("epoch must be int >=0")
    if not isinstance(bundle_sha256, str) or len(bundle_sha256)!=64:
        raise ValueError("bundle_sha256 must be 64 hex")
    if not isinstance(prev_checkpoint_hash, str) or len(prev_checkpoint_hash)!=64:
        raise ValueError("prev_checkpoint_hash must be 64 hex")
    ts = canonical_tombstones(tombstones)
    return {
        "bundle_sha256": bundle_sha256.lower(),
        "crypto_suite": crypto_suite,
        "epoch": epoch,
        "format": FORMAT,
        "prev_checkpoint_hash": prev_checkpoint_hash.lower(),
        "seq": seq,
        "store_id": store_id,
        "tombstones": ts,
    }

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def checkpoint_bundle(bundle_path, store_id, seq, epoch, tombstones, prev_checkpoint_hash, seed: bytes):
    """Create checkpoint.json dict for a bundle file. seed = 32-byte Ed25519 seed."""
    bundle_hash = sha256_file(bundle_path)
    core = checkpoint_core(store_id, seq, epoch, bundle_hash, tombstones, prev_checkpoint_hash)
    signed = canonical_json(core)
    c_hash = sha256_bytes(signed)
    pk = ed_pub(seed)
    sig = ed_sign(signed, seed, pk)
    checkpoint = dict(core)
    checkpoint["checkpoint_hash"] = c_hash
    checkpoint["signature_hex"] = sig.hex()
    anchor = {
        "bundle_sha256": bundle_hash,
        "checkpoint_hash": c_hash,
        "crypto_suite": CRYPTO_SUITE,
        "epoch": epoch,
        "format": ANCHOR_FORMAT,
        "prev_checkpoint_hash": prev_checkpoint_hash.lower(),
        "pubkey_hex": pk.hex(),
        "seq": seq,
        "store_id": store_id,
    }
    return checkpoint, anchor

def publish_anchor(anchor, anchor_path):
    with open(anchor_path, "w", encoding="utf-8") as f:
        json.dump(anchor, f, sort_keys=True, indent=2)
        f.write("\n")