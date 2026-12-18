# Standalone L5 verifier. No store. No HMAC key. Only bundle + checkpoint + anchor + pinned pubkey.
# Usage: python -m exactmemory_recallspection.l5.verify_l5 bundle.portable checkpoint.json anchor.json [--expected-pubkey HEX]
import argparse, hashlib, json, sys
from .checkpoint import canonical_json, canonical_tombstones, FORMAT, ANCHOR_FORMAT, GENESIS
from .ed25519 import checkvalid as ed_verify

def _load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def verify(bundle_path, checkpoint_path, anchor_path, expected_pubkey_hex=None):
    """Returns (ok: bool, reason: str). Never imports store code."""
    try:
        cp = _load_json(checkpoint_path)
        anc = _load_json(anchor_path)
    except Exception as e:
        return False, f"bad json: {e}"
    # Anchor shape
    if anc.get("format") != ANCHOR_FORMAT:
        return False, "anchor format mismatch"
    if cp.get("format") != FORMAT:
        return False, "checkpoint format mismatch"
    # Pinned pubkey: anchor pubkey must equal pinned pubkey if caller supplies one.
    # If no pinned pubkey supplied, trust depends on anchor channel (S3 Object Lock + git tag must agree).
    # For AGMI measurement, harness MUST supply expected pubkey.
    anchor_pubkey = anc.get("pubkey_hex", "")
    if expected_pubkey_hex is not None:
        if anchor_pubkey.lower() != expected_pubkey_hex.lower():
            return False, "anchor pubkey != pinned pubkey"
    if len(anchor_pubkey) != 64:
        return False, "bad anchor pubkey length"
    # Cross-check anchor vs checkpoint fields - all must match exactly
    for field in ["store_id", "seq", "epoch", "bundle_sha256", "checkpoint_hash"]:
        if cp.get(field) != anc.get(field):
            return False, f"anchor/checkpoint mismatch field {field}"
    if cp.get("crypto_suite") != anc.get("crypto_suite"):
        return False, "crypto_suite mismatch"
    # Canonical tombstones: must be sorted and deduped, else REJECTED (malleability)
    ts = cp.get("tombstones")
    if not isinstance(ts, list) or any(not isinstance(x, str) for x in ts):
        return False, "tombstones must be list[str]"
    if ts != sorted(set(ts)):
        return False, "tombstones not canonical (must be sorted, deduped)"
    # Types
    if not isinstance(cp.get("seq"), int) or isinstance(cp.get("seq"), bool):
        return False, "seq must be int"
    if not isinstance(cp.get("epoch"), int) or isinstance(cp.get("epoch"), bool):
        return False, "epoch must be int"
    if not isinstance(cp.get("prev_checkpoint_hash"), str) or len(cp.get("prev_checkpoint_hash"))!=64:
        return False, "bad prev_checkpoint_hash"
    # Rebuild core and recompute hash
    core = {
        "bundle_sha256": cp["bundle_sha256"],
        "crypto_suite": cp["crypto_suite"],
        "epoch": cp["epoch"],
        "format": cp["format"],
        "prev_checkpoint_hash": cp["prev_checkpoint_hash"],
        "seq": cp["seq"],
        "store_id": cp["store_id"],
        "tombstones": ts,
    }
    signed = canonical_json(core)
    calc_hash = hashlib.sha256(signed).hexdigest()
    if calc_hash != cp.get("checkpoint_hash"):
        return False, "checkpoint_hash mismatch (checkpoint tampered)"
    if calc_hash != anc.get("checkpoint_hash"):
        return False, "anchor checkpoint_hash mismatch"
    # Bundle binding
    bundle_hash = _sha256_file(bundle_path)
    if bundle_hash != cp.get("bundle_sha256"):
        return False, "bundle sha256 mismatch (T1 bundle tamper)"
    # Signature over canonical bytes
    sig_hex = cp.get("signature_hex", "")
    if len(sig_hex) != 128:
        return False, "bad signature length"
    try:
        sig = bytes.fromhex(sig_hex)
        pk = bytes.fromhex(anchor_pubkey)
    except Exception:
        return False, "bad hex"
    if not ed_verify(sig, signed, pk):
        return False, "Ed25519 signature invalid (forged signature)"
    return True, "PASS"

def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("bundle")
    p.add_argument("checkpoint")
    p.add_argument("anchor")
    p.add_argument("--expected-pubkey", default=None)
    args = p.parse_args(argv)
    ok, reason = verify(args.bundle, args.checkpoint, args.anchor, args.expected_pubkey)
    print(("PASS" if ok else "REJECTED") + ": " + reason)
    return 0 if ok else 1

if __name__ == "__main__":
    raise SystemExit(main())