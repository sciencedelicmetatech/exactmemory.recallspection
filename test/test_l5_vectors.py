"""Test L5 checkpoint vectors in l5_test_vectors.json.

This test does not change l5 code.
It checks canonical bytes, checkpoint hash, signature, and refusals.
"""

import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from exactmemory_recallspection.l5.checkpoint import canonical_json
from exactmemory_recallspection.l5.verify_l5 import verify


def load_vectors():
    path = ROOT / "l5_test_vectors.json"
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def run_verify(bundle_text, checkpoint, anchor, expected_pubkey):
    with tempfile.TemporaryDirectory() as folder:
        bundle_path = os.path.join(folder, "backup.portable")
        checkpoint_path = os.path.join(folder, "checkpoint.json")
        anchor_path = os.path.join(folder, "anchor.json")

        with open(bundle_path, "wb") as f:
            f.write(bundle_text.encode("utf-8"))

        with open(checkpoint_path, "w", encoding="utf-8") as f:
            json.dump(checkpoint, f, ensure_ascii=False)

        with open(anchor_path, "w", encoding="utf-8") as f:
            json.dump(anchor, f, ensure_ascii=False)

        return verify(
            bundle_path,
            checkpoint_path,
            anchor_path,
            expected_pubkey,
        )


def apply_negative(name, checkpoint, anchor, bundle_text, expected_pubkey):
    if name == "negative-1-bundle-edited":
        bundle_text = "recallspection-l5-test-bundle-1 edited\n"
    elif name == "negative-2-seq-checkpoint-only":
        checkpoint["seq"] = 999
    elif name == "negative-3-seq-both":
        checkpoint["seq"] = 999
        anchor["seq"] = 999
    elif name == "negative-4-tombstones-unsorted":
        checkpoint["tombstones"] = ["user_9", "user_123"]
    elif name == "negative-5-tombstone-edited":
        checkpoint["tombstones"] = ["user_124", "user_9"]
    elif name == "negative-6-prev-hash-edited":
        checkpoint["prev_checkpoint_hash"] = "0" * 64
    elif name == "negative-7-wrong-expected-pubkey":
        expected_pubkey = "0" * 64
    elif name == "negative-8-signature-forged":
        sig = checkpoint["signature_hex"]
        last = "1" if sig[-1] == "0" else "0"
        checkpoint["signature_hex"] = sig[:-1] + last
    elif name == "negative-9-uppercase-bundle-hash":
        checkpoint["bundle_sha256"] = checkpoint["bundle_sha256"].upper()
        anchor["bundle_sha256"] = anchor["bundle_sha256"].upper()
    elif name == "negative-10-epoch-as-string":
        checkpoint["epoch"] = "1"
        anchor["epoch"] = "1"
    else:
        raise AssertionError("unknown negative vector: " + name)

    return bundle_text, expected_pubkey


class TestL5Vectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = load_vectors()
        cls.vectors = cls.data["vectors"]
        cls.by_name = {}
        for vector in cls.vectors:
            cls.by_name[vector["name"]] = vector

    def test_file_shape(self):
        self.assertEqual(
            self.data["format"],
            "recallspection-l5-test-vectors-v1",
        )
        self.assertTrue((ROOT / self.data["spec_file"]).exists())
        self.assertEqual(len(self.vectors), 3)
        self.assertEqual(len(self.data["negative_vectors"]), 10)

    def test_canonical_bytes_and_hash(self):
        previous_hash = None

        for vector in self.vectors:
            with self.subTest(vector=vector["name"]):
                canonical = canonical_json(vector["core"])

                self.assertEqual(
                    canonical.hex(),
                    vector["canonical_bytes_hex"],
                )
                self.assertEqual(
                    canonical.decode("utf-8"),
                    vector["canonical_bytes_utf8"],
                )
                self.assertEqual(
                    hashlib.sha256(canonical).hexdigest(),
                    vector["checkpoint_hash"],
                )
                self.assertEqual(
                    vector["checkpoint"]["checkpoint_hash"],
                    vector["checkpoint_hash"],
                )
                self.assertEqual(
                    vector["anchor"]["checkpoint_hash"],
                    vector["checkpoint_hash"],
                )
                self.assertEqual(
                    vector["checkpoint"]["signature_hex"],
                    vector["signature_hex"],
                )
                self.assertEqual(
                    vector["anchor"]["pubkey_hex"],
                    self.data["test_pubkey_hex"],
                )

                if previous_hash is not None:
                    self.assertEqual(
                        vector["core"]["prev_checkpoint_hash"],
                        previous_hash,
                    )
                previous_hash = vector["checkpoint_hash"]

    def test_vectors_pass(self):
        for vector in self.vectors:
            with self.subTest(vector=vector["name"]):
                ok, reason = run_verify(
                    vector["bundle_utf8"],
                    copy.deepcopy(vector["checkpoint"]),
                    copy.deepcopy(vector["anchor"]),
                    self.data["test_pubkey_hex"],
                )
                self.assertTrue(ok, reason)
                self.assertEqual(reason, "PASS")

    def test_negative_vectors_rejected(self):
        for negative in self.data["negative_vectors"]:
            with self.subTest(vector=negative["name"]):
                base = self.by_name[negative["base"]]
                checkpoint = copy.deepcopy(base["checkpoint"])
                anchor = copy.deepcopy(base["anchor"])
                bundle_text = base["bundle_utf8"]
                expected_pubkey = self.data["test_pubkey_hex"]

                bundle_text, expected_pubkey = apply_negative(
                    negative["name"],
                    checkpoint,
                    anchor,
                    bundle_text,
                    expected_pubkey,
                )

                ok, reason = run_verify(
                    bundle_text,
                    checkpoint,
                    anchor,
                    expected_pubkey,
                )

                expected = negative["expected"]
                prefix = "REJECTED: "
                if expected.startswith(prefix):
                    expected = expected[len(prefix):]

                self.assertFalse(ok, reason)
                self.assertEqual(reason, expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
