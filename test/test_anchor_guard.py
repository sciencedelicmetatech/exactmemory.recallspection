"""
Tests for anchor policy and guarded ExactMemory load path.

Rule under test:
    Production mode refuses missing, beside-store, and same-disk anchors.
    Rollback against the remote anchor refuses read.
    Remote anchor tip must be readable, or load refuses.
    Dev mode warns and continues, except rollback still refuses.
"""

import os
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

sys.path.insert(
    0,
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
)

import exactmemory_recallspection as pkg
from exactmemory_recallspection import (
    AnchorConfig,
    AnchorPolicy,
    AnchorPolicyError,
    FileTipProvider,
    GuardedStore,
    HttpTipProvider,
    RemoteAnchorTipProvider,
    create_exact_memory,
    load_exact_memory,
    load_with_remote_anchor,
)
from exactmemory_recallspection.anchor_policy import (
    AnchorClass,
    classify_anchor,
    enforce_anchor_policy,
)
from exactmemory_recallspection.remote_anchor_tip import (
    parse_tip_value,
    provider_from_env,
)

KEYS = {
    "agent_key": b"secret-key-32-bytes-long-12345678",
    "container": b"container-key-32-bytes-long-123456",
}

class FakeStore:
    def __init__(self, local_tip=6):
        self.local_tip = local_tip
        self.load_calls = 0
        self.save_calls = 0
        self.data = {"user_123": {"theme": "dark"}}

    def load(self, path, keys=None):
        self.load_calls += 1
        return None

    def save(self, path):
        self.save_calls += 1
        return None

    def get(self, key):
        return self.data.get(key)

    def get_with_status(self, key):
        if key in self.data:
            return self.data[key], "ok"
        return None, "missing"

    def put(self, key, value, **kwargs):
        self.data[key] = value
        return None

    def __len__(self):
        return len(self.data)

class FakeS3Anchor:
    def get_tip(self):
        return {"tip": 6, "hash": "abc123"}

class AttrAnchor:
    tip = 6

class TupleAnchor:
    def latest(self):
        return (6, "abc123")

class BrokenAnchor:
    def get_tip(self):
        raise RuntimeError("network down")

class HashOnlyAnchor:
    tip = "abc123"

class AnchorGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store_path = str(self.root / "exact.db")
        self.beside_path = str(self.root / "anchor.json")
        Path(self.store_path).write_bytes(b"store")
        Path(self.beside_path).write_bytes(b"anchor")

    def tearDown(self):
        self.tmp.cleanup()

    def assert_policy_code(self, code, func):
        with self.assertRaises(AnchorPolicyError) as ctx:
            func()
        self.assertEqual(ctx.exception.code, code)

    def test_package_exports_are_real(self):
        for name in pkg.__all__:
            self.assertTrue(hasattr(pkg, name), name)
        self.assertIsInstance(pkg.__version__, str)
        self.assertTrue(pkg.__version__)

    def test_classify_anchor(self):
        self.assertEqual(
            classify_anchor(self.store_path, self.beside_path),
            AnchorClass.BESIDE_STORE,
        )
        self.assertEqual(
            classify_anchor(self.store_path, None),
            AnchorClass.MISSING,
        )
        self.assertEqual(
            classify_anchor(
                self.store_path,
                None,
                anchor_backend="s3",
            ),
            AnchorClass.REMOTE,
        )

        store_dir = self.root / "store"
        anchor_dir = self.root / "anchor"
        store_dir.mkdir()
        anchor_dir.mkdir()
        nested_store = str(store_dir / "exact.db")
        nested_anchor = str(anchor_dir / "anchor.json")
        Path(nested_store).write_bytes(b"store")
        Path(nested_anchor).write_bytes(b"anchor")
        self.assertEqual(
            classify_anchor(nested_store, nested_anchor),
            AnchorClass.SAME_DISK,
        )

    def test_production_load_refuses_beside_store_before_read(self):
        fake = FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_path=self.beside_path,
                policy=AnchorPolicy.production(),
            ),
        )
        self.assert_policy_code(
            "anchor_beside_store",
            lambda: guarded.load(self.store_path, KEYS),
        )
        self.assertEqual(fake.load_calls, 0)

    def test_production_load_refuses_missing_anchor(self):
        fake = FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                policy=AnchorPolicy.production(),
            ),
        )
        self.assert_policy_code(
            "anchor_missing",
            lambda: guarded.load(self.store_path, KEYS),
        )
        self.assertEqual(fake.load_calls, 0)

    def test_production_load_allows_remote_anchor(self):
        fake = FakeStore(local_tip=6)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(),
            ),
            remote_tip_provider=lambda: 6,
        )
        guarded.load(self.store_path, KEYS)
        self.assertEqual(guarded.get("user_123"), {"theme": "dark"})
        self.assertEqual(
            guarded.last_decision.classification,
            AnchorClass.REMOTE,
        )

    def test_rollback_after_load_refuses_read(self):
        fake = FakeStore(local_tip=5)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(),
            ),
            remote_tip_provider=lambda: 6,
        )
        self.assert_policy_code(
            "anchor_rollback",
            lambda: guarded.load(self.store_path, KEYS),
        )
        self.assert_policy_code(
            "anchor_rollback",
            lambda: guarded.get("user_123"),
        )

    def test_dev_load_allows_beside_store_with_warning(self):
        fake = FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_path=self.beside_path,
                policy=AnchorPolicy.dev(),
            ),
        )
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            guarded.load(self.store_path, KEYS)
        self.assertTrue(caught)
        self.assertTrue(guarded.last_decision.warnings)

    def test_production_save_refuses_beside_store_before_write(self):
        fake = FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_path=self.beside_path,
                policy=AnchorPolicy.production(),
            ),
        )
        self.assert_policy_code(
            "anchor_beside_store",
            lambda: guarded.save(self.store_path),
        )
        self.assertEqual(fake.save_calls, 0)

    def test_production_save_can_refuse_anchor_lag(self):
        fake = FakeStore(local_tip=6)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=self.store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(max_anchor_lag=0),
                check_lag_on_save=True,
            ),
            remote_tip_provider=lambda: 5,
        )
        self.assert_policy_code(
            "anchor_lag",
            lambda: guarded.save(self.store_path),
        )
        self.assertEqual(fake.save_calls, 1)

    def test_production_env_ignores_beside_override(self):
        policy = AnchorPolicy.from_env(
            {
                "EXACTMEMORY_ANCHOR_MODE": "production",
                "EXACTMEMORY_ALLOW_BESIDE_ANCHOR": "1",
            }
        )
        self.assertTrue(policy.ignored_override)
        self.assert_policy_code(
            "anchor_beside_store",
            lambda: enforce_anchor_policy(
                self.store_path,
                self.beside_path,
                policy=policy,
            ),
        )

    def test_anchor_config_reads_env(self):
        config = AnchorConfig.from_env(
            self.store_path,
            env={
                "EXACTMEMORY_ANCHOR_MODE": "production",
                "EXACTMEMORY_ANCHOR_BACKEND": "s3",
            },
        )
        self.assertEqual(config.anchor_backend, "s3")
        self.assertEqual(config.policy.mode.value, "production")

    def test_create_exact_memory_refuses_beside_store(self):
        self.assert_policy_code(
            "anchor_beside_store",
            lambda: create_exact_memory(
                self.store_path,
                KEYS,
                anchor_config=AnchorConfig(
                    store_path=self.store_path,
                    anchor_path=self.beside_path,
                    policy=AnchorPolicy.production(),
                ),
            ),
        )

    def test_load_exact_memory_refuses_missing_anchor_before_file_read(self):
        missing_store = str(self.root / "does_not_exist.db")
        self.assert_policy_code(
            "anchor_missing",
            lambda: load_exact_memory(
                missing_store,
                KEYS,
                anchor_config=AnchorConfig(
                    store_path=missing_store,
                    policy=AnchorPolicy.production(),
                ),
            ),
        )

    def test_parse_tip_value(self):
        self.assertEqual(parse_tip_value(6), 6)
        self.assertEqual(parse_tip_value("6"), 6)
        self.assertEqual(parse_tip_value('{"tip": 6}'), 6)
        self.assertEqual(parse_tip_value({"anchor_tip": 6}), 6)
        self.assertEqual(parse_tip_value((6, "abc123")), 6)
        self.assertIsNone(parse_tip_value("abc123"))
        self.assertIsNone(parse_tip_value(True))
        self.assertIsNone(parse_tip_value(None))

    def test_remote_anchor_tip_provider_shapes(self):
        self.assertEqual(RemoteAnchorTipProvider(FakeS3Anchor())(), 6)
        self.assertEqual(RemoteAnchorTipProvider(AttrAnchor())(), 6)
        self.assertEqual(RemoteAnchorTipProvider(TupleAnchor())(), 6)

    def test_remote_anchor_tip_broken_refuses(self):
        self.assert_policy_code(
            "anchor_tip_unreadable",
            lambda: RemoteAnchorTipProvider(BrokenAnchor())(),
        )

    def test_remote_anchor_tip_hash_only_refuses(self):
        self.assert_policy_code(
            "anchor_tip_unreadable",
            lambda: RemoteAnchorTipProvider(HashOnlyAnchor())(),
        )

    def test_file_tip_provider(self):
        tip_path = self.root / "tip.json"
        tip_path.write_text('{"anchor_tip": 6}', encoding="utf-8")
        self.assertEqual(FileTipProvider(str(tip_path))(), 6)

        missing_path = str(self.root / "missing_tip.json")
        self.assert_policy_code(
            "anchor_tip_missing",
            lambda: FileTipProvider(missing_path)(),
        )

    def test_http_tip_provider_rejects_insecure_url(self):
        self.assert_policy_code(
            "anchor_tip_url_insecure",
            lambda: HttpTipProvider("http://example.com/tip"),
        )

    def test_provider_from_env_conflict_refuses(self):
        self.assert_policy_code(
            "anchor_tip_config_conflict",
            lambda: provider_from_env(
                {
                    "EXACTMEMORY_ANCHOR_TIP_FILE": "tip.json",
                    "EXACTMEMORY_ANCHOR_TIP_URL": "https://example.com/tip",
                }
            ),
        )

    def test_load_with_remote_anchor_refuses_without_tip_source(self):
        self.assert_policy_code(
            "anchor_tip_missing",
            lambda: load_with_remote_anchor(
                self.store_path,
                KEYS,
                env={},
            ),
        )

    def test_load_with_remote_anchor_refuses_conflicting_sources(self):
        self.assert_policy_code(
            "anchor_tip_config_conflict",
            lambda: load_with_remote_anchor(
                self.store_path,
                KEYS,
                remote_anchor=FakeS3Anchor(),
                remote_tip_provider=lambda: 6,
                env={},
            ),
        )

if __name__ == "__main__":
    unittest.main(verbosity=2)