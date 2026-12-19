"""
Guarded load and save path for ExactMemory.

Rule:
    Production mode must refuse a missing, beside-store, or same-disk anchor.
    Load must refuse rollback against the remote anchor.
    Dev mode may warn and continue, except rollback must still refuse.

This module uses only the Python standard library.
It does not change the existing ExactMemory API.
"""

from __future__ import annotations

import os
import warnings
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Mapping, Optional

try:
    from .anchor_policy import (
        AnchorDecision,
        AnchorPolicy,
        AnchorPolicyError,
        enforce_anchor_policy,
    )
except ImportError:
    from anchor_policy import (  # type: ignore
        AnchorDecision,
        AnchorPolicy,
        AnchorPolicyError,
        enforce_anchor_policy,
    )

__all__ = [
    "AnchorConfig",
    "GuardedStore",
    "create_exact_memory",
    "load_exact_memory",
]

_LOCAL_TIP_NAMES = (
    "local_tip",
    "log_tip",
    "transparency_log_tip",
    "tip",
    "head",
    "max_version",
    "version",
)

_REMOTE_TIP_NAMES = (
    "remote_tip",
    "anchor_tip",
    "latest_tip",
    "tip",
    "head",
    "max_version",
    "version",
)

@dataclass(frozen=True)
class AnchorConfig:
    store_path: str
    anchor_path: Optional[str] = None
    anchor_backend: Optional[str] = None
    anchor_url: Optional[str] = None
    policy: AnchorPolicy = field(default_factory=AnchorPolicy.from_env)
    check_tips_on_load: bool = True
    check_lag_on_save: bool = False

    @classmethod
    def from_env(
        cls,
        store_path: str,
        env: Optional[Mapping[str, str]] = None,
    ) -> "AnchorConfig":
        values = os.environ if env is None else env

        def pick(*names: str) -> Optional[str]:
            for name in names:
                value = values.get(name)
                if value is not None and value.strip() != "":
                    return value.strip()
            return None

        return cls(
            store_path=store_path,
            anchor_path=pick(
                "EXACTMEMORY_ANCHOR_PATH",
                "RECALLSPECTION_ANCHOR_PATH",
            ),
            anchor_backend=pick(
                "EXACTMEMORY_ANCHOR_BACKEND",
                "RECALLSPECTION_ANCHOR_BACKEND",
            ),
            anchor_url=pick(
                "EXACTMEMORY_ANCHOR_URL",
                "RECALLSPECTION_ANCHOR_URL",
            ),
            policy=AnchorPolicy.from_env(values),
        )

    def with_store_path(self, store_path: str) -> "AnchorConfig":
        if self.store_path == store_path:
            return self
        return replace(self, store_path=store_path)

def _clean_tip(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, Mapping):
        for key in ("tip", "head", "version", "max_version", "remote_tip"):
            tip = _clean_tip(value.get(key))
            if tip is not None:
                return tip
    return None

def _read_tip(source: Any, names: tuple, depth: int = 0) -> Optional[int]:
    if source is None:
        return None

    direct = _clean_tip(source)
    if direct is not None:
        return direct

    for name in names:
        if not hasattr(source, name):
            continue
        value = getattr(source, name)
        if callable(value):
            value = value()
        tip = _clean_tip(value)
        if tip is not None:
            return tip

    if depth >= 1:
        return None

    for name in ("log", "transparency_log", "remote_anchor", "anchor"):
        nested = getattr(source, name, None)
        tip = _read_tip(nested, names, depth=depth + 1)
        if tip is not None:
            return tip

    return None

def _read_provider(provider: Any) -> Optional[int]:
    if provider is None:
        return None
    if isinstance(provider, int) and not isinstance(provider, bool):
        return provider
    if callable(provider):
        return _clean_tip(provider())
    return _read_tip(provider, _REMOTE_TIP_NAMES)

class GuardedStore:
    """Wrapper that enforces anchor policy around an ExactMemory store."""

    __slots__ = (
        "_store",
        "_config",
        "_remote_tip_provider",
        "_refused_code",
        "last_decision",
    )

    def __init__(
        self,
        store: Any,
        config: AnchorConfig,
        remote_tip_provider: Any = None,
    ) -> None:
        self._store = store
        self._config = config
        self._remote_tip_provider = remote_tip_provider
        self._refused_code = None
        self.last_decision = None

    @property
    def store(self) -> Any:
        """Return the wrapped store for portable proof and export code."""
        return self._store

    @property
    def config(self) -> AnchorConfig:
        return self._config

    def _assert_not_refused(self) -> None:
        if self._refused_code is not None:
            raise AnchorPolicyError(
                self._refused_code,
                "Store read is refused by anchor policy.",
            )

    def _enforce(
        self,
        store_path: str,
        local_tip: Optional[int] = None,
        remote_tip: Optional[int] = None,
    ) -> AnchorDecision:
        try:
            decision = enforce_anchor_policy(
                store_path,
                self._config.anchor_path,
                anchor_backend=self._config.anchor_backend,
                anchor_url=self._config.anchor_url,
                policy=self._config.policy,
                local_tip=local_tip,
                remote_tip=remote_tip,
            )
        except AnchorPolicyError as exc:
            self._refused_code = exc.code
            raise

        self.last_decision = decision
        for message in decision.warnings:
            warnings.warn(message, UserWarning, stacklevel=3)
        return decision

    def _local_tip(self) -> Optional[int]:
        return _read_tip(self._store, _LOCAL_TIP_NAMES)

    def _remote_tip(self) -> Optional[int]:
        tip = _read_provider(self._remote_tip_provider)
        if tip is not None:
            return tip

        for name in ("remote_anchor", "anchor"):
            nested = getattr(self._store, name, None)
            tip = _read_tip(nested, _REMOTE_TIP_NAMES)
            if tip is not None:
                return tip

        return _read_tip(self._store, ("remote_tip",))

    def load(self, path: Optional[str] = None, keys: Any = None, *args: Any, **kwargs: Any) -> Any:
        effective_path = path or self._config.store_path
        self._config = self._config.with_store_path(effective_path)

        self._enforce(effective_path)

        if keys is None:
            result = self._store.load(effective_path, *args, **kwargs)
        else:
            result = self._store.load(effective_path, keys, *args, **kwargs)

        if self._config.check_tips_on_load:
            local_tip = self._local_tip()
            remote_tip = self._remote_tip()
            if local_tip is not None and remote_tip is not None:
                self._enforce(
                    effective_path,
                    local_tip=local_tip,
                    remote_tip=remote_tip,
                )

        return self if result is None else result

    def save(self, path: Optional[str] = None, *args: Any, **kwargs: Any) -> Any:
        self._assert_not_refused()
        effective_path = path or self._config.store_path
        self._config = self._config.with_store_path(effective_path)

        self._enforce(effective_path)
        result = self._store.save(effective_path, *args, **kwargs)

        if self._config.check_lag_on_save:
            local_tip = self._local_tip()
            remote_tip = self._remote_tip()
            if local_tip is not None and remote_tip is not None:
                self._enforce(
                    effective_path,
                    local_tip=local_tip,
                    remote_tip=remote_tip,
                )

        return self if result is None else result

    def get(self, key: Any, *args: Any, **kwargs: Any) -> Any:
        self._assert_not_refused()
        return self._store.get(key, *args, **kwargs)

    def get_with_status(self, key: Any, *args: Any, **kwargs: Any) -> Any:
        self._assert_not_refused()
        return self._store.get_with_status(key, *args, **kwargs)

    def put(self, key: Any, value: Any, *args: Any, **kwargs: Any) -> Any:
        self._assert_not_refused()
        return self._store.put(key, value, *args, **kwargs)

    def __len__(self) -> int:
        return len(self._store)

    def __repr__(self) -> str:
        decision = self.last_decision
        if decision is None:
            return "GuardedStore(not checked)"
        return (
            "GuardedStore(classification="
            + decision.classification.value
            + ", mode="
            + decision.mode.value
            + ")"
        )

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        store = object.__getattribute__(self, "_store")
        return getattr(store, name)

def _resolve_config(
    store_path: str,
    anchor_config: Optional[AnchorConfig],
) -> AnchorConfig:
    if anchor_config is None:
        return AnchorConfig.from_env(store_path)
    return anchor_config.with_store_path(store_path)

def _new_exact_memory(
    keys: Any,
    container_key_id: str,
    crypto_suite: str,
    kwargs: dict,
) -> Any:
    if keys is None:
        raise ValueError("keys are required")

    from exactmemory_recallspection import ExactMemory

    require_log = kwargs.pop("require_log", True)
    return ExactMemory(
        keys=keys,
        container_key_id=container_key_id,
        require_log=require_log,
        crypto_suite=crypto_suite,
        **kwargs,
    )

def load_exact_memory(
    store_path: str,
    keys: Any,
    *,
    container_key_id: str = "container",
    crypto_suite: str = "v1_hmac_sha256",
    anchor_config: Optional[AnchorConfig] = None,
    remote_tip_provider: Any = None,
    **kwargs: Any,
) -> GuardedStore:
    """Create ExactMemory, enforce anchor policy, then load."""
    config = _resolve_config(store_path, anchor_config)
    store = _new_exact_memory(keys, container_key_id, crypto_suite, kwargs)
    guarded = GuardedStore(
        store,
        config,
        remote_tip_provider=remote_tip_provider,
    )
    guarded.load(store_path, keys)
    return guarded

def create_exact_memory(
    store_path: str,
    keys: Any,
    *,
    container_key_id: str = "container",
    crypto_suite: str = "v1_hmac_sha256",
    anchor_config: Optional[AnchorConfig] = None,
    remote_tip_provider: Any = None,
    **kwargs: Any,
) -> GuardedStore:
    """Create a new ExactMemory after anchor policy passes."""
    config = _resolve_config(store_path, anchor_config)
    guarded = GuardedStore(
        _new_exact_memory(keys, container_key_id, crypto_suite, kwargs),
        config,
        remote_tip_provider=remote_tip_provider,
    )
    guarded._enforce(store_path)
    return guarded

def _expect_error(code: str, func: Callable[[], Any]) -> None:
    try:
        func()
    except AnchorPolicyError as exc:
        if exc.code != code:
            raise AssertionError(
                "expected error " + code + ", got " + exc.code
            ) from exc
        return
    raise AssertionError("expected error " + code + ", got no error")

class _FakeStore:
    def __init__(self, local_tip: int = 6) -> None:
        self.local_tip = local_tip
        self.load_calls = 0
        self.save_calls = 0
        self.data = {"user_123": {"theme": "dark"}}

    def load(self, path: str, keys: Any = None) -> None:
        self.load_calls += 1
        return None

    def save(self, path: str) -> None:
        self.save_calls += 1
        return None

    def get(self, key: str) -> Any:
        return self.data.get(key)

    def get_with_status(self, key: str) -> Any:
        if key in self.data:
            return self.data[key], "ok"
        return None, "missing"

    def put(self, key: str, value: Any, **kwargs: Any) -> None:
        self.data[key] = value
        return None

    def __len__(self) -> int:
        return len(self.data)

def _selfcheck() -> int:
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store_path = str(root / "exact.db")
        beside_path = str(root / "anchor.json")
        Path(store_path).write_bytes(b"store")
        Path(beside_path).write_bytes(b"anchor")
        keys = {"container": b"container-key-32-bytes-long-123456"}

        fake = _FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_path=beside_path,
                policy=AnchorPolicy.production(),
            ),
        )
        _expect_error(
            "anchor_beside_store",
            lambda: guarded.load(store_path, keys),
        )
        assert fake.load_calls == 0
        print("PASS production load refuses beside-store anchor before read")

        fake = _FakeStore(local_tip=6)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(),
            ),
            remote_tip_provider=lambda: 6,
        )
        guarded.load(store_path, keys)
        assert guarded.get("user_123") == {"theme": "dark"}
        print("PASS production load allows remote anchor")

        fake = _FakeStore(local_tip=5)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(),
            ),
            remote_tip_provider=lambda: 6,
        )
        _expect_error(
            "anchor_rollback",
            lambda: guarded.load(store_path, keys),
        )
        _expect_error(
            "anchor_rollback",
            lambda: guarded.get("user_123"),
        )
        print("PASS rollback after load refuses later read")

        fake = _FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_path=beside_path,
                policy=AnchorPolicy.dev(),
            ),
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            guarded.load(store_path, keys)
        assert guarded.last_decision is not None
        assert guarded.last_decision.warnings
        print("PASS dev load allows beside-store anchor with warning")

        fake = _FakeStore()
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_path=beside_path,
                policy=AnchorPolicy.production(),
            ),
        )
        _expect_error(
            "anchor_beside_store",
            lambda: guarded.save(store_path),
        )
        assert fake.save_calls == 0
        print("PASS production save refuses beside-store anchor before write")

        fake = _FakeStore(local_tip=6)
        guarded = GuardedStore(
            fake,
            AnchorConfig(
                store_path=store_path,
                anchor_backend="s3",
                policy=AnchorPolicy.production(max_anchor_lag=0),
                check_lag_on_save=True,
            ),
            remote_tip_provider=lambda: 5,
        )
        _expect_error(
            "anchor_lag",
            lambda: guarded.save(store_path),
        )
        assert fake.save_calls == 1
        print("PASS production save can refuse anchor lag")

        config = AnchorConfig.from_env(
            store_path,
            env={
                "EXACTMEMORY_ANCHOR_MODE": "production",
                "EXACTMEMORY_ANCHOR_BACKEND": "s3",
            },
        )
        assert config.anchor_backend == "s3"
        assert config.policy.mode.value == "production"
        print("PASS anchor config reads env")

    print("PASS guarded_store selfcheck")
    return 0

if __name__ == "__main__":
    raise SystemExit(_selfcheck())