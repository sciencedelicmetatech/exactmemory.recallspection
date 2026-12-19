"""
Anchor policy for ExactMemory.

Rule:
    Production mode must use an anchor off the store disk.
    Dev mode may use a local anchor, but it must warn.
    A rollback against the remote anchor must always refuse.

This module uses only the Python standard library.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Optional, Tuple

__all__ = [
    "AnchorClass",
    "AnchorDecision",
    "AnchorMode",
    "AnchorPolicy",
    "AnchorPolicyError",
    "classify_anchor",
    "enforce_anchor_policy",
]

class AnchorMode(str, Enum):
    PRODUCTION = "production"
    DEV = "dev"
    TEST = "test"

class AnchorClass(str, Enum):
    MISSING = "missing"
    BESIDE_STORE = "beside_store"
    SAME_DISK = "same_disk"
    SEPARATE_VOLUME = "separate_volume"
    REMOTE = "remote"

class AnchorPolicyError(RuntimeError):
    """Refusal from the anchor policy."""

    def __init__(
        self,
        code: str,
        message: str,
        classification: Optional[AnchorClass] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.classification = classification

@dataclass(frozen=True)
class AnchorPolicy:
    mode: AnchorMode = AnchorMode.PRODUCTION
    require_anchor: bool = True
    allow_beside_store: bool = False
    allow_same_disk: bool = False
    max_anchor_lag: int = 0
    ignored_override: bool = False

    def __post_init__(self) -> None:
        if self.max_anchor_lag < 0:
            raise ValueError("max_anchor_lag must be 0 or more")

        if self.mode is AnchorMode.PRODUCTION:
            if not self.require_anchor:
                raise ValueError("production mode must require an anchor")
            if self.allow_beside_store:
                raise ValueError("production mode must not allow a beside-store anchor")
            if self.allow_same_disk:
                raise ValueError("production mode must not allow a same-disk anchor")

    @classmethod
    def production(cls, max_anchor_lag: int = 0) -> "AnchorPolicy":
        return cls(
            mode=AnchorMode.PRODUCTION,
            require_anchor=True,
            allow_beside_store=False,
            allow_same_disk=False,
            max_anchor_lag=max_anchor_lag,
        )

    @classmethod
    def dev(cls) -> "AnchorPolicy":
        return cls(
            mode=AnchorMode.DEV,
            require_anchor=False,
            allow_beside_store=True,
            allow_same_disk=True,
            max_anchor_lag=1000000,
        )

    @classmethod
    def test(cls) -> "AnchorPolicy":
        return cls(
            mode=AnchorMode.TEST,
            require_anchor=False,
            allow_beside_store=True,
            allow_same_disk=True,
            max_anchor_lag=1000000,
        )

    @classmethod
    def from_env(
        cls,
        env: Optional[Mapping[str, str]] = None,
    ) -> "AnchorPolicy":
        values = os.environ if env is None else env

        raw_mode = (
            values.get("EXACTMEMORY_ANCHOR_MODE")
            or values.get("RECALLSPECTION_ANCHOR_MODE")
            or "production"
        )
        mode_text = raw_mode.strip().lower()

        if mode_text in ("production", "prod"):
            mode = AnchorMode.PRODUCTION
            base = cls.production()
        elif mode_text in ("dev", "development", "local"):
            mode = AnchorMode.DEV
            base = cls.dev()
        elif mode_text == "test":
            mode = AnchorMode.TEST
            base = cls.test()
        else:
            raise AnchorPolicyError(
                "anchor_mode_invalid",
                "Anchor mode must be production, dev, or test.",
            )

        raw_lag = values.get("EXACTMEMORY_MAX_ANCHOR_LAG")
        if raw_lag is None or raw_lag.strip() == "":
            max_anchor_lag = base.max_anchor_lag
        else:
            try:
                max_anchor_lag = int(raw_lag.strip())
            except ValueError as exc:
                raise AnchorPolicyError(
                    "anchor_lag_invalid",
                    "EXACTMEMORY_MAX_ANCHOR_LAG must be an integer.",
                ) from exc

        allow_raw = values.get(
            "EXACTMEMORY_ALLOW_BESIDE_ANCHOR",
            "",
        ).strip().lower() in ("1", "true", "yes")

        ignored_override = allow_raw and mode is AnchorMode.PRODUCTION
        allow_local = allow_raw and mode is not AnchorMode.PRODUCTION

        return cls(
            mode=mode,
            require_anchor=base.require_anchor,
            allow_beside_store=base.allow_beside_store or allow_local,
            allow_same_disk=base.allow_same_disk or allow_local,
            max_anchor_lag=max_anchor_lag,
            ignored_override=ignored_override,
        )

@dataclass(frozen=True)
class AnchorDecision:
    allowed: bool
    classification: AnchorClass
    mode: AnchorMode
    warnings: Tuple[str, ...] = ()
    lag: Optional[int] = None

def _existing_parent(path: str) -> str:
    current = os.path.abspath(path)
    while not os.path.exists(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    return current

def _device_id(path: str) -> Optional[int]:
    try:
        return os.stat(_existing_parent(path)).st_dev
    except OSError:
        return None

def _is_inside(child: str, parent: str) -> bool:
    try:
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False

def classify_anchor(
    store_path: str,
    anchor_path: Optional[str] = None,
    anchor_backend: Optional[str] = None,
    anchor_url: Optional[str] = None,
) -> AnchorClass:
    """Classify where the anchor lives."""

    if anchor_url and "://" in anchor_url:
        scheme = anchor_url.split("://", 1)[0].strip().lower()
        if scheme in ("https", "s3", "gs", "gcs", "azure", "azblob"):
            return AnchorClass.REMOTE

    backend = (anchor_backend or "").strip().lower()

    if backend in (
        "s3",
        "remote",
        "https",
        "gcs",
        "gs",
        "azure",
        "azblob",
        "object-lock",
        "object_lock",
    ):
        return AnchorClass.REMOTE

    if backend in ("none", "missing", "off", "disabled"):
        return AnchorClass.MISSING

    if not anchor_path:
        return AnchorClass.MISSING

    store_abs = os.path.abspath(store_path)
    anchor_abs = os.path.abspath(anchor_path)

    if anchor_abs == store_abs:
        return AnchorClass.BESIDE_STORE

    store_dir = os.path.dirname(store_abs) or os.getcwd()
    anchor_dir = os.path.dirname(anchor_abs) or os.getcwd()

    if anchor_dir == store_dir:
        return AnchorClass.BESIDE_STORE

    if _is_inside(anchor_dir, store_dir):
        return AnchorClass.BESIDE_STORE

    store_drive = os.path.splitdrive(store_abs)[0].lower()
    anchor_drive = os.path.splitdrive(anchor_abs)[0].lower()
    if store_drive and anchor_drive and store_drive != anchor_drive:
        return AnchorClass.SEPARATE_VOLUME

    store_device = _device_id(store_dir)
    anchor_device = _device_id(anchor_dir)
    if (
        store_device is not None
        and anchor_device is not None
        and store_device != anchor_device
    ):
        return AnchorClass.SEPARATE_VOLUME

    return AnchorClass.SAME_DISK

def enforce_anchor_policy(
    store_path: str,
    anchor_path: Optional[str] = None,
    *,
    anchor_backend: Optional[str] = None,
    anchor_url: Optional[str] = None,
    policy: Optional[AnchorPolicy] = None,
    local_tip: Optional[int] = None,
    remote_tip: Optional[int] = None,
) -> AnchorDecision:
    """
    Enforce the anchor policy.

    Production mode raises AnchorPolicyError on refusal.
    Dev and test mode return a decision with warnings.
    Rollback against the remote anchor raises in every mode.
    """

    active_policy = policy if policy is not None else AnchorPolicy.from_env()
    classification = classify_anchor(
        store_path,
        anchor_path=anchor_path,
        anchor_backend=anchor_backend,
        anchor_url=anchor_url,
    )

    warnings = []
    errors = []

    if active_policy.ignored_override:
        warnings.append(
            "EXACTMEMORY_ALLOW_BESIDE_ANCHOR is ignored in production mode."
        )

    if classification is AnchorClass.MISSING:
        message = "Anchor is missing. Production mode requires an anchor off the store."
        if active_policy.require_anchor:
            errors.append(("anchor_missing", message))
        else:
            warnings.append(message)

    elif classification is AnchorClass.BESIDE_STORE:
        message = "Anchor is beside the store. Move it to a separate volume or remote service."
        if active_policy.allow_beside_store:
            warnings.append(message)
        else:
            errors.append(("anchor_beside_store", message))

    elif classification is AnchorClass.SAME_DISK:
        message = "Anchor is on the same disk as the store. Move it to a separate volume or remote service."
        if active_policy.allow_same_disk:
            warnings.append(message)
        else:
            errors.append(("anchor_same_disk", message))

    lag = None
    if local_tip is not None and remote_tip is not None:
        if local_tip < remote_tip:
            raise AnchorPolicyError(
                "anchor_rollback",
                "Store tip is older than remote anchor tip. Refuse to read.",
                classification=classification,
            )

        lag = local_tip - remote_tip
        if lag > active_policy.max_anchor_lag:
            message = "Anchor lag is too large. Anchor the store before production read."
            if active_policy.mode is AnchorMode.PRODUCTION:
                errors.append(("anchor_lag", message))
            else:
                warnings.append(message)
        elif lag > 0 and active_policy.mode is not AnchorMode.PRODUCTION:
            warnings.append("Anchor lag is present in dev or test mode.")

    if errors:
        if active_policy.mode is AnchorMode.PRODUCTION:
            code, message = errors[0]
            raise AnchorPolicyError(
                code,
                message,
                classification=classification,
            )
        warnings.extend(message for _, message in errors)

    return AnchorDecision(
        allowed=True,
        classification=classification,
        mode=active_policy.mode,
        warnings=tuple(warnings),
        lag=lag,
    )

def _expect_error(code: str, func) -> None:
    try:
        func()
    except AnchorPolicyError as exc:
        if exc.code != code:
            raise AssertionError(
                "expected error " + code + ", got " + exc.code
            ) from exc
        return
    raise AssertionError("expected error " + code + ", got no error")

def _selfcheck() -> int:
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = root / "exact.db"
        beside = root / "anchor.json"
        store.write_bytes(b"store")
        beside.write_bytes(b"anchor")

        _expect_error(
            "anchor_beside_store",
            lambda: enforce_anchor_policy(
                str(store),
                str(beside),
                policy=AnchorPolicy.production(),
            ),
        )
        print("PASS production refuses beside-store anchor")

        _expect_error(
            "anchor_missing",
            lambda: enforce_anchor_policy(
                str(store),
                None,
                policy=AnchorPolicy.production(),
            ),
        )
        print("PASS production refuses missing anchor")

        dev_decision = enforce_anchor_policy(
            str(store),
            str(beside),
            policy=AnchorPolicy.dev(),
        )
        assert dev_decision.allowed
        assert dev_decision.warnings
        print("PASS dev allows beside-store anchor with warning")

        remote_decision = enforce_anchor_policy(
            str(store),
            None,
            anchor_backend="s3",
            policy=AnchorPolicy.production(),
            local_tip=6,
            remote_tip=6,
        )
        assert remote_decision.allowed
        assert remote_decision.classification is AnchorClass.REMOTE
        print("PASS production allows remote anchor")

        _expect_error(
            "anchor_lag",
            lambda: enforce_anchor_policy(
                str(store),
                None,
                anchor_backend="s3",
                policy=AnchorPolicy.production(max_anchor_lag=0),
                local_tip=6,
                remote_tip=5,
            ),
        )
        print("PASS production refuses anchor lag")

        _expect_error(
            "anchor_rollback",
            lambda: enforce_anchor_policy(
                str(store),
                None,
                anchor_backend="s3",
                policy=AnchorPolicy.dev(),
                local_tip=5,
                remote_tip=6,
            ),
        )
        print("PASS dev still refuses rollback against anchor")

    print("PASS anchor_policy selfcheck")
    return 0

if __name__ == "__main__":
    raise SystemExit(_selfcheck())