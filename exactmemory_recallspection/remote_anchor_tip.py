"""
Remote anchor tip provider for ExactMemory.

Rule:
    Guarded load must read the remote anchor tip.
    If the tip cannot be read, refuse.
    Do not skip rollback check in silence.

Supported tip sources:
    RemoteAnchor object with a tip method or attribute
    JSON or plain integer tip file
    HTTPS tip endpoint that returns JSON or a plain integer

This module uses only the Python standard library.
"""

from __future__ import annotations

import inspect
import json
import os
import urllib.error
import urllib.request
from dataclasses import replace
from typing import Any, Mapping, Optional
from urllib.parse import urlparse

try:
    from .anchor_policy import AnchorPolicyError
    from .guarded_store import AnchorConfig, GuardedStore, load_exact_memory
except ImportError:
    from anchor_policy import AnchorPolicyError  # type: ignore
    from guarded_store import AnchorConfig, GuardedStore, load_exact_memory  # type: ignore

__all__ = [
    "FileTipProvider",
    "HttpTipProvider",
    "RemoteAnchorTipProvider",
    "load_with_remote_anchor",
    "parse_tip_value",
    "provider_from_env",
    "read_remote_tip",
]

_TIP_KEYS = (
    "tip",
    "anchor_tip",
    "log_tip",
    "remote_tip",
    "head",
    "max_version",
    "seq",
    "sequence",
    "height",
    "index",
    "version",
)

_ANCHOR_NAMES = (
    "get_tip",
    "read_tip",
    "fetch_tip",
    "latest_tip",
    "get_latest_tip",
    "anchor_tip",
    "log_tip",
    "remote_tip",
    "get_head",
    "read_head",
    "get_latest",
    "fetch_latest",
    "read_latest",
    "latest",
    "head",
    "tip",
)

def parse_tip_value(value: Any) -> Optional[int]:
    """Parse a tip value. Return None if the value has no clear tip."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text)
        except ValueError:
            pass
        try:
            parsed = json.loads(text)
        except ValueError:
            return None
        return parse_tip_value(parsed)
    if isinstance(value, Mapping):
        for key in _TIP_KEYS:
            if key in value:
                tip = parse_tip_value(value[key])
                if tip is not None:
                    return tip
        return None
    if isinstance(value, (tuple, list)):
        if len(value) != 2:
            return None
        ints = [
            item
            for item in value
            if isinstance(item, int) and not isinstance(item, bool)
        ]
        if len(ints) == 1:
            return ints[0]
        return None

    for key in _TIP_KEYS:
        if hasattr(value, key):
            tip = parse_tip_value(getattr(value, key))
            if tip is not None:
                return tip
    return None

def _callable_needs_no_args(func: Any) -> bool:
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return True
    for parameter in signature.parameters.values():
        if parameter.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        if parameter.default is inspect.Parameter.empty:
            return False
    return True

class RemoteAnchorTipProvider:
    """Callable tip provider that wraps a RemoteAnchor object."""

    __slots__ = ("_anchor",)

    def __init__(self, anchor: Any) -> None:
        if anchor is None:
            raise AnchorPolicyError(
                "anchor_tip_missing",
                "Remote anchor is missing. Refuse to load.",
            )
        self._anchor = anchor

    def __call__(self) -> int:
        direct = parse_tip_value(self._anchor)
        if direct is not None and not hasattr(self._anchor, "get_tip"):
            # Plain int, dict, tuple, JSON text, or receipt object.
            # Anchor objects with methods go through the method path below.
            if isinstance(self._anchor, (int, str, bytes, Mapping, tuple, list)):
                return direct

        saw_unreadable = False
        for name in _ANCHOR_NAMES:
            if not hasattr(self._anchor, name):
                continue
            value = getattr(self._anchor, name)
            if callable(value):
                if not _callable_needs_no_args(value):
                    continue
                try:
                    value = value()
                except AnchorPolicyError:
                    raise
                except Exception as exc:
                    raise AnchorPolicyError(
                        "anchor_tip_unreadable",
                        "Remote anchor tip cannot be read. Refuse to load.",
                    ) from exc
            if value is None:
                continue
            tip = parse_tip_value(value)
            if tip is not None:
                return tip
            saw_unreadable = True

        if saw_unreadable:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Remote anchor tip has no clear integer tip. Refuse to load.",
            )
        raise AnchorPolicyError(
            "anchor_tip_missing",
            "Remote anchor has no tip method or attribute. Refuse to load.",
        )

class FileTipProvider:
    """Callable tip provider that reads a tip file."""

    __slots__ = ("_path",)

    def __init__(self, path: str) -> None:
        self._path = path

    def __call__(self) -> int:
        try:
            with open(self._path, "rb") as handle:
                data = handle.read(65536)
        except FileNotFoundError as exc:
            raise AnchorPolicyError(
                "anchor_tip_missing",
                "Anchor tip file is missing. Refuse to load.",
            ) from exc
        except OSError as exc:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Anchor tip file cannot be read. Refuse to load.",
            ) from exc

        tip = parse_tip_value(data)
        if tip is None:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Anchor tip file has no clear integer tip. Refuse to load.",
            )
        return tip

class HttpTipProvider:
    """Callable tip provider that reads an HTTPS tip endpoint."""

    __slots__ = ("_url", "_timeout", "_headers")

    def __init__(
        self,
        url: str,
        timeout: float = 5.0,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        local_http = parsed.scheme == "http" and host in (
            "localhost",
            "127.0.0.1",
            "::1",
        )
        if parsed.scheme != "https" and not local_http:
            raise AnchorPolicyError(
                "anchor_tip_url_insecure",
                "Anchor tip URL must use HTTPS. Refuse to load.",
            )
        self._url = url
        self._timeout = timeout
        self._headers = dict(headers or {})

    def __call__(self) -> int:
        request = urllib.request.Request(
            self._url,
            headers=self._headers,
            method="GET",
        )
        try:
            with urllib.request.urlopen(
                request,
                timeout=self._timeout,
            ) as response:
                data = response.read(65536)
        except (OSError, urllib.error.URLError) as exc:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Remote anchor tip endpoint cannot be read. Refuse to load.",
            ) from exc

        tip = parse_tip_value(data)
        if tip is None:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Remote anchor tip endpoint has no clear integer tip. Refuse to load.",
            )
        return tip

def provider_from_env(
    env: Optional[Mapping[str, str]] = None,
) -> Optional[Any]:
    """Build a tip provider from env. Return None if env sets no tip source."""
    values = os.environ if env is None else env

    def pick(*names: str) -> Optional[str]:
        for name in names:
            value = values.get(name)
            if value is not None and value.strip() != "":
                return value.strip()
        return None

    tip_file = pick(
        "EXACTMEMORY_ANCHOR_TIP_FILE",
        "RECALLSPECTION_ANCHOR_TIP_FILE",
    )
    tip_url = pick(
        "EXACTMEMORY_ANCHOR_TIP_URL",
        "RECALLSPECTION_ANCHOR_TIP_URL",
    )

    if tip_file and tip_url:
        raise AnchorPolicyError(
            "anchor_tip_config_conflict",
            "Set only one anchor tip source. Refuse to load.",
        )
    if tip_file:
        return FileTipProvider(tip_file)
    if tip_url:
        raw_timeout = pick("EXACTMEMORY_ANCHOR_TIP_TIMEOUT")
        timeout = 5.0
        if raw_timeout is not None:
            try:
                timeout = float(raw_timeout)
            except ValueError as exc:
                raise AnchorPolicyError(
                    "anchor_tip_config_invalid",
                    "EXACTMEMORY_ANCHOR_TIP_TIMEOUT must be a number.",
                ) from exc
        return HttpTipProvider(tip_url, timeout=timeout)
    return None

def read_remote_tip(source: Any) -> int:
    """Read a tip from a provider, callable, anchor, or receipt value."""
    if isinstance(
        source,
        (RemoteAnchorTipProvider, FileTipProvider, HttpTipProvider),
    ):
        return source()
    if callable(source) and not hasattr(source, "get_tip"):
        try:
            return RemoteAnchorTipProvider(source())()
        except AnchorPolicyError:
            raise
        except Exception as exc:
            raise AnchorPolicyError(
                "anchor_tip_unreadable",
                "Remote anchor tip cannot be read. Refuse to load.",
            ) from exc
    return RemoteAnchorTipProvider(source)()

def load_with_remote_anchor(
    store_path: str,
    keys: Any,
    remote_anchor: Any = None,
    *,
    anchor_config: Optional[AnchorConfig] = None,
    remote_tip_provider: Any = None,
    env: Optional[Mapping[str, str]] = None,
    **kwargs: Any,
) -> GuardedStore:
    """
    Load ExactMemory with a real remote anchor tip check.

    Pass one tip source:
        remote_anchor object, or
        remote_tip_provider callable, or
        EXACTMEMORY_ANCHOR_TIP_FILE, or
        EXACTMEMORY_ANCHOR_TIP_URL
    """
    if remote_anchor is not None and remote_tip_provider is not None:
        raise AnchorPolicyError(
            "anchor_tip_config_conflict",
            "Pass only one remote anchor tip source. Refuse to load.",
        )

    provider = remote_tip_provider
    if provider is None and remote_anchor is not None:
        provider = RemoteAnchorTipProvider(remote_anchor)
    if provider is None:
        provider = provider_from_env(env)
    if provider is None:
        raise AnchorPolicyError(
            "anchor_tip_missing",
            "Remote anchor tip source is missing. Refuse to load.",
        )

    config = anchor_config
    if config is None:
        config = AnchorConfig.from_env(store_path, env=env)
        if (
            config.anchor_backend is None
            and config.anchor_path is None
            and config.anchor_url is None
        ):
            config = replace(config, anchor_backend="remote")
    else:
        config = config.with_store_path(store_path)

    return load_exact_memory(
        store_path,
        keys,
        anchor_config=config,
        remote_tip_provider=provider,
        **kwargs,
    )

def _expect_error(code: str, func: Any) -> None:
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

    assert RemoteAnchorTipProvider(FakeS3Anchor())() == 6
    print("PASS RemoteAnchor get_tip dict")

    assert RemoteAnchorTipProvider(AttrAnchor())() == 6
    print("PASS RemoteAnchor tip attribute")

    assert RemoteAnchorTipProvider(TupleAnchor())() == 6
    print("PASS RemoteAnchor latest tuple")

    _expect_error(
        "anchor_tip_unreadable",
        lambda: RemoteAnchorTipProvider(BrokenAnchor())(),
    )
    print("PASS broken RemoteAnchor refuses")

    _expect_error(
        "anchor_tip_unreadable",
        lambda: RemoteAnchorTipProvider(HashOnlyAnchor())(),
    )
    print("PASS hash only anchor refuses")

    with tempfile.TemporaryDirectory() as tmp:
        tip_path = Path(tmp) / "tip.json"
        tip_path.write_text('{"anchor_tip": 6}', encoding="utf-8")
        assert FileTipProvider(str(tip_path))() == 6
        print("PASS file tip provider")

        missing_path = str(Path(tmp) / "missing.json")
        _expect_error(
            "anchor_tip_missing",
            lambda: FileTipProvider(missing_path)(),
        )
        print("PASS missing tip file refuses")

    _expect_error(
        "anchor_tip_url_insecure",
        lambda: HttpTipProvider("http://example.com/tip"),
    )
    print("PASS insecure tip URL refuses")

    _expect_error(
        "anchor_tip_config_conflict",
        lambda: provider_from_env(
            {
                "EXACTMEMORY_ANCHOR_TIP_FILE": "tip.json",
                "EXACTMEMORY_ANCHOR_TIP_URL": "https://example.com/tip",
            }
        ),
    )
    print("PASS conflicting tip sources refuse")

    _expect_error(
        "anchor_tip_missing",
        lambda: load_with_remote_anchor(
            "exact.db",
            {"container": b"container-key-32-bytes-long-123456"},
            env={},
        ),
    )
    print("PASS load without tip source refuses")

    original_load = globals()["load_exact_memory"]

    def fake_load(store_path, keys, anchor_config=None, remote_tip_provider=None, **kwargs):
        assert store_path == "exact.db"
        assert anchor_config is not None
        assert anchor_config.anchor_backend == "remote"
        assert remote_tip_provider() == 6
        return "loaded"

    globals()["load_exact_memory"] = fake_load
    try:
        result = load_with_remote_anchor(
            "exact.db",
            {"container": b"container-key-32-bytes-long-123456"},
            remote_anchor=FakeS3Anchor(),
            env={},
        )
        assert result == "loaded"
    finally:
        globals()["load_exact_memory"] = original_load
    print("PASS load_with_remote_anchor wires tip provider")

    print("PASS remote_anchor_tip selfcheck")
    return 0

if __name__ == "__main__":
    raise SystemExit(_selfcheck())