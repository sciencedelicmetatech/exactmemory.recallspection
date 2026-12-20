"""
ExactMemory public package exports.

Production load path:
    load_with_remote_anchor
    load_exact_memory
    create_exact_memory

Low level store:
    ExactMemory
"""

from .core import (
    ExactMemory,
    ExactMemoryError,
    TamperError,
    RollbackError,
    LogCompromisedError,
    MissingKeyError,
    FormatVersionError,
    AdmissionError,
    TransparencyLog,
    RemoteAnchor,
)

try:
    from .core import (
        IntegrityError,
        TamperDetectedError,
        ReplayDetectedError,
        ExpiredRecordError,
        UnknownKeyIdError,
        KeyNotFoundError,
    )
except ImportError:
    IntegrityError = ExactMemoryError
    TamperDetectedError = TamperError
    ReplayDetectedError = RollbackError
    ExpiredRecordError = ExactMemoryError
    UnknownKeyIdError = MissingKeyError
    KeyNotFoundError = MissingKeyError

from .anchor_policy import (
    AnchorMode,
    AnchorPolicy,
    AnchorPolicyError,
)
from .guarded_store import (
    AnchorConfig,
    GuardedStore,
    create_exact_memory,
    load_exact_memory,
)
from .remote_anchor_tip import (
    FileTipProvider,
    HttpTipProvider,
    RemoteAnchorTipProvider,
    load_with_remote_anchor,
)

__version__ = "3.6.0"

__all__ = [
    "ExactMemory",
    "ExactMemoryError",
    "TamperError",
    "RollbackError",
    "LogCompromisedError",
    "MissingKeyError",
    "FormatVersionError",
    "AdmissionError",
    "TransparencyLog",
    "RemoteAnchor",
    "IntegrityError",
    "TamperDetectedError",
    "ReplayDetectedError",
    "ExpiredRecordError",
    "UnknownKeyIdError",
    "KeyNotFoundError",
    "AnchorConfig",
    "AnchorMode",
    "AnchorPolicy",
    "AnchorPolicyError",
    "GuardedStore",
    "create_exact_memory",
    "load_exact_memory",
    "FileTipProvider",
    "HttpTipProvider",
    "RemoteAnchorTipProvider",
    "load_with_remote_anchor",
]