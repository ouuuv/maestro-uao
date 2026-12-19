"""Secret hygiene helpers: structural redaction and token hashing."""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets as _secrets
from typing import Any

from ..adapters.base import redact as _redact_text

_SECRET_KEY = re.compile(r"(secret|token|password|passwd|api[_-]?key|authorization|credential|private[_-]?key)",
                         re.I)
_TOKEN_SHAPES = re.compile(r"\b(uao[nte]_[A-Za-z0-9_\-]{16,}|sk-[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+)")


def redact_text(text: str) -> str:
    return _TOKEN_SHAPES.sub("[REDACTED]", _redact_text(text))


def redact(value: Any) -> Any:
    """Structural redaction that also normalizes to strict-JSON types.

    ``bytes``/``set``/arbitrary objects are converted to their redacted text/list form here, so no
    storage or transport step downstream needs ``default=str`` (which would stringify a secret
    hidden in such a value into the state store, checkpoint, outbox or a log line). Non-finite
    floats become ``None`` (as in ``secret_provider.scrub``) so the result is strict JSON, and
    keys colliding after normalization are distinguished with a ``#2`` suffix, never dropped."""
    if isinstance(value, dict):
        out, used = {}, set()
        for k, v in value.items():
            if isinstance(k, str):
                key = redact_text(k)
                val = "[REDACTED]" if _SECRET_KEY.search(k) and not k.endswith("_ref") else redact(v)
            elif k is None or isinstance(k, (bool, int)) or (isinstance(k, float) and math.isfinite(k)):
                key, val = k, redact(v)
            elif isinstance(k, float):  # NaN/Infinity key: strict JSON has no such key
                key, val = None, redact(v)
            else:
                key, val = redact_text(str(k)), redact(v)
            name = key if isinstance(key, str) else json.dumps(key)
            if name in used:
                i = 2
                while f"{name}#{i}" in used:
                    i += 1
                key = name = f"{name}#{i}"
            used.add(name)
            out[key] = val
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [redact(v) for v in value]
        if isinstance(value, (set, frozenset)):
            items.sort(key=repr)
        return items
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return redact_text(bytes(value).decode("utf-8", errors="replace"))
    if isinstance(value, float):
        return value if math.isfinite(value) else None  # strict JSON, consistent with scrub()
    if value is None or isinstance(value, (bool, int)):
        return value
    try:
        return redact_text(str(value))
    except Exception:
        return "[unserializable omitted]"


def new_token(prefix: str) -> str:
    return f"{prefix}_{_secrets.token_urlsafe(32)}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
