"""Secret hygiene helpers: structural redaction and token hashing."""
from __future__ import annotations

import hashlib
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
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if isinstance(k, str) and _SECRET_KEY.search(k) and not k.endswith("_ref")
                    else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def new_token(prefix: str) -> str:
    return f"{prefix}_{_secrets.token_urlsafe(32)}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
