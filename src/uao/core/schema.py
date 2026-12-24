"""A small, dependency-free JSON-Schema (2020-12 subset) validator.

Supported keywords: type, enum, const, required, properties,
additionalProperties, items, minItems, maxItems, uniqueItems, minLength,
maxLength, pattern, minimum, maximum, exclusiveMinimum, exclusiveMaximum,
anyOf, oneOf, allOf, not.

Compiled regular expressions are cached so validation on the hot path is
cheap even when the same schema is checked millions of times.
"""
from __future__ import annotations

import functools
import math
import re
from typing import Any

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


@functools.lru_cache(maxsize=4096)
def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


class SchemaError(ValueError):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors[:10]))
        self.errors = errors


def validate(instance: Any, schema: dict[str, Any] | bool | None, path: str = "$",
             max_errors: int = 50) -> list[str]:
    """Return a list of human readable violations (empty list == valid)."""
    errors: list[str] = []
    _validate(instance, schema, path, errors, max_errors)
    return errors


def check(instance: Any, schema: dict[str, Any] | bool | None) -> None:
    errs = validate(instance, schema)
    if errs:
        raise SchemaError(errs)


def _validate(v: Any, s: Any, path: str, errors: list[str], limit: int) -> None:
    if len(errors) >= limit or s is None or s is True or s == {}:
        return
    if s is False:
        errors.append(f"{path}: no value allowed")
        return
    if not isinstance(s, dict):
        return

    t = s.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        if not any(_TYPES.get(tt, lambda _v: True)(v) for tt in types):
            errors.append(f"{path}: expected {t}, got {type(v).__name__}")
            return

    if "const" in s and v != s["const"]:
        errors.append(f"{path}: must equal {s['const']!r}")
    if "enum" in s and v not in s["enum"]:
        errors.append(f"{path}: must be one of {s['enum']!r}")

    if isinstance(v, str):
        if "minLength" in s and len(v) < s["minLength"]:
            errors.append(f"{path}: shorter than {s['minLength']}")
        if "maxLength" in s and len(v) > s["maxLength"]:
            errors.append(f"{path}: longer than {s['maxLength']}")
        if "pattern" in s and not _rx(s["pattern"]).search(v):
            errors.append(f"{path}: does not match {s['pattern']!r}")

    if isinstance(v, (int, float)) and not isinstance(v, bool):
        if isinstance(v, float) and not math.isfinite(v):
            # JSON has no NaN/Infinity; a non-finite "number" (e.g. a plan
            # task timeout of inf) must never validate (C-008).
            errors.append(f"{path}: must be a finite number")
            return
        if "minimum" in s and v < s["minimum"]:
            errors.append(f"{path}: below minimum {s['minimum']}")
        if "maximum" in s and v > s["maximum"]:
            errors.append(f"{path}: above maximum {s['maximum']}")
        if "exclusiveMinimum" in s and v <= s["exclusiveMinimum"]:
            errors.append(f"{path}: must be > {s['exclusiveMinimum']}")
        if "exclusiveMaximum" in s and v >= s["exclusiveMaximum"]:
            errors.append(f"{path}: must be < {s['exclusiveMaximum']}")

    if isinstance(v, dict):
        for req in s.get("required", ()):
            if req not in v:
                errors.append(f"{path}: missing required property {req!r}")
        props = s.get("properties", {})
        addl = s.get("additionalProperties", True)
        for k, item in v.items():
            if k in props:
                _validate(item, props[k], f"{path}.{k}", errors, limit)
            elif addl is False:
                errors.append(f"{path}: unexpected property {k!r}")
            elif isinstance(addl, dict):
                _validate(item, addl, f"{path}.{k}", errors, limit)

    if isinstance(v, list):
        if "minItems" in s and len(v) < s["minItems"]:
            errors.append(f"{path}: fewer than {s['minItems']} items")
        if "maxItems" in s and len(v) > s["maxItems"]:
            errors.append(f"{path}: more than {s['maxItems']} items")
        if s.get("uniqueItems"):
            seen: list[Any] = []
            for item in v:
                if item in seen:
                    errors.append(f"{path}: items are not unique")
                    break
                seen.append(item)
        items = s.get("items")
        if isinstance(items, dict):
            for i, item in enumerate(v):
                _validate(item, items, f"{path}[{i}]", errors, limit)

    for sub in s.get("allOf", ()):
        _validate(v, sub, path, errors, limit)
    if "anyOf" in s and not any(not validate(v, sub, path) for sub in s["anyOf"]):
        errors.append(f"{path}: does not match anyOf")
    if "oneOf" in s:
        n = sum(1 for sub in s["oneOf"] if not validate(v, sub, path))
        if n != 1:
            errors.append(f"{path}: must match exactly one schema in oneOf (matched {n})")
    if "not" in s and not validate(v, s["not"], path):
        errors.append(f"{path}: must not match schema")
