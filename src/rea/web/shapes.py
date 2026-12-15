"""JSON structure extraction: field names and types, never values.

    {"id": 7, "email": "a@b.c", "tags": ["x"]}
    -> {"id": "integer", "email": "string", "tags": ["string"]}

Field names are masked too, in case a key itself is personal data
(some APIs use emails or tokens as object keys).
"""

from __future__ import annotations

from typing import Any

from rea.core.masking import mask_text

MAX_DEPTH = 8
MAX_KEYS = 200
LIST_SAMPLE = 20


def _scalar_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    return "unknown"


def merge_shapes(a: Any, b: Any) -> Any:
    """Merge two shapes seen in the same list."""
    if a == b:
        return a
    if a == "null":  # a value that is sometimes null keeps its real type
        return b
    if b == "null":
        return a
    if isinstance(a, dict) and isinstance(b, dict):
        out = dict(a)
        for k, v in b.items():
            out[k] = merge_shapes(out[k], v) if k in out else v
        return out
    if isinstance(a, list) and isinstance(b, list):
        if not a:
            return b
        if not b:
            return a
        return [merge_shapes(a[0], b[0])]
    if isinstance(a, str) and isinstance(b, str):
        if {a, b} == {"integer", "number"}:
            return "number"
        return "unknown"
    return "unknown"


def json_shape(value: Any, depth: int = 0) -> Any:
    if depth >= MAX_DEPTH:
        return "unknown"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= MAX_KEYS:
                out["..."] = "unknown"
                break
            out[mask_text(str(k), 3)] = json_shape(v, depth + 1)
        return out
    if isinstance(value, list):
        if not value:
            return []
        merged = json_shape(value[0], depth + 1)
        for item in value[1:LIST_SAMPLE]:
            merged = merge_shapes(merged, json_shape(item, depth + 1))
        return [merged]
    return _scalar_type(value)


def form_fields_shape(body: str) -> dict[str, str]:
    """application/x-www-form-urlencoded body -> field names only."""
    from urllib.parse import parse_qsl

    return {mask_text(k, 3): "string" for k, _ in parse_qsl(body, keep_blank_values=True)}
