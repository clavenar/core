"""Strict JSON decoding for local host services."""

from http.client import HTTPException
import json
import re

HTTP_ERRORS = (OSError, HTTPException, ValueError, RecursionError)


def decode_json(data: bytes | str) -> object:
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    return json.loads(data, object_pairs_hook=unique_fields)


def unique_fields(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def qualification_bytes(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def report_value(report, *fields):
    value = report
    for field in fields:
        value = value.get(field) if isinstance(value, dict) else None
    return value


def measured_digest(report, description, *fields):
    pin = report_value(report, *fields)
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
        raise ValueError(f"the signed qualification lacks a {description}")
    return pin
