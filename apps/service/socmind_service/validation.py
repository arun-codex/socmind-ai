"""Strict CSV and JSON intake validation matching the SOCMind AI input contract."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

EXPECTED_FIELDS = ("event_ref", "occurred_at", "source_ip", "user_ref", "asset_ref", "outcome")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ISO_TZ_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
MAX_ROW_ERRORS = 20


@dataclass(frozen=True)
class ValidatedEvent:
    event_ref: str
    occurred_at: datetime
    source_ip: str
    user_ref: str
    asset_ref: str
    outcome: str


class ValidationFailure(Exception):
    def __init__(self, message: str, rows: list[dict] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.rows = rows or []


def parse_and_validate_upload(
    raw_bytes: bytes,
    filename: str | None,
    content_type: str | None,
    known_assets: set[str],
    max_rows: int = 10_000,
) -> list[ValidatedEvent]:
    if not raw_bytes:
        raise ValidationFailure("Uploaded file is empty.", [{"row": 0, "field": "file", "message": "File is empty."}])

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationFailure(
            "File must be valid UTF-8 text.",
            [{"row": 0, "field": "file", "message": "Invalid UTF-8 encoding."}],
        ) from exc

    stripped = text.lstrip()
    is_json = False
    if filename and filename.lower().endswith(".json"):
        is_json = True
    elif content_type and "json" in content_type.lower():
        is_json = True
    elif stripped.startswith("["):
        is_json = True

    raw_rows: list[tuple[int, dict]] = []
    if is_json:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationFailure(
                "Invalid JSON syntax.",
                [{"row": 0, "field": "file", "message": f"JSON parse error at line {exc.lineno}."}],
            ) from exc
        if not isinstance(parsed, list):
            raise ValidationFailure(
                "JSON payload must be an array of event objects.",
                [{"row": 0, "field": "file", "message": "Expected a JSON array."}],
            )
        if not (1 <= len(parsed) <= max_rows):
            raise ValidationFailure(
                f"File must contain 1 to {max_rows} events.",
                [{"row": 0, "field": "file", "message": f"Row count {len(parsed)} out of range (1..{max_rows})."}],
            )
        for idx, item in enumerate(parsed, start=1):
            if not isinstance(item, dict):
                raise ValidationFailure(
                    f"Data row {idx}: expected a JSON object.",
                    [{"row": idx, "field": "row", "message": "Expected a flat JSON object."}],
                )
            raw_rows.append((idx, item))
    else:
        reader = csv.reader(io.StringIO(text))
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ValidationFailure(
                "CSV file has no header row.",
                [{"row": 0, "field": "header", "message": "Missing CSV header."}],
            ) from exc

        cleaned_header = [h.strip() for h in header]
        if len(cleaned_header) != len(EXPECTED_FIELDS) or set(cleaned_header) != set(EXPECTED_FIELDS):
            raise ValidationFailure(
                f"CSV header must contain exactly {', '.join(EXPECTED_FIELDS)}.",
                [{"row": 0, "field": "header", "message": "Unexpected or missing CSV columns."}],
            )

        for idx, cols in enumerate(reader, start=1):
            if not cols or (len(cols) == 1 and not cols[0].strip()):
                continue
            if idx > max_rows:
                raise ValidationFailure(
                    f"File exceeds the {max_rows}-row limit.",
                    [{"row": idx, "field": "file", "message": f"Maximum {max_rows} events allowed."}],
                )
            if len(cols) != len(cleaned_header):
                raise ValidationFailure(
                    f"Malformed CSV columns on data row {idx}.",
                    [{"row": idx, "field": "row", "message": f"Expected {len(cleaned_header)} columns, got {len(cols)}."}],
                )
            raw_rows.append((idx, {cleaned_header[i]: cols[i].strip() for i in range(len(cleaned_header))}))

        if not raw_rows:
            raise ValidationFailure(
                "CSV file contains no data rows.",
                [{"row": 0, "field": "file", "message": "At least 1 event row is required."}],
            )

    errors: list[dict] = []
    seen_refs: set[str] = set()
    validated: list[ValidatedEvent] = []

    def add_err(row_num: int, field: str, msg: str) -> None:
        if len(errors) < MAX_ROW_ERRORS:
            errors.append({"row": row_num, "field": field, "message": msg})

    expected_set = set(EXPECTED_FIELDS)
    for row_num, row in raw_rows:
        keys = set(row.keys())
        extra = keys - expected_set
        missing = expected_set - keys
        if extra:
            add_err(row_num, "row", f"Unexpected extra fields: {', '.join(sorted(extra))}.")
            continue
        if missing:
            add_err(row_num, "row", f"Missing required fields: {', '.join(sorted(missing))}.")
            continue

        if any(not isinstance(row[f], str) for f in EXPECTED_FIELDS):
            add_err(row_num, "row", "All event fields must be strings (nested objects/arrays are rejected).")
            continue

        event_ref = row["event_ref"].strip()
        occurred_raw = row["occurred_at"].strip()
        ip_raw = row["source_ip"].strip()
        user_ref = row["user_ref"].strip()
        asset_ref = row["asset_ref"].strip()
        outcome = row["outcome"]

        row_valid = True
        if not ID_RE.match(event_ref):
            add_err(row_num, "event_ref", "Invalid event_ref format (1-64 ASCII letters, digits, _ or -).")
            row_valid = False
        elif event_ref in seen_refs:
            add_err(row_num, "event_ref", f"Repeated event_ref '{event_ref}' on data row {row_num}.")
            row_valid = False
        else:
            seen_refs.add(event_ref)

        if not ISO_TZ_RE.match(occurred_raw):
            add_err(row_num, "occurred_at", "Timestamp must include an explicit timezone (Z or +/-HH:MM).")
            occurred_utc = None
            row_valid = False
        else:
            try:
                dt = datetime.fromisoformat(occurred_raw.replace("Z", "+00:00"))
                occurred_utc = dt.astimezone(timezone.utc)
            except ValueError:
                add_err(row_num, "occurred_at", "Invalid ISO-8601 timestamp.")
                occurred_utc = None
                row_valid = False

        if "/" in ip_raw:
            add_err(row_num, "source_ip", "Network prefixes (CIDR) are not permitted.")
            norm_ip = None
            row_valid = False
        else:
            try:
                norm_ip = str(ipaddress.ip_address(ip_raw))
            except ValueError:
                add_err(row_num, "source_ip", "Invalid IPv4 or IPv6 address.")
                norm_ip = None
                row_valid = False

        if not ID_RE.match(user_ref):
            add_err(row_num, "user_ref", "Invalid user_ref alias (1-64 ASCII letters, digits, _ or -).")
            row_valid = False

        if not ID_RE.match(asset_ref) or asset_ref not in known_assets:
            add_err(row_num, "asset_ref", f"Unknown asset_ref '{asset_ref}'.")
            row_valid = False

        if outcome not in ("failure", "success"):
            add_err(row_num, "outcome", f"Invalid outcome on data row {row_num}; expected 'failure' or 'success'.")
            row_valid = False

        if row_valid and occurred_utc is not None and norm_ip is not None:
            validated.append(
                ValidatedEvent(
                    event_ref=event_ref,
                    occurred_at=occurred_utc,
                    source_ip=norm_ip,
                    user_ref=user_ref,
                    asset_ref=asset_ref,
                    outcome=outcome,
                )
            )

    if errors:
        first = errors[0]
        summary = f"Validation failed on data row {first['row']} ({first['field']}): {first['message']}"
        raise ValidationFailure(summary, errors)

    return validated
