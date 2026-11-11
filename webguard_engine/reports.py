"""Shared report helpers: summary counts, safe CSV and formula guards."""
from __future__ import annotations

import csv
import io
from typing import Any, Mapping

from .checks import RESULT_STATUSES

CSV_COLUMNS = (
    "check_id",
    "title",
    "resource",
    "auth_context",
    "status",
    "evidence",
    "explanation",
    "remediation",
    "severity",
    "rationale",
)

_FORMULA_PREFIXES = ("=", "+", "-", "@")


def summarize_results(results: list[Mapping[str, Any]]) -> dict[str, int]:
    counts = {status: 0 for status in RESULT_STATUSES}
    for result in results:
        status = str(result.get("status", ""))
        if status in counts:
            counts[status] += 1
    return counts


def csv_safe(value: object) -> str:
    """Guard a cell against spreadsheet formula interpretation."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    probe = text.lstrip(" \t\r\n")
    if text[0] in ("\t", "\r", "\n") or (
        probe and probe[0] in _FORMULA_PREFIXES
    ):
        return "'" + text
    return text


def render_csv(scan: Mapping[str, Any]) -> str:
    """Render one row per result. ASCII-safe quoting is handled by csv.writer."""
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for result in scan.get("results", []):
        writer.writerow(
            [csv_safe(result.get(column, "")) for column in CSV_COLUMNS]
        )
    return output.getvalue()
