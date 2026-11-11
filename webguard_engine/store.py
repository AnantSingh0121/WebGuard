"""In-memory scan store with a bounded background worker pool."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import logging
import threading
from typing import Any
import uuid

from .checks import (
    FINAL_STATUSES,
    AssessmentEngine,
    make_missing_result,
    requested_check_ids,
)
from .config import ScanConfig

logger = logging.getLogger(__name__)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def compute_final_status(results: list[dict[str, Any]]) -> str:
    """completed: no gaps; partial: some gaps; failed: every check errored."""
    if not results:
        return "failed"
    statuses = [result.get("status") for result in results]
    if all(status == "error" for status in statuses):
        return "failed"
    if any(status in ("error", "inconclusive") for status in statuses):
        return "partial"
    return "completed"


class ScanStore:
    """Thread-safe in-memory scans. Each scan uses its own HTTP sessions."""

    def __init__(self, *, max_workers: int = 4) -> None:
        self._lock = threading.RLock()
        self._scans: dict[str, dict[str, Any]] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="webguard-scan",
        )

    def create_scan(self, config: ScanConfig) -> dict[str, Any]:
        scan_id = uuid.uuid4().hex
        record: dict[str, Any] = {
            "scan_id": scan_id,
            "status": "queued",
            "mode": config.mode,
            "target_origin": config.target_origin,
            "requested_checks": list(requested_check_ids(config.mode)),
            "created_at": utc_now(),
            "started_at": None,
            "finished_at": None,
            "results": [],
        }
        with self._lock:
            self._scans[scan_id] = record
        try:
            self._executor.submit(self._run_scan, scan_id, config)
        except RuntimeError as exc:
            logger.error("Scan %s could not be queued (%s).", scan_id, type(exc).__name__)
            self._finalize(
                scan_id,
                config,
                missing_reason="The scan worker was not available, so this check did not run.",
            )
        snapshot = self.get_scan(scan_id)
        assert snapshot is not None
        return snapshot

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._scans.get(scan_id)
            return copy.deepcopy(record) if record is not None else None

    def list_scans(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            records = list(self._scans.values())[-limit:]
            return [
                {
                    "scan_id": record["scan_id"],
                    "status": record["status"],
                    "mode": record["mode"],
                    "target_origin": record["target_origin"],
                    "created_at": record["created_at"],
                }
                for record in reversed(records)
            ]

    def _run_scan(self, scan_id: str, config: ScanConfig) -> None:
        with self._lock:
            record = self._scans.get(scan_id)
            if record is None:
                return
            record["status"] = "running"
            record["started_at"] = utc_now()

        def on_result(result: dict[str, Any]) -> None:
            with self._lock:
                current = self._scans.get(scan_id)
                if current is not None and current["status"] == "running":
                    current["results"].append(copy.deepcopy(result))

        try:
            engine = AssessmentEngine(config, on_result=on_result)
            engine.run()
        except Exception as exc:  # Defensive: completed results are kept.
            logger.error(
                "Scan %s stopped by an unexpected internal error (%s).",
                scan_id,
                type(exc).__name__,
            )
        finally:
            self._finalize(scan_id, config)

    def _finalize(
        self, scan_id: str, config: ScanConfig, *, missing_reason: str | None = None
    ) -> None:
        with self._lock:
            record = self._scans.get(scan_id)
            if record is None:
                return
            requested = list(record["requested_checks"])
            present = {result.get("check_id") for result in record["results"]}
            reason = missing_reason or (
                "The scan stopped before this check completed. Earlier results were preserved."
            )
            for check_id in requested:
                if check_id not in present:
                    record["results"].append(
                        make_missing_result(check_id, config, reason)
                    )
            order = {check_id: index for index, check_id in enumerate(requested)}
            record["results"].sort(
                key=lambda item: order.get(item.get("check_id", ""), len(order))
            )
            record["status"] = compute_final_status(record["results"])
            record["finished_at"] = utc_now()

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)


__all__ = ["FINAL_STATUSES", "ScanStore", "compute_final_status", "utc_now"]
