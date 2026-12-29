"""Internal cryptographic and canonical serialization helpers (stdlib only)."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import math
from dataclasses import dataclass, field
from typing import Any

GENESIS_HASH = "0" * 64


def _normalize_canonical_value(value: Any) -> Any:
    """Normalize whole-number floats (e.g. 10.0 -> 10, -0.0 -> 0) for cross-SDK JSON parity."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float cannot be canonically hashed")
        if value == 0.0:
            return 0
        if value.is_integer() and abs(value) < 9e15:
            return int(value)
        return value
    if isinstance(value, dict):
        return {str(k): _normalize_canonical_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_canonical_value(item) for item in value]
    return value


def canonical_json(value: Any) -> str:
    """Serialize any JSON-compatible value into deterministic sorted-key compact JSON."""
    normalized = _normalize_canonical_value(value)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(value: Any) -> str:
    """Compute SHA-256 hex digest of a string or JSON-serializable object."""
    raw = value if isinstance(value, str) else canonical_json(value)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison backed by hmac.compare_digest."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class HashChainVerification:
    """Result of verifying a SHA-256 hash-chained audit ledger."""

    valid: bool
    entries_checked: int
    head_hash: str
    error_code: str | None = None
    broken_index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries_checked": self.entries_checked,
            "head_hash": self.head_hash,
            "error_code": self.error_code,
            "broken_index": self.broken_index,
        }


@dataclass
class HashChainLedger:
    """Append-only SHA-256 hash-chained ledger with tamper detection."""

    entries: list[dict[str, Any]] = field(default_factory=list)

    @property
    def head_hash(self) -> str:
        if not self.entries:
            return GENESIS_HASH
        return str(self.entries[-1]["entry_hash"])

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a new sealed entry to the hash chain."""
        prev_hash = self.head_hash
        body = {
            "seq": len(self.entries),
            "timestamp": timestamp or utc_now_iso(),
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        entry_hash = sha256_hex(body)
        entry = dict(body)
        entry["entry_hash"] = entry_hash
        self.entries.append(entry)
        return entry

    def verify(self) -> HashChainVerification:
        """Verify every link and payload digest from genesis to head."""
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(self.entries):
            actual_prev = str(entry.get("prev_hash", ""))
            if not constant_time_equals(actual_prev, expected_prev):
                return HashChainVerification(
                    valid=False,
                    entries_checked=idx,
                    head_hash=expected_prev,
                    error_code="PREV_HASH_CHAIN_BROKEN",
                    broken_index=idx,
                )
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            recomputed = sha256_hex(body)
            stored = str(entry.get("entry_hash", ""))
            if not constant_time_equals(recomputed, stored):
                return HashChainVerification(
                    valid=False,
                    entries_checked=idx,
                    head_hash=expected_prev,
                    error_code="ENTRY_HASH_TAMPERED",
                    broken_index=idx,
                )
            expected_prev = stored
        return HashChainVerification(
            valid=True,
            entries_checked=len(self.entries),
            head_hash=expected_prev,
            error_code=None,
            broken_index=None,
        )
