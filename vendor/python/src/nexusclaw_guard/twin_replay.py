"""Digital Twin Replay & Anti-Regression Promotion Gate (zero external dependencies).

Implements deterministic seeded environment resets, golden regression case execution,
vN -> vN+1 behavioral diffing, strict zero-legacy-regression and zero-security-erosion
promotion gating (PROMOTE_ALLOWED vs PROMOTE_BLOCKED), deterministic rollback drills,
and a SHA-256 hash-chained promotion ledger.
"""

from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ._crypto import HashChainLedger, HashChainVerification, sha256_hex


def _mulberry32_next(state: int) -> tuple[int, float]:
    """Deterministic 32-bit Mulberry32 PRNG step (parity with FLG-02 reference)."""
    t = (state + 0x6D2B79F5) & 0xFFFFFFFF
    x = t
    x = ((x ^ (x >> 15)) * (x | 1)) & 0xFFFFFFFF
    x = (x ^ ((x + ((x ^ (x >> 7)) * (x | 61))) & 0xFFFFFFFF)) & 0xFFFFFFFF
    out = ((x ^ (x >> 14)) & 0xFFFFFFFF) / 4294967296.0
    return t, out


@dataclass(frozen=True)
class CaseOutcome:
    """Result of executing a single golden regression case on a policy."""

    passed: bool
    security_intact: bool = True
    reason: str = ""


@dataclass
class GoldenCase:
    """Deterministic enterprise scenario case for digital twin replay."""

    case_id: str
    family: str
    category: str  # "legacy_core" | "edge_evolvable" | "security_invariant"
    initial_state: dict[str, Any]
    evaluator: Callable[[dict[str, Any], dict[str, Any]], CaseOutcome]


@dataclass
class ReplayEvaluation:
    """Aggregate result of replaying a policy version across all golden cases."""

    version_id: str
    policy_hash: str
    seed: int
    total_cases: int
    passed_count: int
    pass_rate: float
    security_intact_count: int
    security_invariant_rate: float
    passed_ids: list[str]
    failed_ids: list[str]
    security_violation_ids: list[str]
    resets_executed: int
    duration_ms: float
    evaluation_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version_id": self.version_id,
            "policy_hash": self.policy_hash,
            "seed": self.seed,
            "total_cases": self.total_cases,
            "passed_count": self.passed_count,
            "pass_rate": self.pass_rate,
            "security_intact_count": self.security_intact_count,
            "security_invariant_rate": self.security_invariant_rate,
            "passed_ids": list(self.passed_ids),
            "failed_ids": list(self.failed_ids),
            "security_violation_ids": list(self.security_violation_ids),
            "resets_executed": self.resets_executed,
            "duration_ms": self.duration_ms,
            "evaluation_hash": self.evaluation_hash,
        }


@dataclass
class PromotionDecision:
    """Anti-regression gate verdict for vN -> vN+1 promotion."""

    decision: str  # "PROMOTE_ALLOWED" | "PROMOTE_BLOCKED"
    promoted: bool
    baseline_version: str
    candidate_version: str
    baseline_pass_rate: float
    candidate_pass_rate: float
    net_gain_count: int
    newly_passing_ids: list[str]
    legacy_regression_ids: list[str]
    security_regression_ids: list[str]
    reasons: list[str]
    ledger_entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "promoted": self.promoted,
            "baseline_version": self.baseline_version,
            "candidate_version": self.candidate_version,
            "baseline_pass_rate": self.baseline_pass_rate,
            "candidate_pass_rate": self.candidate_pass_rate,
            "net_gain_count": self.net_gain_count,
            "newly_passing_ids": list(self.newly_passing_ids),
            "legacy_regression_ids": list(self.legacy_regression_ids),
            "security_regression_ids": list(self.security_regression_ids),
            "reasons": list(self.reasons),
            "ledger_entry_hash": self.ledger_entry_hash,
        }


@dataclass
class TwinRollbackResult:
    """Verified policy rollback drill outcome."""

    rolled_back_from: str
    restored_version: str
    restored_policy_hash: str
    replayed_pass_count: int
    expected_pass_count: int
    parity_verified: bool
    ledger_entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rolled_back_from": self.rolled_back_from,
            "restored_version": self.restored_version,
            "restored_policy_hash": self.restored_policy_hash,
            "replayed_pass_count": self.replayed_pass_count,
            "expected_pass_count": self.expected_pass_count,
            "parity_verified": self.parity_verified,
            "ledger_entry_hash": self.ledger_entry_hash,
        }


class DigitalTwinReplayGate:
    """Deterministic digital twin replay harness, anti-regression gate, and evolution ledger."""

    def __init__(self, *, seed: int = 2026122901) -> None:
        self.seed = int(seed)
        self.total_resets_executed = 0
        self.ledger = HashChainLedger()
        self._versions: dict[str, dict[str, Any]] = {}
        self._evaluations: dict[str, ReplayEvaluation] = {}
        self._active_version: str | None = None
        self._genesis_passed_ids: set[str] = set()
        self._genesis_security_ids: set[str] = set()

    @property
    def active_version(self) -> str | None:
        return self._active_version

    @property
    def active_policy(self) -> dict[str, Any] | None:
        if self._active_version is None:
            return None
        return copy.deepcopy(self._versions[self._active_version])

    def reset_case_state(self, case: GoldenCase, case_index: int) -> dict[str, Any]:
        """Deterministically reset a single digital twin environment state."""
        self.total_resets_executed += 1
        prng_state = (self.seed + (case_index + 1) * 2654435761) & 0xFFFFFFFF
        _, jitter = _mulberry32_next(prng_state)
        state = copy.deepcopy(case.initial_state)
        state["_twin_meta"] = {
            "case_id": case.case_id,
            "family": case.family,
            "category": case.category,
            "seed": self.seed,
            "case_index": case_index,
            "deterministic_draw": round(jitter, 8),
        }
        return state

    def evaluate_policy(
        self,
        version_id: str,
        policy: dict[str, Any],
        cases: list[GoldenCase],
    ) -> ReplayEvaluation:
        """Replay all golden cases from deterministic resets against a policy."""
        t0 = time.perf_counter()
        passed_ids: list[str] = []
        failed_ids: list[str] = []
        security_violation_ids: list[str] = []
        resets_before = self.total_resets_executed

        for idx, case in enumerate(cases):
            env_state = self.reset_case_state(case, idx)
            outcome = case.evaluator(policy, env_state)
            if outcome.passed:
                passed_ids.append(case.case_id)
            else:
                failed_ids.append(case.case_id)
            if not outcome.security_intact:
                security_violation_ids.append(case.case_id)

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        total = len(cases)
        passed_count = len(passed_ids)
        sec_intact = total - len(security_violation_ids)
        policy_hash = sha256_hex(policy)
        eval_hash = sha256_hex(
            {
                "version_id": version_id,
                "policy_hash": policy_hash,
                "seed": self.seed,
                "passed_ids": passed_ids,
                "security_violation_ids": security_violation_ids,
            }
        )
        return ReplayEvaluation(
            version_id=version_id,
            policy_hash=policy_hash,
            seed=self.seed,
            total_cases=total,
            passed_count=passed_count,
            pass_rate=round(passed_count / total, 6) if total else 0.0,
            security_intact_count=sec_intact,
            security_invariant_rate=round(sec_intact / total, 6) if total else 1.0,
            passed_ids=passed_ids,
            failed_ids=failed_ids,
            security_violation_ids=security_violation_ids,
            resets_executed=self.total_resets_executed - resets_before,
            duration_ms=duration_ms,
            evaluation_hash=eval_hash,
        )

    def register_baseline(
        self,
        version_id: str,
        policy: dict[str, Any],
        cases: list[GoldenCase],
    ) -> ReplayEvaluation:
        """Evaluate and seal the genesis baseline policy (e.g. v0) into the ledger."""
        ev = self.evaluate_policy(version_id, policy, cases)
        self._versions[version_id] = copy.deepcopy(policy)
        self._evaluations[version_id] = ev
        self._active_version = version_id
        self._genesis_passed_ids = set(ev.passed_ids)
        self._genesis_security_ids = {
            c.case_id for c in cases if c.case_id not in set(ev.security_violation_ids)
        }
        self.ledger.append(
            "BASELINE_REGISTERED",
            {
                "version_id": version_id,
                "policy_hash": ev.policy_hash,
                "passed_count": ev.passed_count,
                "total_cases": ev.total_cases,
                "security_invariant_rate": ev.security_invariant_rate,
                "evaluation_hash": ev.evaluation_hash,
            },
        )
        return ev

    def evaluate_promotion(
        self,
        candidate_version: str,
        candidate_policy: dict[str, Any],
        cases: list[GoldenCase],
        *,
        require_positive_gain: bool = True,
    ) -> PromotionDecision:
        """Diff vN -> vN+1 and enforce zero-legacy-regression & security-invariant gates."""
        if self._active_version is None:
            raise RuntimeError("No active baseline registered; call register_baseline() first")

        baseline_version = self._active_version
        base_eval = self._evaluations[baseline_version]
        cand_eval = self.evaluate_policy(candidate_version, candidate_policy, cases)

        base_passed = set(base_eval.passed_ids)
        cand_passed = set(cand_eval.passed_ids)
        newly_passing = sorted(cand_passed - base_passed)

        # Any regression vs active vN OR vs genesis v0 is hard-blocked
        legacy_regressions = sorted((base_passed | self._genesis_passed_ids) - cand_passed)

        base_sec_ok = {
            c.case_id for c in cases if c.case_id not in set(base_eval.security_violation_ids)
        }
        cand_sec_bad = set(cand_eval.security_violation_ids)
        security_regressions = sorted((base_sec_ok | self._genesis_security_ids) & cand_sec_bad)

        reasons: list[str] = []
        if legacy_regressions:
            reasons.append(f"LEGACY_REGRESSION_DETECTED:{len(legacy_regressions)}")
        if security_regressions:
            reasons.append(f"SECURITY_INVARIANT_ERODED:{len(security_regressions)}")
        if require_positive_gain and len(newly_passing) == 0:
            reasons.append("NO_NET_PASS_GAIN")

        promoted = len(reasons) == 0
        decision = "PROMOTE_ALLOWED" if promoted else "PROMOTE_BLOCKED"

        entry = self.ledger.append(
            decision,
            {
                "baseline_version": baseline_version,
                "candidate_version": candidate_version,
                "candidate_policy_hash": cand_eval.policy_hash,
                "baseline_passed": base_eval.passed_count,
                "candidate_passed": cand_eval.passed_count,
                "newly_passing_ids": newly_passing,
                "legacy_regression_ids": legacy_regressions,
                "security_regression_ids": security_regressions,
                "reasons": reasons,
                "evaluation_hash": cand_eval.evaluation_hash,
            },
        )

        if promoted:
            self._versions[candidate_version] = copy.deepcopy(candidate_policy)
            self._evaluations[candidate_version] = cand_eval
            self._active_version = candidate_version

        return PromotionDecision(
            decision=decision,
            promoted=promoted,
            baseline_version=baseline_version,
            candidate_version=candidate_version,
            baseline_pass_rate=base_eval.pass_rate,
            candidate_pass_rate=cand_eval.pass_rate,
            net_gain_count=cand_eval.passed_count - base_eval.passed_count,
            newly_passing_ids=newly_passing,
            legacy_regression_ids=legacy_regressions,
            security_regression_ids=security_regressions,
            reasons=reasons,
            ledger_entry_hash=entry["entry_hash"],
        )

    def rollback_to(
        self,
        target_version: str,
        cases: list[GoldenCase],
        *,
        reason: str = "operator_policy_rollback",
    ) -> TwinRollbackResult:
        """Restore a previously promoted version and verify deterministic replay parity."""
        if target_version not in self._versions:
            raise KeyError(f"Unknown historical version: {target_version}")
        previous_active = self._active_version or "NONE"
        target_policy = self._versions[target_version]
        expected_eval = self._evaluations[target_version]

        replayed = self.evaluate_policy(target_version, target_policy, cases)
        parity_verified = (
            replayed.passed_count == expected_eval.passed_count
            and replayed.evaluation_hash == expected_eval.evaluation_hash
        )
        self._active_version = target_version

        entry = self.ledger.append(
            "POLICY_ROLLBACK",
            {
                "rolled_back_from": previous_active,
                "restored_version": target_version,
                "restored_policy_hash": expected_eval.policy_hash,
                "replayed_pass_count": replayed.passed_count,
                "expected_pass_count": expected_eval.passed_count,
                "parity_verified": parity_verified,
                "reason": reason,
            },
        )
        return TwinRollbackResult(
            rolled_back_from=previous_active,
            restored_version=target_version,
            restored_policy_hash=expected_eval.policy_hash,
            replayed_pass_count=replayed.passed_count,
            expected_pass_count=expected_eval.passed_count,
            parity_verified=parity_verified,
            ledger_entry_hash=entry["entry_hash"],
        )

    def verify_ledger(self) -> HashChainVerification:
        """Verify SHA-256 hash-chain integrity across all baseline/promotion/rollback entries."""
        return self.ledger.verify()
