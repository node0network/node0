"""Local trust-log query model (spec 3.3).

Spec 3.3 explicitly forbids collapsing incompatible verifier classes
into a single score. This module enforces that by requiring
`verifier_kind` as a mandatory filter on every query -- there is no
method here that returns an aggregate across kinds.
"""
from __future__ import annotations

from collections import defaultdict
from statistics import median
from typing import Optional


class TrustLog:
    def __init__(self) -> None:
        self._receipts: list[dict] = []

    def append(self, receipt: dict) -> None:
        self._receipts.append(receipt)

    def outcomes(
        self,
        provider_issuer_key: str,
        task_type: str,
        verifier_kind: str,
        window_seconds: Optional[float] = None,
        now: Optional[float] = None,
    ) -> dict:
        """Spec 3.3 "good query shape":
        outcomes(provider_issuer_key, task_type, verifier_kind, window)
        -> { total, pass, fail, inconclusive, effect_violations, p50_latency_ms }
        """
        import time as _time

        now = _time.time() if now is None else now
        counts = defaultdict(int)
        latencies: list[int] = []
        effect_violations = 0
        for r in self._receipts:
            if r["provider_issuer_key"] != provider_issuer_key:
                continue
            if r["task_type"] != task_type:
                continue
            if r["verifier"]["verifier_kind"] != verifier_kind:
                continue
            if window_seconds is not None:
                from session_key import parse_rfc3339  # local import, avoid cycle at module load
                if now - parse_rfc3339(r["started_at"]) > window_seconds:
                    continue
            counts[r["verifier"]["verdict"]] += 1
            latencies.append(r["latency_ms"])
            if r["effect_violation"]:
                effect_violations += 1

        total = sum(counts.values())
        return {
            "total": total,
            "pass": counts["pass"],
            "fail": counts["fail"],
            "inconclusive": counts["inconclusive"],
            "effect_violations": effect_violations,
            "p50_latency_ms": median(latencies) if latencies else None,
        }
