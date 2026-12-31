"""Validation engine plug-in contract.

An engine is a pure function  (intent, neighbor, context) -> [CheckResult].
All DB I/O is done by the engine runner (daemons.py) so engines are
deterministic and unit-testable.  Adding a third engine = one new subclass
+ one entry in ENGINES + one supervisord program; no other component changes.
"""
from abc import ABC, abstractmethod
from typing import Dict, List, Optional

from ..models import (CheckResult, CheckStatus, Neighbor, PortIntent)


class EngineContext:
    """Read-only environment an engine may consult."""
    def __init__(self, all_intents: Optional[Dict[str, PortIntent]] = None,
                 local_lag_of: Optional[Dict[str, str]] = None,
                 local_pfc: Optional[Dict[str, List[int]]] = None):
        self.all_intents = all_intents or {}
        self.local_lag_of = local_lag_of or {}   # port -> PortChannel name
        self.local_pfc = local_pfc or {}         # port -> pfc_enable list


class ValidationEngine(ABC):
    name = "base"
    checks = ()

    @abstractmethod
    def evaluate(self, intent: PortIntent, nbr: Neighbor,
                 ctx: EngineContext) -> List[CheckResult]:
        ...

    # helpers ---------------------------------------------------------
    @staticmethod
    def missing(intent: PortIntent, check: str, expected: str) -> CheckResult:
        st = (CheckStatus.FAIL if intent.missing_tlv_policy == "fail"
              else CheckStatus.UNKNOWN)
        return CheckResult(check, st, expected, None, "peer did not advertise TLV")

    @staticmethod
    def cmp(check: str, expected, observed, ok: bool, detail=None) -> CheckResult:
        return CheckResult(check, CheckStatus.PASS if ok else CheckStatus.FAIL,
                           None if expected is None else str(expected),
                           None if observed is None else str(observed), detail)
