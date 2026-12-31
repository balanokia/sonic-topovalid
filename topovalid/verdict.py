"""Deterministic verdict aggregation, shared by mitigationd and telemetryd."""
from typing import Dict, List, Optional, Tuple

from .models import (CheckStatus, EngineResult, PortIntent, PortVerdict,
                     ENGINE_ADJACENCY, ENGINE_ATTRIBUTE)

# Default checks that may produce MISMATCH when intent.enforce_checks is
# empty: cabling identity only.  Everything else yields WARN unless the intent
# author opts in explicitly.
DEFAULT_CRITICAL = ("chassis_id", "port_id", "swap_detect")

REQUIRED_ENGINES = (ENGINE_ADJACENCY, ENGINE_ATTRIBUTE)


def consistent(results: Dict[str, EngineResult], intent: PortIntent,
               nbr_digest: Optional[str]) -> bool:
    """Both engines must have evaluated the *same* intent and neighbor
    snapshot before a verdict is acted upon (prevents mixing stale results)."""
    h = intent.digest()
    for e in REQUIRED_ENGINES:
        r = results.get(e)
        if r is None or r.intent_hash != h:
            return False
        if (r.nbr_digest or None) != (nbr_digest or None):
            return False
    return True


def aggregate(intent: Optional[PortIntent], intent_error: Optional[str],
              have_neighbor: bool, results: Dict[str, EngineResult]
              ) -> Tuple[PortVerdict, List[str], List[str]]:
    """Return (verdict, failed_enforce_checks, non_critical_issues)."""
    if intent_error:
        return PortVerdict.INTENT_INVALID, [], []
    if intent is None:
        return PortVerdict.NOT_IN_INTENT, [], []
    if not have_neighbor:
        return PortVerdict.NO_NEIGHBOR, [], []
    critical = set(intent.enforce_checks or DEFAULT_CRITICAL)
    hard, soft = [], []
    for eng in REQUIRED_ENGINES:
        r = results.get(eng)
        if not r:
            continue
        for c in r.results:
            if c.status == CheckStatus.FAIL:
                (hard if c.check in critical else soft).append(c.check)
            elif c.status == CheckStatus.UNKNOWN:
                soft.append(c.check + "?")
    if hard:
        return PortVerdict.MISMATCH, hard, soft
    if soft:
        return PortVerdict.WARN, [], soft
    return PortVerdict.MATCH, [], []
