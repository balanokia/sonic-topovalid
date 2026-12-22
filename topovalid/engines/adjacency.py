"""Engine 1 - Adjacency / Identity engine  (cabling truth).

Answers: "is the device on the other end of this cable the one the design says?"
Mandatory TLVs  : Chassis ID (1), Port ID (2)
Optional TLVs   : Port Description (4), System Name (5),
                  System Description (6), System Capabilities (7)
Graph check     : swap_detect - observed (chassis,port) equals the *intent*
                  of a different local port  => two cables swapped.
"""
import re
from typing import List

from ..models import CheckResult, CheckStatus, ENGINE_ADJACENCY, Neighbor, PortIntent
from ..stdref import ids_equal, subtype_name
from .base import EngineContext, ValidationEngine


def _eq(a, b) -> bool:
    """Free-text comparison (Port Description, System Name): exact after
    trimming.  v2 folded case; IEEE 802.1AB-2026 cl. 8.5.5/8.5.6 define these
    as strings, so case is significant unless the intent author opts in via a
    regex (sys_desc) - see HLD v3 section 9."""
    return (a or "").strip() == (b or "").strip()


def _sub(kind, v):
    try:
        return subtype_name(kind, v) or "any"
    except ValueError:
        return str(v)


def _same_peer(intent: PortIntent, nbr: Neighbor) -> bool:
    return (ids_equal("chassis", intent.peer_chassis_id,
                      intent.peer_chassis_id_subtype,
                      nbr.chassis_id, nbr.chassis_id_subtype) and
            ids_equal("port", intent.peer_port_id, intent.peer_port_id_subtype,
                      nbr.port_id, nbr.port_id_subtype))


class AdjacencyEngine(ValidationEngine):
    name = ENGINE_ADJACENCY
    checks = ("chassis_id", "port_id", "port_desc", "sys_name",
              "sys_desc", "capabilities", "swap_detect")

    def evaluate(self, intent: PortIntent, nbr: Neighbor,
                 ctx: EngineContext) -> List[CheckResult]:
        out: List[CheckResult] = []

        # Chassis ID (TLV 1) - optionally subtype-qualified
        if intent.peer_chassis_id:
            ok = ids_equal("chassis", intent.peer_chassis_id,
                           intent.peer_chassis_id_subtype,
                           nbr.chassis_id, nbr.chassis_id_subtype)
            det = None
            if not ok:
                det = "subtype %s vs %s" % (
                    _sub("chassis", intent.peer_chassis_id_subtype),
                    _sub("chassis", nbr.chassis_id_subtype))
            out.append(self.cmp("chassis_id", intent.peer_chassis_id,
                                nbr.chassis_id, ok, det))
        else:
            out.append(CheckResult("chassis_id", CheckStatus.SKIP))

        # Port ID (TLV 2)
        if intent.peer_port_id:
            ok = ids_equal("port", intent.peer_port_id,
                           intent.peer_port_id_subtype,
                           nbr.port_id, nbr.port_id_subtype)
            det = None
            if not ok:
                det = "subtype %s vs %s" % (
                    _sub("port", intent.peer_port_id_subtype),
                    _sub("port", nbr.port_id_subtype))
            out.append(self.cmp("port_id", intent.peer_port_id, nbr.port_id,
                                ok, det))
        else:
            out.append(CheckResult("port_id", CheckStatus.SKIP))

        # Port Description (TLV 4)
        if intent.peer_port_desc:
            if nbr.port_desc is None:
                out.append(self.missing(intent, "port_desc", intent.peer_port_desc))
            else:
                out.append(self.cmp("port_desc", intent.peer_port_desc,
                                    nbr.port_desc,
                                    _eq(nbr.port_desc, intent.peer_port_desc)))
        else:
            out.append(CheckResult("port_desc", CheckStatus.SKIP))

        # System Name (TLV 5)
        if intent.peer_sys_name:
            if nbr.sys_name is None:
                out.append(self.missing(intent, "sys_name", intent.peer_sys_name))
            else:
                out.append(self.cmp("sys_name", intent.peer_sys_name, nbr.sys_name,
                                    _eq(nbr.sys_name, intent.peer_sys_name)))
        else:
            out.append(CheckResult("sys_name", CheckStatus.SKIP))

        # System Description (TLV 6) - regex
        if intent.peer_sys_desc_regex:
            if nbr.sys_desc is None:
                out.append(self.missing(intent, "sys_desc", intent.peer_sys_desc_regex))
            else:
                ok = re.search(intent.peer_sys_desc_regex, nbr.sys_desc) is not None
                out.append(self.cmp("sys_desc", intent.peer_sys_desc_regex,
                                    nbr.sys_desc[:80], ok))
        else:
            out.append(CheckResult("sys_desc", CheckStatus.SKIP))

        # System Capabilities (TLV 7) - required subset of *enabled*
        if intent.peer_capabilities:
            if not nbr.cap_supported and not nbr.cap_enabled:
                out.append(self.missing(intent, "capabilities",
                                        ",".join(intent.peer_capabilities)))
            else:
                missing = [c for c in intent.peer_capabilities
                           if c not in nbr.cap_enabled]
                out.append(self.cmp("capabilities",
                                    ",".join(intent.peer_capabilities),
                                    ",".join(nbr.cap_enabled), not missing,
                                    ("not enabled: " + ",".join(missing)) if missing else None))
        else:
            out.append(CheckResult("capabilities", CheckStatus.SKIP))

        # Graph-level: swapped cables
        out.append(self._swap(intent, nbr, ctx))
        return out

    def _swap(self, intent: PortIntent, nbr: Neighbor,
              ctx: EngineContext) -> CheckResult:
        if not (intent.peer_chassis_id and intent.peer_port_id):
            return CheckResult("swap_detect", CheckStatus.SKIP)
        mine_ok = _same_peer(intent, nbr)
        if mine_ok:
            return CheckResult("swap_detect", CheckStatus.PASS)
        for other, oi in ctx.all_intents.items():
            if other == intent.port:
                continue
            if oi.peer_chassis_id and oi.peer_port_id and _same_peer(oi, nbr):
                return CheckResult(
                    "swap_detect", CheckStatus.FAIL,
                    "%s/%s" % (intent.peer_chassis_id, intent.peer_port_id),
                    "%s/%s" % (nbr.chassis_id, nbr.port_id),
                    "cable swapped with %s" % other)
        return CheckResult("swap_detect", CheckStatus.PASS,
                           detail="mismatch is not a swap")
