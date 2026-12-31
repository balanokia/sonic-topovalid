"""Core data model shared by all topovalid daemons.

Pure python, no swsscommon import, so engines can be unit-tested offline.
"""
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional
import hashlib
import json


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"   # peer did not advertise the TLV
    SKIP = "SKIP"         # intent does not declare this attribute


class PortVerdict(str, Enum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"          # at least one *critical* check FAILed
    WARN = "WARN"                  # only non-critical checks FAILed / UNKNOWN
    NO_NEIGHBOR = "NO_NEIGHBOR"
    INTENT_INVALID = "INTENT_INVALID"
    NOT_IN_INTENT = "NOT_IN_INTENT"


class Mode(str, Enum):
    """Operating mode, the only dial (HLD Appendix D, D.14).  Each mode adds to the one before.
    monitor and advisory are the advisory tier (STATE_DB only); operator-override is the opt-in
    quality-assurance tier (bounded port hold)."""
    MONITOR = "monitor"            # the CLI only: a confirmed mismatch is shown as OBSERVED
    ADVISORY = "advisory"          # + advice text, one syslog ERR line, leased overlay record, events
    OVERRIDE = "operator-override"  # + bounded PORT admin_status hold (needs override_ack)


# Stable check identifiers (also used in YANG enums and STATE_DB).
ENGINE_ADJACENCY = "adjacency"
ENGINE_ATTRIBUTE = "attribute"

CHECKS_ADJACENCY = ("chassis_id", "port_id", "port_desc", "sys_name",
                    "sys_desc", "capabilities", "swap_detect")
CHECKS_ATTRIBUTE = ("pvid", "lag", "max_frame_size", "dcbx_pfc", "dcbx_ets")


@dataclass
class PortIntent:
    """Canonical (compiled) intent for one local port."""
    port: str
    peer_chassis_id: Optional[str] = None
    peer_chassis_id_subtype: Optional[str] = None   # e.g. "mac", "local"
    peer_port_id: Optional[str] = None
    peer_port_id_subtype: Optional[str] = None
    peer_port_desc: Optional[str] = None
    peer_sys_name: Optional[str] = None
    peer_sys_desc_regex: Optional[str] = None
    peer_capabilities: List[str] = field(default_factory=list)
    expected_pvid: Optional[int] = None
    expected_lag: Optional[str] = None              # "PortChannel1" or "none"
    expected_max_frame_size: Optional[int] = None
    pfc_enable: Optional[List[int]] = None          # priorities 0..7
    ets_tc_bandwidth: Optional[Dict[int, int]] = None  # TC -> percent
    dcbx_required: bool = False
    enforce_checks: List[str] = field(default_factory=list)   # FAIL here => MISMATCH
    missing_tlv_policy: str = "unknown"             # unknown | fail

    def canonical(self) -> str:
        d = {k: (v.value if isinstance(v, Enum) else v)
             for k, v in sorted(self.__dict__.items())}
        return json.dumps(d, sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()[:12]


@dataclass
class Neighbor:
    """Decoded LLDP neighbor, built from APPL_DB LLDP_ENTRY_TABLE:<if>."""
    port: str
    chassis_id: Optional[str] = None
    chassis_id_subtype: Optional[str] = None
    port_id: Optional[str] = None
    port_id_subtype: Optional[str] = None
    port_desc: Optional[str] = None
    sys_name: Optional[str] = None
    sys_desc: Optional[str] = None
    cap_supported: List[str] = field(default_factory=list)
    cap_enabled: List[str] = field(default_factory=list)
    pvid: Optional[int] = None
    max_frame_size: Optional[int] = None
    agg_port_id: Optional[int] = None
    time_mark: Optional[str] = None      # = lldpd *age*, rewritten every lldp_syncd cycle
    custom_tlvs: List[dict] = field(default_factory=list)

    def digest(self) -> str:
        """Content digest EXCLUDING time_mark.  lldp_syncd rewrites
        lldp_rem_time_mark (neighbor age) every ~10 s, so it can never be used
        as a snapshot identity."""
        d = {k: v for k, v in sorted(self.__dict__.items()) if k != "time_mark"}
        return hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:12]


@dataclass
class CheckResult:
    check: str
    status: CheckStatus
    expected: Optional[str] = None
    observed: Optional[str] = None
    detail: Optional[str] = None


@dataclass
class EngineResult:
    engine: str
    port: str
    intent_hash: str
    nbr_digest: Optional[str]
    results: List[CheckResult]
    evaluated_at: float = 0.0

    def to_state_fields(self) -> Dict[str, str]:
        f = {"intent_hash": self.intent_hash,
             "nbr_digest": self.nbr_digest or "",
             "evaluated_at": "%.3f" % self.evaluated_at}
        for r in self.results:
            f["chk:" + r.check] = r.status.value
            if r.status in (CheckStatus.FAIL, CheckStatus.UNKNOWN):
                f["exp:" + r.check] = r.expected or ""
                f["obs:" + r.check] = r.observed or ""
                if r.detail:
                    f["det:" + r.check] = r.detail
        return f

    @staticmethod
    def from_state_fields(engine, port, f):
        res = []
        for k, v in f.items():
            if k.startswith("chk:"):
                c = k[4:]
                res.append(CheckResult(c, CheckStatus(v), f.get("exp:" + c),
                                       f.get("obs:" + c), f.get("det:" + c)))
        return EngineResult(engine, port, f.get("intent_hash", ""),
                            f.get("nbr_digest") or None, res,
                            float(f.get("evaluated_at", "0") or 0))
