"""SONiC Fabric Validation Engine (SFVE) integration: on-box evidence producer.

topovalid is the *on-box, per-DUT* source of topology evidence.  The fabric
level (graph build, cross-device correlation, admission across a rack/pod,
agentic triage) lives off-box in SFVE.  This module only shapes topovalid's
local truth into the vocabulary of the OCP SFVE white paper:

  * defect taxonomy        A1 Miswire ... A7 Service Degradation   (WP section 8)
  * DUT-level output       "LLDP consistency across all enabled interfaces" is a
                           DUT-level check in WP section 4.2; the per-device roll-up
                           below is that category's sub-score for DUTReadinessScore.
                           (class/table names say "node" = this switch.)
  * node-level inputs      the WP node-level score (4.1: neighbors by role, role
                           adjacency matrix) needs FABRIC context and is composed
                           off-box; the `admission` field here is a LOCAL
                           recommendation that SFVE may use as one input.
  * explainable evidence   evidence / rule ref / confidence / blast radius /
                           rollback / approval                      (WP sections 6, 9, 10)

What is on-box detectable (HLD section 7.7):
  A1  yes   - swap_detect / chassis_id / port_id FAIL
  A2  part  - local port has no neighbor (a *candidate*; absence of a node in
              the graph is decided off-box)
  A3  yes   - a neighbor on a port that intent does not declare, or whose
              chassis is not the peer of ANY intent port
  A4  part  - LLDP asymmetry needs BOTH ends; on-box we export the local half
              (carrier up + no LLDP rx)
  A5  part  - sys_desc/capabilities FAIL (role fingerprint); the role-adjacency
              matrix is an off-box policy
  A6  hint  - peer port-id *shape* differs (e.g. 'Ethernet3' vs 'Ethernet3/1');
              the lane map itself is not carried by LLDP
  A7  self  - topovalid's own health; control-plane health is off-box

The scoring formula and thresholds are a PROPOSAL (configurable); the white
paper names the outputs but does not fix a formula.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

from .models import (CheckStatus, EngineResult, Neighbor, PortIntent,
                     PortVerdict)
from .mitigation import is_systemic
from .stdref import ids_equal

DEFECT_NAMES = {
    "A1": "Miswire", "A2": "Missing Node", "A3": "Rogue Node",
    "A4": "One-Way Link", "A5": "Role Drift", "A6": "Breakout Drift",
    "A7": "Service Degradation",
}


@dataclass
class Defect:
    cls: str                     # "A1".."A7"
    name: str
    severity: str                # critical | major | minor | info
    confidence: float            # 0..1, heuristic, see classify()
    port: str
    rule_ref: str                # which topovalid rule + which clause justifies it
    evidence: Dict[str, str] = field(default_factory=dict)
    needs_corroboration: bool = False
    note: str = ""


def _failed(results: Dict[str, EngineResult], check: str) -> Optional[object]:
    for r in results.values():
        for c in r.results:
            if c.check == check and c.status == CheckStatus.FAIL:
                return c
    return None


_PORT_SHAPE = re.compile(r"^(?P<base>[A-Za-z]+)(?P<a>\d+)(?:/(?P<b>\d+))?$")


def _breakout_shape_differs(expected: Optional[str], observed: Optional[str]) -> bool:
    e = _PORT_SHAPE.match(expected or "")
    o = _PORT_SHAPE.match(observed or "")
    if not (e and o) or e["base"] != o["base"]:
        return False
    # same front-panel number, but one side names a sub-lane and the other does not
    return e["a"] == o["a"] and ((e["b"] is None) != (o["b"] is None))


def _is_known_peer(nbr: Neighbor, intents: Dict[str, PortIntent]) -> bool:
    """True if the observed chassis is the declared peer of ANY intent port."""
    return any(ids_equal("chassis", i.peer_chassis_id, i.peer_chassis_id_subtype,
                         nbr.chassis_id, nbr.chassis_id_subtype)
               for i in intents.values() if i.peer_chassis_id)


def diagnose_silence(link_up: Optional[bool], rx_frames_delta: Optional[int],
                     rx_discarded_delta: Optional[int]) -> Optional[str]:
    """Why is there no neighbor entry?  Uses lldpd receive counters that
    lldp_syncd publishes at COUNTERS_DB LLDP_STATISTICS|<port> (frame_in,
    frame_discard), which mirror the 802.1AB-2026 rx statistics (cl. 9.2.7,
    YANG rx-statistics).  Deltas are over the observation interval.

      link-down        carrier is down: nothing can be received
      peer-silent      carrier up, no LLDPDU at all arrived
      frames-discarded LLDPDUs arrive but fail validation (cl. 9.2.8.7.1)
      frames-no-entry  LLDPDUs arrive and are valid, yet no entry exists
                       (shutdown LLDPDU, TTL 0, cl. 9.1.2.4 d; or table full, cl. 9.1.3)
      None             counters unavailable
    """
    if link_up is False:
        return "link-down"
    if link_up is None or rx_frames_delta is None:
        return None
    if rx_frames_delta <= 0:
        return "peer-silent"
    if rx_discarded_delta and rx_discarded_delta > 0:
        return "frames-discarded"
    return "frames-no-entry"


def classify(port: str, verdict: PortVerdict, intent: Optional[PortIntent],
             nbr: Optional[Neighbor], results: Dict[str, EngineResult],
             all_intents: Dict[str, PortIntent],
             link_up: Optional[bool], silence: Optional[str] = None) -> List[Defect]:
    out: List[Defect] = []
    ev = {"port": port}
    if nbr:
        ev.update(nbr_chassis=nbr.chassis_id or "", nbr_port=nbr.port_id or "",
                  nbr_digest=nbr.digest())

    if verdict == PortVerdict.NOT_IN_INTENT and nbr is not None:
        out.append(Defect("A3", DEFECT_NAMES["A3"], "major", 0.6, port,
                          "topovalid/verdict:NOT_IN_INTENT", ev,
                          note="neighbor seen on a port the design does not declare"))
        return out

    if verdict == PortVerdict.NO_NEIGHBOR:
        # A4 needs "carrier up and nothing received".  Counters (silence) make
        # that precise; without them keep the v3.0 behaviour at lower confidence.
        if link_up and silence in (None, "peer-silent"):
            out.append(Defect("A4", DEFECT_NAMES["A4"], "major",
                              0.35 if silence is None else 0.55, port,
                              "topovalid/verdict:NO_NEIGHBOR+carrier-up",
                              dict(ev, carrier="up", silence=silence or "unknown"),
                              needs_corroboration=True,
                              note="carrier up but no LLDP received: peer LLDP off/filtered, "
                                   "or one-way link. Needs the peer's view (off-box)."))
        note = "planned peer not observed on this port"
        if silence == "frames-discarded":
            note += "; LLDPDUs ARE arriving but fail validation (cl. 9.2.8.7.1) - not a silent peer"
        elif silence == "frames-no-entry":
            note += "; valid LLDPDUs arrive but no entry exists (shutdown LLDPDU or full table)"
        out.append(Defect("A2", DEFECT_NAMES["A2"], "major",
                          0.3 if link_up else 0.5, port,
                          "topovalid/verdict:NO_NEIGHBOR",
                          dict(ev, carrier={True: "up", False: "down", None: "unknown"}[link_up],
                               silence=silence or "unknown"),
                          needs_corroboration=True, note=note))
        return out

    if verdict not in (PortVerdict.MISMATCH, PortVerdict.WARN) or intent is None or nbr is None:
        return out

    swap = _failed(results, "swap_detect")
    cid = _failed(results, "chassis_id")
    pid = _failed(results, "port_id")
    if swap:
        out.append(Defect("A1", DEFECT_NAMES["A1"], "critical", 0.95, port,
                          "topovalid/adjacency/swap_detect",
                          dict(ev, expected=swap.expected or "", observed=swap.observed or "",
                               detail=swap.detail or "")))
    elif cid:
        if _is_known_peer(nbr, all_intents):
            out.append(Defect("A1", DEFECT_NAMES["A1"], "critical", 0.8, port,
                              "topovalid/adjacency/chassis_id",
                              dict(ev, expected=cid.expected or "", observed=cid.observed or ""),
                              note="a different *known* device is on this port"))
        else:
            out.append(Defect("A3", DEFECT_NAMES["A3"], "critical", 0.7, port,
                              "topovalid/adjacency/chassis_id",
                              dict(ev, expected=cid.expected or "", observed=cid.observed or ""),
                              note="chassis is not the peer of any intent port"))
    elif pid:
        sev, conf, cls = "major", 0.75, "A1"
        out.append(Defect(cls, DEFECT_NAMES[cls], sev, conf, port,
                          "topovalid/adjacency/port_id",
                          dict(ev, expected=pid.expected or "", observed=pid.observed or ""),
                          note="right device, wrong port"))
        if _breakout_shape_differs(pid.expected, pid.observed):
            out.append(Defect("A6", DEFECT_NAMES["A6"], "minor", 0.4, port,
                              "topovalid/adjacency/port_id:shape",
                              dict(ev, expected=pid.expected or "", observed=pid.observed or ""),
                              needs_corroboration=True,
                              note="port naming differs only by sub-lane suffix; "
                                   "compare with CONFIG_DB PORT lanes/breakout off-box"))
    for chk in ("sys_desc", "capabilities", "sys_name"):
        c = _failed(results, chk)
        if c:
            out.append(Defect("A5", DEFECT_NAMES["A5"], "minor", 0.5, port,
                              "topovalid/adjacency/" + chk,
                              dict(ev, expected=c.expected or "", observed=c.observed or ""),
                              needs_corroboration=True,
                              note="role fingerprint of the peer differs from intent"))
            break
    return out


# ---------------------------------------------------------------- scoring
@dataclass
class ScoreConfig:
    penalty: Dict[str, float] = field(default_factory=lambda: {
        "MATCH": 0.0, "WARN": 0.25, "MISMATCH": 1.0, "NO_NEIGHBOR": 0.5,
        "INTENT_INVALID": 0.5, "NOT_IN_INTENT": 0.0})
    pass_min: float = 98.0       # score >= pass_min and no MISMATCH  -> pass
    fail_below: float = 80.0     # score <  fail_below                 -> fail
    # between the two, or any MISMATCH                               -> quarantine


@dataclass
class NodeSummary:
    score: float
    admission: str               # pass | quarantine | fail
    ports: int
    counts: Dict[str, int]
    rogue_ports: int = 0
    intent_suspect: bool = False  # many ports mismatch together: suspect the intent source

    def to_fields(self) -> Dict[str, str]:
        f = {"topology_score": "%.1f" % self.score, "admission": self.admission,
             "ports": str(self.ports), "rogue_ports": str(self.rogue_ports),
             "intent_suspect": "true" if self.intent_suspect else "false"}
        # every verdict value is written, zero included: a Redis hash keeps the fields that a
        # later write does not name, so an absent value would stay at its last number (Q19)
        counts = {v.value: 0 for v in PortVerdict if v != PortVerdict.NOT_IN_INTENT}
        counts.update(self.counts)
        for k, v in sorted(counts.items()):
            f["n_" + k.lower()] = str(v)
        return f


def node_summary(verdicts: Dict[str, PortVerdict], rogue_ports: int = 0,
                 weights: Optional[Dict[str, float]] = None,
                 cfg: Optional[ScoreConfig] = None,
                 systemic_pct: float = 25.0, systemic_min_ports: int = 4) -> NodeSummary:
    """Topology sub-score for this DUT (0..100).  SFVE composes it with its own
    non-topology categories into NodeConformanceScore / DUTReadinessScore."""
    cfg = cfg or ScoreConfig()
    weights = weights or {}
    counts: Dict[str, int] = {}
    tot_w = pen = 0.0
    for p, v in verdicts.items():
        if v == PortVerdict.NOT_IN_INTENT:
            continue                        # not part of the design: not scored
        w = weights.get(p, 1.0)
        tot_w += w
        pen += w * cfg.penalty.get(v.value, 1.0)
        counts[v.value] = counts.get(v.value, 0) + 1
    # a rogue neighbor on an undeclared port is a violation even though the
    # port is outside intent
    if rogue_ports:
        tot_w += rogue_ports
        pen += rogue_ports * 1.0
    score = 100.0 if tot_w == 0 else round(100.0 * (1.0 - pen / tot_w), 1)
    hard = counts.get("MISMATCH", 0) > 0 or rogue_ports > 0
    if score < cfg.fail_below:
        adm = "fail"
    elif score >= cfg.pass_min and not hard:
        adm = "pass"
    else:
        adm = "quarantine"
    suspect = is_systemic(counts.get("MISMATCH", 0), sum(counts.values()),
                          systemic_pct, systemic_min_ports)
    return NodeSummary(score, adm, sum(counts.values()), counts, rogue_ports, suspect)


# ---------------------------------------------------------------- evidence
# Clause references (IEEE Std 802.1AB-2026) that justify each rule.
STANDARD_REF = {
    "swap_detect": "8.5.2, 8.5.3 (MSAP = chassis ID + port ID)",
    "chassis_id": "8.5.2, Table 8-2",
    "port_id": "8.5.3, Table 8-3",
    "sys_name": "8.5.6", "sys_desc": "8.5.7", "capabilities": "8.5.8, Table 8-4",
    "port_desc": "8.5.5",
    "verdict:NO_NEIGHBOR": "9.1.4 (rxInfoTTL ageing), 9.1.5 (port failure), 6.2 (no receipt confirmation)",
    "verdict:NO_NEIGHBOR+carrier-up": "6.2, 9.1.4, 9.2.8.7.1 (invalid frames are discarded), 9.2.7 (rx statistics)",
    "verdict:NOT_IN_INTENT": "9.1.2.4 (remote systems repository)",
}


def standard_ref(rule_ref: str) -> str:
    key = rule_ref.split("/", 2)[-1].split(":shape")[0]
    return STANDARD_REF.get(key, "")


def evidence_record(node: str, d: Defect, verdict: PortVerdict, intent_hash: str,
                    mitigation_state: str, ts: float
                    ) -> Dict[str, object]:
    """Explainable, content-addressed evidence record (WP: evidence, rule
    reference, confidence, blast radius, rollback, human approval).

    monitor / advisory: topovalid changes no device configuration, so blast radius
    is zero and there is nothing to roll back.  Any remediation is a config change
    made by the operator or the fabric controller through change control, which is
    where approval lives.
    operator-override, state HOLDING / HELD: one PORT admin_status is temporarily
    down, so the record says so and names the way back.  The operator consented to
    this per node (override_ack), which is the approval; the port limits are hold_exclude and
    hold_max_ports.
    `signature` is deliberately None: signing keys/attestation are an SFVE
    collector concern (WP section 10) and are NOT implemented here.
    """
    holding = mitigation_state in ("HOLDING", "HELD")
    kind = ("hold" if holding else
            "advise" if mitigation_state in ("ADVISED", "PROBING", "ESCALATED") else
            "observe" if mitigation_state == "OBSERVED" else "none")
    rec = {
        "schema": "topovalid.evidence/2",
        "node": node, "port": d.port, "ts": int(ts),
        "defect": {"class": d.cls, "name": d.name, "severity": d.severity},
        "verdict": verdict.value,
        "confidence": d.confidence,
        "needs_corroboration": d.needs_corroboration,
        "evidence": d.evidence,
        "source": {"intent_hash": intent_hash,
                   "appl_db": "LLDP_ENTRY_TABLE:%s" % d.port},
        "rule_ref": d.rule_ref,
        "standard_ref": standard_ref(d.rule_ref),
        "blast_radius": {"config_changes": 1 if holding else 0, "ports_affected": 1 if holding else 0,
                         "bgp_sessions": 0},
        "action": {"state": mitigation_state, "kind": kind},
        "rollback": ("automatic: admin_status is restored when the hold ends; or "
                     "'config topovalid override release <port>'" if holding else
                     "none required: STATE_DB overlay only; the lease expires and a restart withdraws it"),
        "approval": ({"required": False, "scope": "operator-override",
                      "basis": "operator acknowledged operator-override (override_ack); the port is not in hold_exclude"}
                     if holding else
                     {"required": True, "scope": "remediation",
                      "basis": "remediation is a config change owned by the operator or fabric controller"}),
        "note": d.note,
        "signature": None,
    }
    body = json.dumps({k: v for k, v in rec.items() if k != "signature"},
                      sort_keys=True, separators=(",", ":"))
    rec["id"] = "tv-" + hashlib.sha256(body.encode()).hexdigest()[:16]
    return rec
