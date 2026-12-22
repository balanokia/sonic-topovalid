"""Telemetry publisher: consolidated STATE_DB view + events.

STATE_DB   TOPOLOGY_VALIDATION_TABLE|<port>   (consumed by CLI, gNMI/OpenConfig xfmr)
STATE_DB   TOPOVALID_DEFECT|<port>|<class>, TOPOVALID_NODE|summary
EVENTS     sonic-events-topovalid             (eventd, YANG-modelled)

v9: the per-port COUNTERS_DB rows (evaluations, verdict_changes, mismatches, defects) are
gone, because the reduced YANG model has no per-interface counters.  The two node action
counters, COUNTERS_DB TOPOVALID_COUNTERS:node, are written by mitigationd at the place
where the action is decided (dbio.NodeCounters), not here.
"""
from typing import Dict, List, Optional, Protocol

import json

from .models import EngineResult, PortIntent, PortVerdict
from .sfve import Defect, NodeSummary, evidence_record


class StateWriter(Protocol):
    def set(self, table: str, key: str, fields: Dict[str, str]) -> None: ...
    def delete(self, table: str, key: str) -> None: ...


def build_validation_entry(port: str, verdict: PortVerdict, failed: List[str],
                           advisory: List[str], intent: Optional[PortIntent],
                           results: Dict[str, EngineResult], mit_state: str,
                           mit_reason: str, mode: str, now: float,
                           last_change: float,
                           override: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    f = {
        "status": verdict.value,
        "failed_checks": ",".join(failed),
        "advisory_issues": ",".join(advisory),
        "intent_hash": intent.digest() if intent else "",
        "mitigation_state": mit_state,
        "mitigation_reason": mit_reason,
        "mode": mode,
        "last_update": "%.0f" % now,
        "last_change": "%.0f" % last_change,
    }
    if override:
        f.update(override)
    for eng, r in results.items():
        for c in r.results:
            f["%s.%s" % (eng, c.check)] = c.status.value
            if c.status.value in ("FAIL", "UNKNOWN"):
                f["%s.%s.exp" % (eng, c.check)] = c.expected or ""
                f["%s.%s.obs" % (eng, c.check)] = c.observed or ""
    return f


def override_fields(ack: Dict[str, str], applied_admin: str,
                    config_admin: str, mit: Dict[str, str]) -> Dict[str, str]:
    """Who owns the port's admin state right now, and the hold's progress (pure).

    admin_status is the APPLIED value (APPL_DB PORT_TABLE), so the row never claims more
    than the system did; admin_status_operator is the value topovalid will restore
    (always "up") while it owns the port, otherwise the configured value.  Ownership is the
    STATE_DB row TOPOVALID_OVERRIDE_STATE in state HOLDING or HELD (HLD Appendix D)."""
    owned = ack.get("state") in ("HOLDING", "HELD")
    return {
        "admin_status": applied_admin or config_admin,
        "admin_status_operator": "up" if owned else (config_admin or applied_admin),
        "admin_status_owner": "topovalid" if owned else "operator",
        "override_state": ack.get("state", ""),
        "override_since": ack.get("since", ""),
        "hold_expires_at": ack.get("expires_at", ""),
        "hold_cycle": mit.get("hold_cycle", "") or ack.get("cycle", ""),
    }


class Telemetry:
    """`heartbeat` (seconds, P0-5): 0 writes on every call, as the unit tests expect.  A positive
    value writes a row only when its content changed, and otherwise refreshes it (so that
    `last_update` still moves) at most once per `heartbeat`.  Consumers read `last_update` as a
    liveness mark, so the interval is part of the contract (HLD 18.3: 30 s)."""
    def __init__(self, writer: StateWriter, events, heartbeat: float = 0.0):
        self.w, self.ev = writer, events
        self.heartbeat = heartbeat
        self._last: Dict[str, str] = {}
        self._last_change: Dict[str, float] = {}
        self._defects: Dict[str, set] = {}
        self._admission: Optional[str] = None
        self._sig: Dict[tuple, tuple] = {}     # (table, key) -> (content signature, time written)

    def _due(self, table: str, key: str, sig, now: float) -> bool:
        """True if the row must be written now; remembers the signature when it is."""
        if self.heartbeat > 0:
            old = self._sig.get((table, key))
            if old is not None and old[0] == sig and now - old[1] < self.heartbeat:
                return False
            self._sig[(table, key)] = (sig, now)
        return True

    def _forget(self, table: str, key: str):
        self._sig.pop((table, key), None)

    def publish(self, port, verdict, failed, advisory, intent, results,
                mit_state, mit_reason, mode, now, override=None):
        if self._last.get(port) != verdict.value:
            self._last_change[port] = now
            if verdict == PortVerdict.MISMATCH:
                self.ev.emit("topology-mismatch", port, checks=",".join(failed))
            elif verdict == PortVerdict.MATCH and self._last.get(port) == "MISMATCH":
                self.ev.emit("topology-recovered", port)
            self._last[port] = verdict.value
        entry = build_validation_entry(
            port, verdict, failed, advisory, intent, results, mit_state,
            mit_reason, mode, now, self._last_change.get(port, now), override)
        sig = tuple(sorted((k, v) for k, v in entry.items() if k != "last_update"))
        if self._due("TOPOLOGY_VALIDATION_TABLE", port, sig, now):
            self.w.set("TOPOLOGY_VALIDATION_TABLE", port, entry)

    # -- SFVE (v3) -------------------------------------------------------
    def publish_defects(self, node: str, port: str, defects: List[Defect],
                        verdict: PortVerdict, intent_hash: str,
                        mit_state: str, now: float) -> List[dict]:
        """STATE_DB TOPOVALID_DEFECT|<port>|<class>  (+ evidence JSON blob).
        Events fire once per (port, class) appearance, not per evaluation."""
        old = self._defects.get(port, set())
        cur, recs = set(), []
        for d in defects:
            rec = evidence_record(node, d, verdict, intent_hash, mit_state, now)
            recs.append(rec)
            cur.add(d.cls)
            key = "%s|%s" % (port, d.cls)
            # the evidence id and blob carry the timestamp, so the signature leaves both out
            sig = json.dumps({k: v for k, v in rec.items() if k not in ("ts", "id")},
                             sort_keys=True, separators=(",", ":"))
            if self._due("TOPOVALID_DEFECT", key, sig, now):
                self.w.set("TOPOVALID_DEFECT", key, {
                    "name": d.name, "severity": d.severity,
                    "confidence": "%.2f" % d.confidence,
                    "needs_corroboration": "true" if d.needs_corroboration else "false",
                    "evidence_id": rec["id"], "rule_ref": d.rule_ref,
                    "evidence": json.dumps(rec, sort_keys=True, separators=(",", ":")),
                    "last_update": "%.0f" % now})
            if d.cls not in old:
                self.ev.emit("defect-detected", port, defect_class=d.cls,
                             confidence="%.2f" % d.confidence,
                             evidence_id=rec["id"], checks=d.rule_ref)
        for gone in old - cur:
            self.w.delete("TOPOVALID_DEFECT", "%s|%s" % (port, gone))
            self._forget("TOPOVALID_DEFECT", "%s|%s" % (port, gone))
        self._defects[port] = cur
        return recs

    def publish_node(self, summary: NodeSummary, now: float,
                     extra: Optional[Dict[str, str]] = None):
        """STATE_DB TOPOVALID_NODE|summary.  `extra` adds informational fields (intent
        provenance, number of waived ports); it never changes the admission verdict."""
        f = summary.to_fields()
        f.update(extra or {})
        f["last_update"] = "%.0f" % now
        if self._admission is not None and self._admission != summary.admission:
            self.ev.emit("node-admission-changed", "", admission=summary.admission,
                         score="%.1f" % summary.score)
        self._admission = summary.admission
        sig = tuple(sorted((k, v) for k, v in f.items() if k != "last_update"))
        if self._due("TOPOVALID_NODE", "summary", sig, now):
            self.w.set("TOPOVALID_NODE", "summary", f)

    def drop(self, port):
        self._last.pop(port, None)
        for c in self._defects.pop(port, set()):
            self.w.delete("TOPOVALID_DEFECT", "%s|%s" % (port, c))
            self._forget("TOPOVALID_DEFECT", "%s|%s" % (port, c))
        self.w.delete("TOPOLOGY_VALIDATION_TABLE", port)
        self._forget("TOPOLOGY_VALIDATION_TABLE", port)
