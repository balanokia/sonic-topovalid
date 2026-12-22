"""Mitigation controller (mitigationd).

The mode is the only dial (HLD Appendix D, D.14).  Each mode adds to the one before:

  monitor            the CLI only.  A confirmed mismatch is OBSERVED: shown, not advertised,
                     no syslog line, no raised event (only the eventd-only
                     mitigation-state); the overlay record is written with advertised=false
                     for 'show topovalid' only.  would_hold says whether operator-override would
                     have held the port (the same eligibility test as a real hold).
  advisory           + the advice text, one syslog ERR line (ALARM_RAISED) and a leased overlay
                     record in STATE_DB (TOPOVALID_MITIGATION|<port>) plus events.  State ADVISED.
                     Nothing outside STATE_DB is written.
  operator-override  + the shutdown cycle (needs override_ack = true).  A confirmed identity
      mismatch on an eligible port also produces a HOLD REQUEST (fields of the same STATE_DB
      record).  A port that may not be held stays ADVISED; the reason is in a hold-refused
      event.  Eligibility: a failed check in hold_checks, not in hold_exclude, not latched, not
      systemic, hold_max_ports not reached; assured adds the LAG and admin_status rules.  This module never
      touches the port: the request is carried out, or refused, by topovalid-assured,
      the only process that writes CONFIG_DB (PORT admin_status), and acknowledged in
      STATE_DB TOPOVALID_OVERRIDE_STATE.  A hold is bounded, backs off, probes with
      fresh LLDP only, and ends in release or escalation (HLD section 7.6).

The overlay is
  * leased   - carries lease_expires; renewed while the condition holds
  * derived  - recomputed from intent + live LLDP; never authoritative
  * volatile - STATE_DB only; after a restart recover() deletes what it finds (a deleted
               record is also assured's signal to release a port it holds)

Rules
  R1  Engines never publish a mitigation; only this module does.
  R2  Hysteresis: N consecutive MISMATCH verdicts over >= T seconds.
  R3  Release: N consecutive non-MISMATCH verdicts.  During a hold or the probe that
      follows, only FRESH neighbor data counts (see is_fresh).
  R4  Mode gate: in monitor a confirmed mismatch is OBSERVED (reported, advertised=false,
      nothing raised); leaving a mode withdraws what that mode produced; leaving
      operator-override releases every hold.
  R5  Systemic guard: when many ports mismatch at once the intent source is the likely
      culprit: no hold is requested and intent_suspect is set.
  R6  Lease: every record expires unless renewed.
  R7  Hold timing uses the monotonic clock; wall clock is for display only.

Clock, store and event sink are injected -> fully unit-testable.
"""
from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, List, Optional, Protocol, Tuple

from .models import Mode, PortIntent, PortVerdict


class Store(Protocol):
    """STATE_DB TOPOVALID_MITIGATION writer - the only write path of this module."""
    def save(self, port: str, fields: Dict[str, str]) -> None: ...
    def delete(self, port: str) -> None: ...


class Events(Protocol):
    def emit(self, name: str, port: str, **params) -> None: ...


# states
IDLE, PENDING, OBSERVED = "IDLE", "PENDING", "OBSERVED"
ADVISED = "ADVISED"
HOLDING, HELD, PROBING, ESCALATED = "HOLDING", "HELD", "PROBING", "ESCALATED"
ACTIVE = (ADVISED,)                              # advisory-tier alarm
LIVE = ACTIVE + (ESCALATED,)                     # alarm states whose port is up and sampled
HOLD_STATES = (HOLDING, HELD, PROBING, ESCALATED)
ADVERTISED = ACTIVE + HOLD_STATES                # consumers may act on these
SHOWN = ADVERTISED + (OBSERVED,)

_CABLING = {"chassis_id", "port_id", "swap_detect"}
DEFAULT_HOLD_CHECKS = ("chassis_id", "port_id", "swap_detect")
FRESH_SLACK = 2.0     # seconds of tolerance in the freshness test


@dataclass
class MitigationConfig:
    mode: Mode = Mode.MONITOR
    confirm_count: int = 3            # consecutive MISMATCH verdicts
    confirm_secs: float = 10.0
    release_count: int = 3            # consecutive non-MISMATCH verdicts to withdraw
    lease_secs: float = 60.0          # overlay record lifetime unless renewed
    systemic_pct: float = 25.0        # share of intent ports that signals a bad intent
    systemic_min_ports: int = 4       # ... but never fewer than this many ports
    # operator-override (quality-assurance tier)
    hold_secs: float = 20.0           # first hold
    hold_backoff: float = 2.0         # multiplier per cycle
    hold_max_secs: float = 300.0      # cap for one hold
    probe_secs: float = 45.0          # window after release in which a fresh neighbor is awaited
    hold_max_cycles: int = 5          # holds per episode before ESCALATED
    hold_max_ports: int = 1           # concurrent holds on this node
    hold_checks: Tuple[str, ...] = DEFAULT_HOLD_CHECKS
    hold_exclude: FrozenSet[str] = frozenset()
    escalation: str = "release"       # release | quarantine
    mode_note: str = ""               # why the effective mode differs from the configured one (syslog only)


def is_systemic(mismatching: int, total: int, pct: float, min_ports: int) -> bool:
    """True when so many ports mismatch together that the intent is suspect."""
    if mismatching < min_ports or total <= 0:
        return False
    return 100.0 * mismatching / total >= pct


def advice_for(failed: List[str]) -> str:
    """Operator-facing advice.  Text only: nothing is applied."""
    if set(failed) & _CABLING:
        return "verify-cabling"
    return "verify-config"


def hold_seconds(cfg: MitigationConfig, cycle: int) -> float:
    """Length of the hold for 1-based `cycle`: hold_secs * backoff^(cycle-1), capped."""
    return min(cfg.hold_secs * (cfg.hold_backoff ** max(cycle - 1, 0)), cfg.hold_max_secs)


@dataclass
class PortMit:
    state: str = IDLE
    bad_count: int = 0
    good_count: int = 0
    first_bad: float = 0.0
    failed: str = ""
    since: float = 0.0
    lease_expires: float = 0.0
    reason: str = ""
    systemic: bool = False
    # hold episode
    episode: str = ""
    cycle: int = 0
    request: str = ""                 # "hold" | "release" | ""
    hold_secs: float = 0.0
    quarantine: bool = False
    released_mono: float = 0.0
    fresh_good: int = 0
    latched: str = ""                 # set after REFUSED / SUPERSEDED: no re-hold until the mismatch clears
    would_hold: bool = False


class MitigationController:
    def __init__(self, cfg: MitigationConfig, store: Store, events: Events,
                 clock: Callable[[], float], mono: Optional[Callable[[], float]] = None):
        self.cfg, self.store, self.ev, self.now = cfg, store, events, clock
        self.mono = mono or clock          # R7: injected monotonic clock
        self.ports: Dict[str, PortMit] = {}
        self.total_ports = 0
        self.suspect = False
        self._seq = 0

    # -- helpers ---------------------------------------------------------
    def _p(self, port) -> PortMit:
        return self.ports.setdefault(port, PortMit())

    def _advertising(self) -> bool:
        return self.cfg.mode in (Mode.ADVISORY, Mode.OVERRIDE)

    def _mismatching(self) -> int:
        return sum(1 for m in self.ports.values() if m.state in SHOWN)

    def _holds_active(self) -> int:
        return sum(1 for m in self.ports.values() if m.state in (HOLDING, HELD))

    def _publish(self, port):
        """Write (or renew) the overlay record.  The ONLY write in this module."""
        m, t = self.ports[port], self.now()
        m.lease_expires = t + self.cfg.lease_secs
        self.store.save(port, {
            "state": m.state,
            "failed_checks": m.failed, "reason": m.reason,
            "advice": advice_for(m.failed.split(",")) if m.state in (OBSERVED, ADVISED) else "",
            "advertised": "true" if m.state in ADVERTISED else "false",   # consumers use only these
            "systemic": "true" if m.systemic else "false",
            "would_hold": "true" if (m.would_hold and m.state == OBSERVED) else "false",
            "request": m.request, "hold_secs": "%d" % m.hold_secs, "hold_cycle": str(m.cycle),
            "episode_id": m.episode, "latched": m.latched,
            "since": "%.0f" % m.since, "lease_expires": "%.0f" % m.lease_expires,
            "bad_count": str(m.bad_count)})

    def _to(self, port, state, reason=""):
        m = self._p(port)
        if m.state != state:
            self.ev.emit("mitigation-state", port, old=m.state, new=state, reason=reason)
        m.state, m.reason = state, reason
        if state in SHOWN or state == PENDING:
            self._publish(port)

    def is_fresh(self, port: str, age_secs: Optional[float]) -> bool:
        """True if an LLDP entry (age = seconds since lldpd last changed it) was learned
        after the port was released from its last hold.  Outside PROBING every entry is
        usable.  A stale entry can outlive a link failure (IEEE 802.1AB-2026 cl. 9.1.5)."""
        m = self.ports.get(port)
        if m is None or m.state != PROBING:
            return True
        if age_secs is None:
            return False
        return age_secs <= (self.mono() - m.released_mono) + FRESH_SLACK

    # -- hold eligibility ------------------------------------------------
    def _hold_block(self, port, m: PortMit, failed: List[str], suspect: bool,
                    dry: bool = False) -> Optional[str]:
        """None if a hold may be requested, else the reason it may not.  `dry` skips the mode
        gate: monitor uses it to say whether operator-override would hold the port (would_hold)."""
        c = self.cfg
        if c.mode != Mode.OVERRIDE and not dry:
            return "mode"
        if port in c.hold_exclude:
            return "excluded"
        if not (set(failed) & set(c.hold_checks)):
            return "attribute-only"
        if m.latched:
            return "latched"
        if suspect:
            return "systemic"
        if self._holds_active() >= c.hold_max_ports:
            return "hold-limit"
        return None

    # -- inputs ----------------------------------------------------------
    def on_verdict(self, port: str, verdict: PortVerdict,
                   intent: Optional[PortIntent], failed: List[str],
                   fresh: bool = True) -> None:
        m, t = self._p(port), self.now()
        if intent is None:                       # removed from intent
            self._withdraw(port, "intent removed")
            return
        if m.state in (HOLDING, HELD):           # port down or going down: LLDP says nothing
            return
        if m.state == PROBING:
            self._probe(port, m, verdict, intent, failed, fresh)
            return
        if verdict == PortVerdict.MISMATCH:
            m.good_count = 0
            if m.state == IDLE:
                m.state, m.bad_count, m.first_bad = PENDING, 1, t
                self._publish(port)
            elif m.state == PENDING:
                m.bad_count += 1
                if (m.bad_count >= self.cfg.confirm_count and
                        t - m.first_bad >= self.cfg.confirm_secs):
                    self._raise(port, intent, failed)
            elif m.state == OBSERVED and self._advertising():
                # operator switched monitor -> advisory / override after confirmation
                self._raise(port, intent, failed)
            elif m.state in LIVE:
                m.failed = ",".join(failed)      # keep the record current
        else:
            m.bad_count = 0
            if m.state == IDLE:                  # nothing to track for a healthy port
                self.ports.pop(port, None)
            elif m.state == PENDING:
                self._withdraw(port, "transient", quiet=True)
            elif m.state in LIVE + (OBSERVED,):
                m.good_count += 1
                if m.good_count >= self.cfg.release_count:
                    self._withdraw(port, "recovered" if verdict == PortVerdict.MATCH
                                   else "evidence withdrawn: %s" % verdict.value)

    def _probe(self, port, m: PortMit, verdict, intent, failed, fresh):
        """PROBING: only neighbor data learned after the release counts."""
        if not fresh:
            return
        if verdict == PortVerdict.MISMATCH:
            m.fresh_good = 0
            m.failed = ",".join(failed)
            if m.cycle >= self.cfg.hold_max_cycles:
                self._escalate(port, m)
                return
            block = self._hold_block(port, m, failed, self.suspect)
            if block is None:
                self._request_hold(port, m, new_episode=False)      # fast re-hold: no confirm wait
            else:
                self._no_hold(port, m, block)
        else:
            m.fresh_good += 1
            if m.fresh_good >= self.cfg.release_count:
                self._withdraw(port, "recovered" if verdict == PortVerdict.MATCH
                               else "evidence withdrawn: %s" % verdict.value)

    def on_ack(self, port: str, state: str, reason: str = "", episode: str = "") -> None:
        """Acknowledgement from topovalid-assured (STATE_DB TOPOVALID_OVERRIDE_STATE)."""
        m, t = self.ports.get(port), self.mono()
        if m is None:
            return
        if episode and m.episode and episode != m.episode:
            return                                # ack of an earlier episode
        if state == "HELD" and m.state == HOLDING:
            self._to(port, HELD, "held %ds, cycle %d of %d" % (m.hold_secs, m.cycle, self.cfg.hold_max_cycles)
                     if not m.quarantine else "quarantined until an operator acts")
            self.ev.emit("hold-started", port, cycle=str(m.cycle), hold_secs="%d" % m.hold_secs,
                         checks=m.failed)
        elif state == "RELEASED":
            if m.state == HELD:
                m.request, m.released_mono, m.fresh_good = "", t, 0
                self._to(port, PROBING, "released (%s), probing for a fresh neighbor" % (reason or "timer"))
                self.ev.emit("hold-released", port, reason=reason or "timer", cycle=str(m.cycle))
            else:                                 # released because we asked (mode left, withdrawn)
                m.request = ""
                if m.state != IDLE:
                    self._publish(port)
        elif state in ("REFUSED", "SUPERSEDED") and m.state in (HOLDING, HELD, PROBING):
            m.request, m.good_count = "", 0
            m.latched = "%s: %s" % (state.lower(), reason) if reason else state.lower()
            self._to(port, ADVISED if self._advertising() else OBSERVED,
                     "hold %s: %s" % (state.lower(), reason))
            self.ev.emit("hold-refused" if state == "REFUSED" else "hold-superseded", port,
                         reason=reason, checks=m.failed)

    def reset(self) -> None:
        """Operator reset (`config topovalid override reset`): clear latches and end every
        escalated, quarantined or latched episode.  A mismatch that persists starts anew."""
        for port, m in list(self.ports.items()):
            if m.latched or m.quarantine or m.state == ESCALATED:
                self._withdraw(port, "operator reset")

    def tick(self) -> None:
        """Periodic: mode gate, probe timeout, lease renewal."""
        t = self.now()
        if self.cfg.mode != Mode.OVERRIDE:
            for port, m in list(self.ports.items()):     # R4: leaving operator-override
                if m.state in HOLD_STATES:
                    self._leave_hold(port, m)
        else:
            for port, m in list(self.ports.items()):     # probe window without a fresh neighbor
                if m.state == PROBING and self.mono() - m.released_mono >= self.cfg.probe_secs:
                    self._withdraw(port, "no-neighbor")
        if not self._advertising():
            # leaving advisory: state returns to OBSERVED, which is visible but not advertised
            for port, m in list(self.ports.items()):
                if m.state in ADVERTISED:
                    self.ev.emit("mitigation-withdrawn", port,
                                 reason="mode changed to %s" % self.cfg.mode.value)
                    m.good_count, m.request = 0, ""
                    self._to(port, OBSERVED, "mode=%s" % self.cfg.mode.value)
            self.suspect = False
        else:
            self.suspect = is_systemic(self._mismatching(), self.total_ports,
                                       self.cfg.systemic_pct, self.cfg.systemic_min_ports)
        for port, m in list(self.ports.items()):         # R6: renew leases while the condition holds
            if m.state != IDLE and t >= m.lease_expires - self.cfg.lease_secs / 2:
                self._publish(port)

    # -- transitions -----------------------------------------------------
    def _raise(self, port, intent: PortIntent, failed: List[str]):
        m, t = self._p(port), self.now()
        why = "mismatch: " + ",".join(failed)
        m.failed, m.since, m.good_count = ",".join(failed), t, 0
        suspect = is_systemic(self._mismatching() + (0 if m.state in SHOWN else 1),
                              self.total_ports, self.cfg.systemic_pct, self.cfg.systemic_min_ports)
        if not self._advertising():
            # monitor: the CLI only.  would_hold is the same eligibility test a real hold uses,
            # so the dry run is exact (D.14.5); no syslog line, no raised event.
            m.would_hold = self._hold_block(port, m, failed, suspect, dry=True) is None
            self._to(port, OBSERVED, why + " (mode=%s)" % self.cfg.mode.value)
            return
        m.would_hold = False
        m.systemic = suspect
        hold = False
        if self.cfg.mode == Mode.OVERRIDE:
            block = self._hold_block(port, m, failed, suspect)
            hold = block is None
            if not hold:
                why += " (not held: %s)" % block
                if block in ("hold-limit", "systemic", "excluded"):
                    self.ev.emit("hold-refused", port, reason=block, checks=m.failed)
        if suspect:
            why += " (systemic: check the intent source)"
        if hold:
            self._request_hold(port, m, new_episode=True)
        else:
            self._to(port, ADVISED, why)
        # the one routine ERR line (ALARM_RAISED) and the advised_actions counter: every confirmed
        # mismatch in advisory and operator-override, once per episode
        self.ev.emit("mitigation-raised", port, mitigation="alarm", checks=m.failed,
                     mode=self.cfg.mode.value, systemic="true" if suspect else "false")
        if hold:
            self.ev.emit("mitigation-raised", port, mitigation="hold", checks=m.failed,
                         mode=self.cfg.mode.value, systemic="false")
        if suspect and not self.suspect:
            self.suspect = True
            self.ev.emit("intent-suspect", port, active=str(self._mismatching()),
                         total=str(self.total_ports))

    def _request_hold(self, port, m: PortMit, new_episode: bool):
        if new_episode:
            self._seq += 1
            m.episode, m.cycle, m.quarantine = "ep-%d" % self._seq, 0, False
        m.cycle += 1
        m.hold_secs = hold_seconds(self.cfg, m.cycle)
        m.request, m.fresh_good = "hold", 0
        self._to(port, HOLDING, "hold %d of %d requested, %ds" % (m.cycle, self.cfg.hold_max_cycles, m.hold_secs))

    def _no_hold(self, port, m: PortMit, block: str):
        """Mid-episode the next hold is not allowed: fall back to a plain alarm."""
        m.request = ""
        self._to(port, ADVISED, "not held: %s" % block)
        self.ev.emit("hold-refused", port, reason=block, checks=m.failed)

    def _escalate(self, port, m: PortMit):
        """hold_max_cycles holds did not clear the mismatch."""
        if self.cfg.escalation == "quarantine" and self._hold_block(port, m, m.failed.split(","), self.suspect) is None:
            m.quarantine = True
            m.cycle += 1
            m.hold_secs = 0.0                    # 0 = until an operator (or a mode change) releases
            m.request = "hold"
            self._to(port, HOLDING, "escalated: quarantine until an operator acts")
        else:
            m.request, m.good_count = "", 0
            self._to(port, ESCALATED, "escalated: %d holds did not clear the mismatch; port left up" % m.cycle)
        self.ev.emit("hold-escalated", port, cycle=str(m.cycle), reason=self.cfg.escalation, checks=m.failed)

    def _leave_hold(self, port, m: PortMit):
        """Mode left operator-override: ask for release, keep the alarm."""
        if m.state in (HOLDING, HELD):
            m.request = "release"
        else:
            m.request = ""
        m.quarantine = False
        self._to(port, ADVISED, "mode left operator-override")

    def _withdraw(self, port, why, quiet=False):
        m = self.ports.get(port)
        if m and m.state in ADVERTISED and not quiet:      # OBSERVED was never announced
            self.ev.emit("mitigation-withdrawn", port, reason=why)
        self.ports.pop(port, None)
        self.store.delete(port)              # a deleted record also tells assured to release

    # -- restart (R6) ----------------------------------------------------
    def recover(self, persisted: Dict[str, Dict[str, str]]) -> int:
        """Called once at start-up.  The overlay is derived state: whatever a previous
        incarnation left behind is deleted, then re-derived from intent + live LLDP.
        Deleting a record whose request was `hold` is also what makes assured
        release that port.  Returns the number of records withdrawn."""
        for port in persisted:
            self.store.delete(port)
        return len(persisted)
