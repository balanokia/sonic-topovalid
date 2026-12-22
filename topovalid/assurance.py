"""Assurance logic (topovalid-assured): carries out a hold request, or refuses it.

Pure python: every effect goes through an injected port, so the rules E1..E8 of HLD
section 7.6.5 are unit-testable without Redis.

  view     reads CONFIG_DB (mode, acknowledgement, whether the port has an explicit intent,
           PORT admin_status, PortChannel membership)              -> read-only
  writer   the CLOSED write vocabulary (confwriter.ConfigWriter)    -> CONFIG_DB
             set_admin(port, "up"|"down")                  (one field of one table)
  acks     STATE_DB TOPOVALID_OVERRIDE_STATE: the acknowledgement AND the only hold
           record.  A row in state HOLDING or HELD means "topovalid owns this port's
           admin_status down".  The row is volatile (lost at a reboot); there is no
           CONFIG_DB ownership table (HLD Appendix D, D.13).
  applied  APPL_DB PORT_TABLE admin_status (what portmgrd applied)

Rules
  E1  writes only PORT admin_status (enforced by the writer).
  E2  writes CONFIG_DB only through that writer; no APPL_DB / ASIC_DB, no commands.
  E3  re-reads mode, override_ack, whether the port has an explicit intent (not waived, not
      derived from DEVICE_NEIGHBOR), its admin_status and every cap from CONFIG_DB at the
      time of the write; the request alone is never enough.
  E4  acts only if the operator's admin_status is "up"; the restore value is always "up".
  E5  order: row HOLDING, then admin down; the row becomes HELD after the APPL_DB
      confirmation.  Release: admin up, wait for APPL_DB, then the final row.  A port
      that topovalid took down always has a HOLDING/HELD row that explains it.
  E6  the monotonic hold timer starts only after APPL_DB confirms the port is down.
  E7  on SIGTERM, mode change or feature disable: restore every owned port, then exit.
  E8  on start: recover() READS the rows first, restores `up` for every HOLDING/HELD row,
      logs ASSURED_RECOVERED, and only then clears the rows; before it accepts a request.

Operator dominance: a CONFIG_DB PORT event whose admin_status differs from what this
component last wrote means somebody else acted: the episode ends SUPERSEDED, the port is
left as the operator wrote it.  Limitation: an operator who writes the same value as
assured just wrote cannot be told from the echo.

Out of scope in this design: PortChannel members.  A hold on a LAG member is always
refused (reason lag-member); there is no knob.
"""
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Protocol

MODE_OVERRIDE = "operator-override"
OWNED = ("HOLDING", "HELD")          # acknowledgement states that mean "topovalid owns the port"


class View(Protocol):
    def global_cfg(self) -> Dict[str, str]: ...
    def intent_declared(self, port: str) -> bool: ...
    def port_admin(self, port: str) -> str: ...
    def lag_member(self, port: str) -> bool: ...


class Writer(Protocol):
    def set_admin(self, port: str, value: str) -> None: ...


class Acks(Protocol):
    def save(self, port: str, fields: Dict[str, str]) -> None: ...
    def delete(self, port: str) -> None: ...
    def keys(self) -> List[str]: ...
    def rows(self) -> Dict[str, Dict[str, str]]: ...


class Applied(Protocol):
    def admin(self, port: str) -> str: ...


@dataclass
class AssuranceConfig:
    mode: str = "monitor"
    ack: bool = False
    hold_max_secs: float = 300.0
    hold_max_ports: int = 1
    hold_exclude: frozenset = frozenset()
    escalation: str = "release"
    confirm_wait: float = 10.0


def parse_cfg(g: Dict[str, str]) -> AssuranceConfig:
    def csv(name):
        v = g.get(name + "@", g.get(name, ""))
        return frozenset(x.strip() for x in str(v).split(",") if x.strip())

    def num(name, default, cast=float):
        try:
            return cast(g[name]) if g.get(name) not in (None, "") else default
        except ValueError:
            return default
    return AssuranceConfig(
        mode=g.get("mode", "monitor"),
        ack=str(g.get("override_ack", "false")).lower() == "true",
        hold_max_secs=num("hold_max_secs", 300.0),
        hold_max_ports=num("hold_max_ports", 1, int),
        hold_exclude=csv("hold_exclude"),
        escalation=g.get("escalation", "release"),
        confirm_wait=num("confirm_wait", 10.0))


@dataclass
class Hold:
    port: str
    episode: str
    cycle: str
    hold_secs: float
    phase: str = "applying"          # applying | held | releasing
    expected: str = "down"           # the admin_status this component last wrote
    t_phase: float = 0.0             # monotonic start of the phase
    deadline: Optional[float] = None  # monotonic end of the hold (None = until released)
    since_wall: float = 0.0
    final: tuple = ("RELEASED", "timer")   # acknowledgement sent when the restore is confirmed

    @property
    def key(self):
        return (self.episode, self.cycle)


class Assurance:
    def __init__(self, view: View, writer: Writer, acks: Acks, applied: Applied,
                 mono: Callable[[], float], wall: Callable[[], float],
                 log: Optional[Callable[..., object]] = None):
        self.view, self.w, self.acks, self.applied = view, writer, acks, applied
        self.mono, self.wall = mono, wall
        self._log = log or (lambda *_a, **_k: None)       # syslogx.Syslog.log; injected, never imported
        self.holds: Dict[str, Hold] = {}
        self.done: Dict[str, tuple] = {}     # port -> last (episode, cycle) handled

    # -- configuration (E3: always from CONFIG_DB) -------------------------
    def cfg(self) -> AssuranceConfig:
        return parse_cfg(self.view.global_cfg())

    def _armed(self, c: AssuranceConfig) -> bool:
        return c.mode == MODE_OVERRIDE and c.ack

    # -- acknowledgement ---------------------------------------------------
    def _ack(self, port, state, reason="", h: Optional[Hold] = None, expires=None):
        f = {"state": state, "reason": reason, "since": "%.0f" % self.wall(),
             "episode_id": h.episode if h else "", "cycle": h.cycle if h else "",
             "expires_at": "" if expires is None else "%.0f" % expires}
        self.acks.save(port, f)

    # -- E8 ------------------------------------------------------------------
    def recover(self) -> int:
        """Restore `up` for every row of a previous run that still says HOLDING or HELD, then
        forget all rows (the controller re-derives from intent and live LLDP).

        The rows are READ FIRST: they are the only record of ownership, so they must not
        be cleared before the ports they explain are restored."""
        n = 0
        rows = self.acks.rows()
        for port, row in rows.items():
            if row.get("state") not in OWNED:
                continue                      # RELEASED / REFUSED / SUPERSEDED: nothing to restore
            if self.view.port_admin(port) != "up":
                self.w.set_admin(port, "up")  # the restore value is always "up" (E4)
            self._log("ASSURED_RECOVERED", port=port, episode=row.get("episode_id", ""))
            n += 1
        for port in set(rows) | set(self.acks.keys()):
            self.acks.delete(port)
        self.holds.clear()
        self.done.clear()
        return n

    # -- requests (STATE_DB TOPOVALID_MITIGATION) ----------------------------
    def on_mitigation(self, port: str, op: str, fields: Dict[str, str]) -> None:
        h = self.holds.get(port)
        if op == "DEL" or not fields:
            if h and h.phase != "releasing":
                self._begin_release(h, "request withdrawn")
            if port not in self.holds:
                self.acks.delete(port)
                self.done.pop(port, None)
            return
        req = fields.get("request", "")
        if req == "hold":
            self._on_hold_request(port, fields)
        elif h and h.phase != "releasing" and (req == "release" or
                                               (req == "" and fields.get("episode_id") == h.episode)):
            self._begin_release(h, "release requested")

    def _refuse(self, port, reason, fields):
        self._log("ASSURED_REFUSED", port=port, reason=reason)
        self._ack(port, "REFUSED", reason)
        self.done[port] = (fields.get("episode_id", ""), fields.get("hold_cycle", ""))

    def _on_hold_request(self, port, f: Dict[str, str]):
        key = (f.get("episode_id", ""), f.get("hold_cycle", ""))
        if port in self.holds or self.done.get(port) == key:
            return                            # duplicate (lease renewal) or already handled
        c = self.cfg()
        if not self._armed(c):
            return self._refuse(port, "mode", f)
        try:
            secs = float(f.get("hold_secs", "0") or 0)
            lease = float(f.get("lease_expires", "0") or 0)
        except ValueError:
            return self._refuse(port, "bad-request", f)
        if lease < self.wall():
            return self._refuse(port, "stale-request", f)
        if not self.view.intent_declared(port):
            return self._refuse(port, "no-intent", f)
        if self.view.port_admin(port) != "up":
            return self._refuse(port, "operator-admin-not-up", f)
        if port in c.hold_exclude:
            return self._refuse(port, "excluded", f)
        if self.view.lag_member(port):        # LAG is out of scope: never held, no knob
            return self._refuse(port, "lag-member", f)
        if len(self.holds) >= c.hold_max_ports:
            return self._refuse(port, "hold-limit", f)
        if secs <= 0 and c.escalation != "quarantine":
            return self._refuse(port, "unbounded-hold-not-allowed", f)
        if secs > c.hold_max_secs:
            secs = c.hold_max_secs
        h = Hold(port, key[0], key[1], secs, t_phase=self.mono())
        self.holds[port] = h
        self.done[port] = key
        # E5: the row first (it is the ownership record), then admin down
        self._ack(port, "HOLDING", "", h)
        self.w.set_admin(port, "down")
        self._log("ASSURED_PORT_DOWN", port=port, episode=h.episode, cycle=h.cycle, secs="%d" % secs)

    # -- CONFIG_DB PORT events (operator dominance) -----------------------------
    def on_port_event(self, port: str) -> None:
        h = self.holds.get(port)
        if h is None:
            return
        cur = self.view.port_admin(port)
        if cur == h.expected:
            return                            # echo of our own write (or indistinguishable)
        self.holds.pop(port, None)
        self._log("ASSURED_SUPERSEDED", port=port, value=cur or "(port removed)", episode=h.episode)
        self._ack(port, "SUPERSEDED",
                  "operator wrote admin_status=%s" % (cur or "(port removed)"), h)

    # -- timers ---------------------------------------------------------------
    def tick(self) -> None:
        if not self.holds:
            return
        c = self.cfg()
        t = self.mono()
        for port, h in list(self.holds.items()):
            if not self._armed(c) and h.phase != "releasing":
                self._begin_release(h, "mode left operator-override")
                continue
            if h.phase == "applying":
                if self.applied.admin(port) == "down":          # E6: confirmed by APPL_DB
                    h.phase, h.t_phase = "held", t
                    h.deadline = (t + h.hold_secs) if h.hold_secs > 0 else None
                    h.since_wall = self.wall()
                    self._ack(port, "HELD", "", h,
                              expires=(h.since_wall + h.hold_secs) if h.hold_secs > 0 else None)
                elif t - h.t_phase >= c.confirm_wait:
                    self._log("ASSURED_NO_CONFIRM", port=port, secs="%d" % c.confirm_wait)
                    h.final = ("REFUSED", "no-confirm")
                    self._begin_release(h, "no-confirm")
            elif h.phase == "held":
                if h.deadline is not None and t >= h.deadline:
                    self._begin_release(h, "timer")
            elif h.phase == "releasing":
                if self.applied.admin(port) == "up":
                    self.holds.pop(port, None)                    # E5: the final row, after the confirmation
                    self._log("ASSURED_PORT_UP", port=port, reason=h.final[1], episode=h.episode)
                    self._ack(port, h.final[0], h.final[1], h)
                elif t - h.t_phase >= c.confirm_wait:
                    self._log("ASSURED_RESTORE_RETRY", port=port, secs="%d" % c.confirm_wait)
                    self.w.set_admin(port, "up")                  # idempotent retry
                    h.t_phase = t

    def _begin_release(self, h: Hold, reason: str):
        if h.phase == "releasing":
            return
        h.phase, h.t_phase, h.expected = "releasing", self.mono(), "up"
        if h.final[0] != "REFUSED":
            h.final = ("RELEASED", reason)
        self.w.set_admin(h.port, "up")        # E4: the restore value is always "up"

    # -- E7 -------------------------------------------------------------------
    def shutdown(self) -> int:
        """SIGTERM / feature disable: restore every owned port immediately, then exit."""
        n = 0
        for port, h in list(self.holds.items()):
            self.w.set_admin(port, "up")
            self._log("ASSURED_PORT_UP", port=port, reason="shutdown", episode=h.episode)
            self._ack(port, "RELEASED", "shutdown", h)
            self.holds.pop(port, None)
            n += 1
        return n
