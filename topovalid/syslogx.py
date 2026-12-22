"""Syslog messages of topovalid: the closed catalog, the writer and the event mapping.

Why a catalog
  Operators grep and alert on syslog.  A message that can change wording whenever a
  developer edits a format string is not an interface.  Every line topovalid writes is
  therefore one entry of CATALOG: a stable token (TOPOVALID_<ID>), a fixed severity and a
  template with named fields.  tools/gen_syslog_catalog.py renders the catalog into
  SYSLOG_CATALOG.md, and tests/test_v8_syslog.py keeps the code, the catalog and the events
  YANG consistent.

Line format
      <severity> <ident>[pid]: TOPOVALID_<ID>: <key=value ...> [free text]
  ident is "topovalid#<process>" (the SONiC "<container>#<process>" convention), for
  example `topovalid#mitigationd`.  The token is always the first word after the colon.

Severity policy  (documented in HLD section 7.9)
  ERR      a confirmed condition that needs a person: ALARM_RAISED (advisory or
           operator-override, once per episode), HOLD_ESCALATED, NODE_ADMISSION_FAIL,
           ASSURED_NO_CONFIRM, FATAL.
  WARNING  something topovalid did to a port, or a confirmed condition of lower urgency.
  NOTICE   state changes an operator may want in the log: start, stop, mode change,
           clear, release.  Monitor mode writes no line for a mismatch: it is the CLI only.
  INFO     unconfirmed observations (a verdict that has not yet survived hysteresis).
  Nothing is written at DEBUG, and the per-evaluation path writes nothing at all: a line
  is written when a state changes, never while it persists.

Rate limit
  At most `burst` lines per (token, port) in `window` seconds; the excess is dropped and
  summarised once as TOPOVALID_SUPPRESSED.  A port that flaps cannot flood syslog.

Values taken from the network or from operator text are stripped of control characters and
cut to MAX_VALUE characters before they are written (no log injection).

This module imports only the standard library.  It never touches a database.
"""
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

# syslog(3) severities.  Literals, so the catalog can be read and tested without the module.
ERR, WARNING, NOTICE, INFO = 3, 4, 5, 6
LEVEL_NAME = {ERR: "ERR", WARNING: "WARNING", NOTICE: "NOTICE", INFO: "INFO"}

PREFIX = "TOPOVALID_"
MAX_VALUE = 200
IDENT = "topovalid"


@dataclass(frozen=True)
class Msg:
    id: str               # without the PREFIX
    level: int
    fmt: str              # str.format template; fields come from the caller
    source: str           # process that writes it
    when: str             # one line: the condition that causes it


def _m(id_, level, fmt, source, when):
    return Msg(id_, level, fmt, source, when)


# --------------------------------------------------------------------------------------
# The catalog.  Order is the order of the generated document.
# --------------------------------------------------------------------------------------
CATALOG: Tuple[Msg, ...] = (
    # ---- lifecycle -------------------------------------------------------------------
    _m("STARTED", NOTICE, "process started: {process} mode={mode}", "every process",
       "a topovalid process finished its start-up"),
    _m("STOPPING", NOTICE, "process stopping: {process} reason={reason}", "every process",
       "SIGTERM or SIGINT received"),
    _m("FATAL", ERR, "process failed: {process} error={error}", "every process",
       "an unhandled exception ended the process; supervisord restarts the container"),
    _m("MODE_CHANGED", NOTICE, "operating mode changed: {old} -> {new}", "mitigationd",
       "TOPOVALID_CONFIG|global mode changed"),
    _m("MODE_DOWNGRADED", WARNING,
       "configured mode {configured} is not honoured, running {effective}: {reason}", "mitigationd",
       "operator-override without override_ack, or an unknown mode value: fail safe"),
    _m("OVERRIDE_ARMED", WARNING,
       "operator-override is active: eligible ports may be taken administratively down "
       "(hold_max_ports={hold_max_ports})", "mitigationd",
       "mode became operator-override with override_ack = true"),
    _m("RECOVERED", INFO, "start-up: withdrew {count} stale overlay record(s)", "mitigationd",
       "a previous run left records in STATE_DB TOPOVALID_MITIGATION"),
    # ---- intent ----------------------------------------------------------------------
    _m("INTENT_INVALID", WARNING, "port={port} intent rejected: {error}", "intentd",
       "a TOPOLOGY_INTENT entry failed validation (logged when it changes, not every pass)"),
    _m("INTENT_COMPILED", INFO,
       "intent compiled: valid={valid} invalid={invalid} waived={waived}", "intentd",
       "the number of valid, invalid or waived ports changed"),
    # ---- verdicts, defects, node admission -------------------------------------------
    _m("VERDICT_MISMATCH", INFO,
       "port={port} verdict=MISMATCH, not yet confirmed: checks={checks}", "telemetryd",
       "the port verdict changed to MISMATCH (hysteresis has not run yet)"),
    _m("VERDICT_RECOVERED", INFO, "port={port} verdict=MATCH after MISMATCH", "telemetryd",
       "the port verdict returned from MISMATCH to MATCH"),
    _m("DEFECT_DETECTED", WARNING,
       "port={port} defect={defect_class} confidence={confidence} evidence={evidence_id} rule={checks}",
       "telemetryd", "a defect class (A1..A7) appeared for a port (once per appearance)"),
    _m("NODE_ADMISSION_PASS", NOTICE, "node admission is pass: score={score}", "telemetryd",
       "node admission changed to pass"),
    _m("NODE_ADMISSION_QUARANTINE", WARNING, "node admission is quarantine: score={score}", "telemetryd",
       "node admission changed to quarantine"),
    _m("NODE_ADMISSION_FAIL", ERR, "node admission is fail: score={score}", "telemetryd",
       "node admission changed to fail"),
    # ---- mitigation (advisory tier) --------------------------------------------------
    _m("ALARM_RAISED", ERR,
       "port={port} topology mismatch confirmed: mode={mode} checks={checks} "
       "systemic={systemic}; see 'show topovalid status {port}'", "mitigationd",
       "advisory or operator-override: a mismatch survived hysteresis (state ADVISED, or HOLDING "
       "when a hold follows); once per episode"),
    _m("MITIGATION_WITHDRAWN", NOTICE, "port={port} mitigation withdrawn: {reason}", "mitigationd",
       "closes ALARM_RAISED or a hold: the port recovered, the "
       "evidence went away, the intent was removed or the mode changed"),
    _m("INTENT_SUSPECT", WARNING,
       "systemic mismatch: {active} of {total} intent ports mismatch; the intent source is suspect "
       "and no hold is requested", "mitigationd",
       "at least systemic_pct percent and systemic_min_ports ports mismatch together"),
    # ---- operator-override: the hold (decided by mitigationd) ------------------------
    _m("HOLD_REQUESTED", NOTICE, "port={port} hold requested: mode={mode} checks={checks}", "mitigationd",
       "operator-override: a hold request was published for assured"),
    _m("HOLD_STARTED", WARNING,
       "port={port} administratively down by topovalid: hold {cycle}, {hold_secs}s, checks={checks}",
       "mitigationd", "assured acknowledged HELD: APPL_DB confirmed the port is down"),
    _m("HOLD_RELEASED", NOTICE, "port={port} hold ended: reason={reason} cycle={cycle}", "mitigationd",
       "assured acknowledged RELEASED and admin_status is back to up"),
    _m("HOLD_REFUSED", WARNING, "port={port} hold not applied: reason={reason} checks={checks}", "mitigationd",
       "the controller or assured declined a hold (reason names the rule)"),
    _m("HOLD_SUPERSEDED", NOTICE,
       "port={port} hold ended, somebody else changed admin_status: {reason}; no re-hold until "
       "the mismatch clears", "mitigationd",
       "operator dominance: another writer changed admin_status of a held port"),
    _m("HOLD_ESCALATED", ERR,
       "port={port} hold escalated after {cycle} hold(s): policy={reason} checks={checks}; "
       "operator action needed", "mitigationd",
       "hold_max_cycles holds did not clear the mismatch (state ESCALATED, or quarantine)"),
    # ---- operator-override: assured ---------------------------------------------
    _m("ASSURED_PORT_DOWN", WARNING,
       "port={port} CONFIG_DB admin_status up->down written: episode={episode} hold={cycle} "
       "secs={secs}; 'config save' now would store down", "assured",
       "assured wrote PORT admin_status down in CONFIG_DB (after the HOLDING row); a "
       "'config save' before the matching ASSURED_PORT_UP stores down"),
    _m("ASSURED_PORT_UP", NOTICE,
       "port={port} CONFIG_DB admin_status down->up restored: episode={episode} reason={reason}",
       "assured", "APPL_DB confirmed the restore, or assured stopped (reason=shutdown); the "
       "hold row is closed"),
    _m("ASSURED_REFUSED", WARNING, "port={port} hold request refused: reason={reason}", "assured",
       "a precondition (rules E3, E4) did not hold in CONFIG_DB at the time of the write"),
    _m("ASSURED_SUPERSEDED", NOTICE,
       "port={port} not restored: somebody else wrote admin_status={value}: episode={episode}",
       "assured",
       "a CONFIG_DB PORT event differed from what assured last wrote"),
    _m("ASSURED_NO_CONFIRM", ERR,
       "port={port} APPL_DB did not confirm admin_status=down within {secs}s: restoring", "assured",
       "rule E6: portmgrd did not apply the change; the hold is abandoned"),
    _m("ASSURED_RESTORE_RETRY", WARNING,
       "port={port} restore not confirmed after {secs}s: writing admin_status=up again", "assured",
       "APPL_DB still shows down after a release"),
    _m("ASSURED_RECOVERED", WARNING,
       "port={port} restored to up at start-up: a hold row of a previous run was found: "
       "episode={episode}", "assured",
       "rule E8: recover() found a HOLDING or HELD row of a previous run"),
    # ---- infrastructure --------------------------------------------------------------
    _m("EVENT_PUBLISH_FAILED", WARNING, "event {event} was not published: {error}", "mitigationd, telemetryd",
       "eventd refused or failed; the daemon continues"),
    _m("SUPPRESSED", WARNING,
       "{count} message(s) of {token} for port={port} dropped in the last {window}s (rate limit)",
       "every process", "the per-(token, port) burst limit was exceeded"),
)

BY_ID: Dict[str, Msg] = {m.id: m for m in CATALOG}

# --------------------------------------------------------------------------------------
# eventd events -> syslog.  An event is published to eventd (control-free) AND written to
# syslog through this table, in one place (dbio.EventSink.emit), so the two cannot drift.
# --------------------------------------------------------------------------------------
EVENT_ONLY = frozenset({"mitigation-state"})   # state transitions: too chatty for syslog, kept in eventd

_SIMPLE = {
    "topology-mismatch": "VERDICT_MISMATCH",
    "topology-recovered": "VERDICT_RECOVERED",
    "mitigation-withdrawn": "MITIGATION_WITHDRAWN",
    "intent-suspect": "INTENT_SUSPECT",
    "hold-started": "HOLD_STARTED",
    "hold-released": "HOLD_RELEASED",
    "hold-refused": "HOLD_REFUSED",
    "hold-superseded": "HOLD_SUPERSEDED",
    "hold-escalated": "HOLD_ESCALATED",
    "defect-detected": "DEFECT_DETECTED",
}
_RAISED = {"alarm": "ALARM_RAISED", "hold": "HOLD_REQUESTED"}
_ADMISSION = {"pass": "NODE_ADMISSION_PASS", "quarantine": "NODE_ADMISSION_QUARANTINE",
              "fail": "NODE_ADMISSION_FAIL"}

# every event name the code can emit; test_v8_syslog scans the source and the events YANG
MAPPED_EVENTS = frozenset(_SIMPLE) | {"mitigation-raised", "node-admission-changed"}


def event_to_id(name: str, params: Dict[str, str]) -> Optional[str]:
    """Catalog id (no prefix) for an eventd event, or None for an event-only event."""
    if name in _SIMPLE:
        return _SIMPLE[name]
    if name == "mitigation-raised":
        return _RAISED.get(str(params.get("mitigation", "")))
    if name == "node-admission-changed":
        return _ADMISSION.get(str(params.get("admission", "")))
    return None


# --------------------------------------------------------------------------------------
# formatting
# --------------------------------------------------------------------------------------
class _Fields(dict):
    def __missing__(self, key):
        return "-"


def clean(value) -> str:
    """One printable line of at most MAX_VALUE characters."""
    s = "".join(ch if (ch.isprintable() and ch not in "\r\n\t") else " " for ch in str(value))
    s = " ".join(s.split()) if s.strip() else "-"
    return s if len(s) <= MAX_VALUE else s[:MAX_VALUE - 3] + "..."


def render(msg: Msg, fields: Dict[str, object]) -> str:
    """`TOPOVALID_<ID>: <text>`.  Missing fields render as '-'."""
    safe = _Fields({k: clean(v) for k, v in fields.items()})
    return "%s%s: %s" % (PREFIX, msg.id, msg.fmt.format_map(safe))


class RateLimiter:
    """At most `burst` lines per (token, port) in `window` seconds."""

    def __init__(self, burst: int = 10, window: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.burst, self.window, self.clock = burst, window, clock
        self._seen: Dict[Tuple[str, str], List[float]] = {}
        self._dropped: Dict[Tuple[str, str], int] = {}

    def allow(self, token: str, port: str) -> Tuple[bool, int]:
        """(write this line?, number of earlier lines dropped that should be summarised now)"""
        key, now = (token, port), self.clock()
        hist = [t for t in self._seen.get(key, []) if now - t < self.window]
        if len(hist) >= self.burst:
            self._dropped[key] = self._dropped.get(key, 0) + 1
            self._seen[key] = hist
            return False, 0
        hist.append(now)
        self._seen[key] = hist
        return True, self._dropped.pop(key, 0)


Writer = Callable[[int, str], None]


class Syslog:
    """Writes catalog messages.  `writer(level, line)` is injected; the default is syslog(3)."""

    def __init__(self, process: str = "topovalid", writer: Optional[Writer] = None,
                 limiter: Optional[RateLimiter] = None):
        self.process = process
        self.ident = "%s#%s" % (IDENT, process)
        self._writer = writer
        self.limiter = limiter if limiter is not None else RateLimiter()
        self.lines: List[Tuple[int, str]] = []          # kept only when `keep` is set (tests)
        self.keep = False

    # -- output ----------------------------------------------------------------------
    def _write(self, level: int, line: str) -> None:
        if self.keep:
            self.lines.append((level, line))
        if self._writer is None:
            import syslog as _sl                      # lazily: unit tests need no syslog
            _sl.openlog(self.ident, _sl.LOG_PID, _sl.LOG_DAEMON)
            self._writer = _sl.syslog
        try:
            self._writer(level, line)
        except Exception:                             # logging must never take a daemon down
            pass

    # -- api -------------------------------------------------------------------------
    def log(self, msg_id: str, **fields) -> Optional[str]:
        """Write catalog message `msg_id`.  Returns the line, or None if it was rate limited."""
        msg = BY_ID[msg_id]                           # KeyError: a typo is a programming error
        port = str(fields.get("port", ""))
        ok, dropped = self.limiter.allow(msg.id, port)
        if dropped:
            self._write(WARNING, render(BY_ID["SUPPRESSED"], dict(
                count=dropped, token=PREFIX + msg.id, port=port or "-", window=int(self.limiter.window))))
        if not ok:
            return None
        line = render(msg, fields)
        self._write(msg.level, line)
        return line

    def event(self, name: str, port: str, params: Dict[str, object]) -> Optional[str]:
        """Write the syslog line of an eventd event (if it has one)."""
        mid = event_to_id(name, {k: str(v) for k, v in params.items()})
        if mid is None:
            return None
        fields = dict(params)
        fields["port"] = port
        return self.log(mid, **fields)


class NullSyslog(Syslog):
    """Does nothing.  Default for code that was given no logger (unit tests)."""

    def __init__(self):
        super().__init__("null", writer=lambda lvl, line: None)

    def log(self, msg_id: str, **fields):
        BY_ID[msg_id]
        return None

    def event(self, name, port, params):
        return None
