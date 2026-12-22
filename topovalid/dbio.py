"""swsscommon adapters (REFERENCE SKELETON - needs a live SONiC to run).

v4 invariant I1 (config-neutrality): this module has NO writer for CONFIG_DB,
APPL_DB or ASIC_DB.  Every write goes through StateWriter / MitStore (STATE_DB),
NodeCounters (COUNTERS_DB) or EventSink.  tests/test_v4.py enforces this by scanning
the source.

Everything outside this file is pure python and unit-tested offline.
Patterns copied from dockers/docker-lldp/lldpmgrd (SubscriberStateTable +
swsscommon.Select) and from sonic-host-services daemons.
"""
import json
import logging
import time
from typing import Dict, Iterator, Tuple

log = logging.getLogger("topovalid")


def _sw():
    from swsscommon import swsscommon  # imported lazily so unit tests need no swss
    return swsscommon


class Db:
    def __init__(self):
        s = _sw()
        self.s = s
        self.appl = s.DBConnector("APPL_DB", 0)
        self.config = s.DBConnector("CONFIG_DB", 0)
        self.state = s.DBConnector("STATE_DB", 0)
        self.counters = s.DBConnector("COUNTERS_DB", 0)
        self._tables = {}

    # -- table handles (P0-1) ----------------------------------------------
    def table(self, conn, name: str):
        """One long-lived swsscommon.Table per (connection, table name).

        Building a Table per call (the v9 first cut) made every read and write pay for a
        Redis pipeline and a connection set-up; a resident handle costs one command.  The
        DBConnector objects live as long as this Db, so the handle never outlives its
        connection.  Used from one thread only (every daemon is a single select loop)."""
        k = (id(conn), name)
        t = self._tables.get(k)
        if t is None:
            t = self._tables[k] = self.s.Table(conn, name)
        return t

    # -- reads -----------------------------------------------------------
    def get_all(self, conn, table: str, key: str) -> Dict[str, str]:
        ok, fvs = self.table(conn, table).get(key)
        return dict(fvs) if ok else {}

    def keys(self, conn, table: str):
        return self.table(conn, table).getKeys()

    # -- subscriptions ---------------------------------------------------
    def subscribe(self, sel, conn, table: str):
        sst = self.s.SubscriberStateTable(conn, table)
        sel.addSelectable(sst)
        return sst

    def drain(self, sst) -> Iterator[Tuple[str, str, Dict[str, str]]]:
        while sst.hasData():
            key, op, fvs = sst.pop()
            if not key:
                break
            yield key, op, dict(fvs)


class StateWriter:
    """Implements telemetry.StateWriter on STATE_DB."""
    def __init__(self, db: Db):
        self.db = db

    def set(self, table, key, fields):
        self.db.table(self.db.state, table).set(
            key, self.db.s.FieldValuePairs(list(fields.items())))

    def delete(self, table, key):
        self.db.table(self.db.state, table).delete(key)


class NodeCounters:
    """COUNTERS_DB TOPOVALID_COUNTERS:node, the two node-wide action counters (v9).

        advised_actions   a confirmed mismatch was advised: the ALARM_RAISED line (ERR)
        assured_actions   a port was taken down and the hold was confirmed: HOLD_STARTED
        since             epoch seconds when the row was created (the YANG discontinuity-time)

    mitigationd is the only writer.  A counter is increased at the place where the action
    is decided and logged (EventSink.emit), so syslog rate limiting cannot lower it, and a
    sum of per-port rows is never used, so the values never go backwards.  COUNTERS_DB is
    cleared on reboot, which moves `since`; a container restart keeps the row.
    Read-modify-write is safe because there is one writer (swsscommon has no hincrby)."""
    TABLE = "TOPOVALID_COUNTERS"
    KEY = "node"
    FIELDS = ("advised_actions", "assured_actions")

    def __init__(self, db: Db, clock=time.time):
        self.db, self.now = db, clock

    def _table(self):
        return self.db.table(self.db.counters, self.TABLE)

    def ensure(self):
        """Create the row at zero if it does not exist; never resets an existing row."""
        cur = self.db.get_all(self.db.counters, self.TABLE, self.KEY)
        missing = {f: "0" for f in self.FIELDS if f not in cur}
        if "since" not in cur:
            missing["since"] = "%.0f" % self.now()
        if missing:
            self._table().set(self.KEY, self.db.s.FieldValuePairs(list(missing.items())))

    def bump(self, field: str, by: int = 1):
        if field not in self.FIELDS:
            raise ValueError("unknown node counter %r" % field)
        cur = self.db.get_all(self.db.counters, self.TABLE, self.KEY)
        try:
            n = int(cur.get(field, 0))
        except ValueError:
            n = 0
        fields = {field: str(n + by)}
        if "since" not in cur:
            fields["since"] = "%.0f" % self.now()
        self._table().set(self.KEY, self.db.s.FieldValuePairs(list(fields.items())))

    def on_event(self, name: str, params: dict):
        """Map a published event to a counter.  Called by EventSink.emit."""
        if name == "mitigation-raised" and params.get("mitigation") == "alarm":
            self.bump("advised_actions")
        elif name == "hold-started":
            self.bump("assured_actions")


class MitStore:
    """STATE_DB TOPOVALID_MITIGATION|<port>: the leased overlay (volatile, derived)."""
    TABLE = "TOPOVALID_MITIGATION"

    def __init__(self, db: Db):
        self.db = db

    def save(self, port, fields):
        self.db.table(self.db.state, self.TABLE).set(
            port, self.db.s.FieldValuePairs(list(fields.items())))

    def delete(self, port):
        self.db.table(self.db.state, self.TABLE).delete(port)

    def load_all(self):
        return {k: self.db.get_all(self.db.state, self.TABLE, k)
                for k in self.db.keys(self.db.state, self.TABLE)}


class EventSink:
    """eventd publisher (sonic-events-topovalid.yang) and the matching syslog line.

    One call, two outputs, so they cannot drift: the event goes to eventd, and the same
    event is written to syslog through the catalog (syslogx.event_to_id).  `slog` is a
    syslogx.Syslog; without one only eventd is used.  `counters` (NodeCounters, v9) is given
    to mitigationd only: the two action counters are increased here, where the action that
    is logged is decided, whether or not eventd or syslog accepted the message."""
    SOURCE = "sonic-events-topovalid"

    def __init__(self, slog=None, counters=None):
        self.slog = slog
        self.counters = counters
        try:
            s = _sw()
            self.s = s
            self.h = s.events_init_publisher(self.SOURCE)
        except Exception:               # pragma: no cover
            self.s = self.h = None

    def emit(self, name, port, **params):
        if self.slog is not None:
            self.slog.event(name, port, params)
        if self.counters is not None:
            try:
                self.counters.on_event(name, params)
            except Exception as e:      # a counter must never take a daemon down
                log.warning("node counter failed for %s: %s", name, e)
        if self.h:
            d = {"ifname": port, "event": name}
            d.update({k.replace("_", "-"): str(v) for k, v in params.items()})  # YANG leaf names use '-'
            try:
                # event_publish() wants the SWIG map type (FieldValueMap), not a python dict
                p = self.s.FieldValueMap()
                for k, v in d.items():
                    p[k] = v
                self.s.event_publish(self.h, name, p)
            except Exception as e:      # an event must never take a daemon down
                if self.slog is not None:
                    self.slog.log("EVENT_PUBLISH_FAILED", event=name, error=e)
                else:
                    log.warning("event publish failed for %s: %s", name, e)
