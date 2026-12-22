"""topovalid-assured: the only topovalid process that may write CONFIG_DB.

Idle in monitor and advisory.  In operator-override it carries out the hold requests
that mitigationd publishes (STATE_DB TOPOVALID_MITIGATION), by moving PORT admin_status
through confwriter.ConfigWriter, confirms through APPL_DB PORT_TABLE and acknowledges in
STATE_DB TOPOVALID_OVERRIDE_STATE.  Logic: assurance.py (pure, unit-tested offline).

REFERENCE SKELETON: swsscommon plumbing, needs a live SONiC to run.
"""
import signal
import sys
import time

from .confwriter import ConfigWriter
from .dbio import Db
from .assurance import Assurance
from .syslogx import NullSyslog

ACK_TABLE = "TOPOVALID_OVERRIDE_STATE"
MIT_TABLE = "TOPOVALID_MITIGATION"


class ConfView:
    """CONFIG_DB reads for E3.  Read-only."""
    def __init__(self, db: Db):
        self.db = db

    def global_cfg(self):
        return self.db.get_all(self.db.config, "TOPOVALID_CONFIG", "global")

    def intent_declared(self, port):
        """An explicit, not waived TOPOLOGY_INTENT entry.  A port whose intent is only derived
        from DEVICE_NEIGHBOR (intent_fallback) is never held."""
        e = self.db.get_all(self.db.config, "TOPOLOGY_INTENT", port)
        return bool(e) and e.get("admin") != "disabled"

    def port_admin(self, port):
        return self.db.get_all(self.db.config, "PORT", port).get("admin_status", "")

    def lag_member(self, port):
        return any(k.endswith("|" + port) for k in self.db.keys(self.db.config, "PORTCHANNEL_MEMBER"))


class AckStore:
    """STATE_DB TOPOVALID_OVERRIDE_STATE|<port>: the acknowledgement and, in state
    HOLDING or HELD, the only record that topovalid owns the port (volatile)."""
    def __init__(self, db: Db):
        self.db = db

    def save(self, port, fields):
        self.db.table(self.db.state, ACK_TABLE).set(
            port, self.db.s.FieldValuePairs(list(fields.items())))

    def delete(self, port):
        self.db.table(self.db.state, ACK_TABLE).delete(port)

    def keys(self):
        return list(self.db.table(self.db.state, ACK_TABLE).getKeys())

    def rows(self):
        return {k: self.db.get_all(self.db.state, ACK_TABLE, k) for k in self.keys()}


class AppliedView:
    """APPL_DB PORT_TABLE admin_status: what portmgrd applied (E6)."""
    def __init__(self, db: Db):
        self.db = db

    def admin(self, port):
        return self.db.get_all(self.db.appl, "PORT_TABLE", port).get("admin_status", "")


def assured(slog=None):
    slog = slog or NullSyslog()
    db = Db()
    enf = Assurance(ConfView(db), ConfigWriter(), AckStore(db), AppliedView(db),
                   time.monotonic, time.time, log=slog.log)
    enf.recover()                                           # E8 (one ASSURED_RECOVERED line per port)
    slog.log("STARTED", process="assured", mode=ConfView(db).global_cfg().get("mode", "monitor"))

    def _term(_sig, _frm):                                  # E7
        n_restored = enf.shutdown()                         # one ASSURED_PORT_UP line per port
        slog.log("STOPPING", process="assured", reason="signal, restored %d port(s)" % n_restored)
        sys.exit(0)
    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)

    sel = db.s.Select()
    s_mit = db.subscribe(sel, db.state, MIT_TABLE)
    s_port = db.subscribe(sel, db.config, "PORT")
    s_cfg = db.subscribe(sel, db.config, "TOPOVALID_CONFIG")
    while True:
        sel.select(1000)
        for key, op, fields in db.drain(s_mit):
            enf.on_mitigation(key, op, fields)
        for key, _op, _f in db.drain(s_port):
            enf.on_port_event(key)
        list(db.drain(s_cfg))                               # wake-up only: cfg is re-read (E3)
        enf.tick()
