"""v9: the final artifact set.

What v9 changes and what these tests pin down:

  * the daemons and the mitigation state machine are the v8 ones; only the enforcer is renamed
    `assured` (the deck's name), and its tokens ENFORCER_* are now ASSURED_*;
  * the northbound view is reduced to two node counters, COUNTERS_DB TOPOVALID_COUNTERS:node
    (advised_actions, assured_actions); mitigationd is their only writer and the per-port
    counter rows are gone;
  * TOPOVALID_NODE|summary writes every n_<verdict> field, zero included.

Status: written, NOT run by the author.
Run:  cd src && python3 -m unittest tests.test_v9
"""
import os
import re
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import daemons, sfve, syslogx                        # noqa: E402
from topovalid.dbio import EventSink, NodeCounters                   # noqa: E402
from topovalid import mitigation as mit_states                                # noqa: E402
from topovalid.models import PortVerdict                             # noqa: E402

PKG = os.path.join(os.path.dirname(__file__), "..", "topovalid")


def _source(name):
    with open(os.path.join(PKG, name), encoding="utf-8") as f:
        return f.read()


class FakeDb:
    """Just enough of dbio.Db for NodeCounters: a COUNTERS_DB hash store."""
    def __init__(self):
        self.counters = "COUNTERS_DB"
        self.rows = {}
        self.writes = 0
        outer = self

        class _Table:
            def __init__(self, conn, name):
                self.name = name

            def set(self, key, fvp):
                outer.writes += 1
                outer.rows.setdefault((self.name, key), {}).update(dict(fvp))

        self.s = types.SimpleNamespace(Table=_Table, FieldValuePairs=list)

    def get_all(self, conn, table, key):
        return dict(self.rows.get((table, key), {}))


def node(db):
    return db.rows[("TOPOVALID_COUNTERS", "node")]


class NodeCounterTests(unittest.TestCase):
    def setUp(self):
        self.db = FakeDb()
        self.nc = NodeCounters(self.db, clock=lambda: 1700000000.0)

    def test_ensure_creates_the_row_at_zero(self):
        self.nc.ensure()
        self.assertEqual(node(self.db), {"advised_actions": "0", "assured_actions": "0",
                                         "since": "1700000000"})

    def test_ensure_never_resets_an_existing_row(self):
        self.nc.ensure()
        self.nc.bump("advised_actions")
        NodeCounters(self.db, clock=lambda: 1800000000.0).ensure()     # a container restart
        self.assertEqual(node(self.db)["advised_actions"], "1")
        self.assertEqual(node(self.db)["since"], "1700000000")

    def test_bump_adds_one_and_creates_the_row_when_missing(self):
        self.nc.bump("assured_actions")
        self.nc.bump("assured_actions")
        self.assertEqual(node(self.db)["assured_actions"], "2")
        self.assertEqual(node(self.db)["since"], "1700000000")

    def test_unknown_counter_is_refused(self):
        with self.assertRaises(ValueError):
            self.nc.bump("verdict_changes")

    def test_a_damaged_value_restarts_from_zero_instead_of_raising(self):
        self.db.rows[("TOPOVALID_COUNTERS", "node")] = {"advised_actions": "x", "since": "1"}
        self.nc.bump("advised_actions")
        self.assertEqual(node(self.db)["advised_actions"], "1")


class EventMappingTests(unittest.TestCase):
    def setUp(self):
        self.db = FakeDb()
        self.nc = NodeCounters(self.db)
        self.nc.ensure()
        self.ev = EventSink(slog=None, counters=self.nc)
        # eventd is not present in a unit test: the sink must not need it
        self.ev.h = None

    def _count(self, name):
        return int(node(self.db)[name])

    def test_alarm_counts_as_an_advised_action(self):
        self.ev.emit("mitigation-raised", "Ethernet4", mitigation="alarm")
        self.assertEqual(self._count("advised_actions"), 1)
        self.assertEqual(self._count("assured_actions"), 0)

    def test_hold_request_is_not_counted(self):
        self.ev.emit("mitigation-raised", "Ethernet4", mitigation="hold")
        self.assertEqual((self._count("advised_actions"), self._count("assured_actions")), (0, 0))

    def test_confirmed_hold_counts_as_an_assured_action(self):
        self.ev.emit("hold-started", "Ethernet4", cycle="1", hold_secs="20")
        self.assertEqual(self._count("assured_actions"), 1)
        self.assertEqual(self._count("advised_actions"), 0)

    def test_other_events_do_not_touch_the_counters(self):
        for name in ("topology-mismatch", "topology-recovered", "defect-detected",
                     "mitigation-state", "hold-ended", "node-admission-changed"):
            self.ev.emit(name, "Ethernet4")
        self.assertEqual((self._count("advised_actions"), self._count("assured_actions")), (0, 0))

    def test_a_counter_failure_never_stops_the_daemon(self):
        class Broken:
            def on_event(self, name, params):
                raise RuntimeError("redis is away")
        sink = EventSink(slog=None, counters=Broken())
        sink.h = None
        sink.emit("hold-started", "Ethernet4")          # must not raise

    def test_the_counter_hook_is_given_to_mitigationd_only(self):
        src = _source("daemons.py")
        self.assertEqual(len(re.findall(r"EventSink\(slog, counters\)", src)), 1)
        self.assertEqual(len(re.findall(r"NodeCounters\(", src)), 1)


class SingleWriterTests(unittest.TestCase):
    def test_telemetry_no_longer_writes_counters(self):
        src = _source("telemetry.py")
        self.assertNotIn(".incr(", src)
        self.assertNotIn("def incr", src)
        self.assertNotIn('"TOPOVALID_COUNTERS"', src)

    def test_dbio_keeps_counters_db_to_the_node_row(self):
        src = _source("dbio.py")
        self.assertNotIn("def incr", src)
        self.assertEqual(len(re.findall(r"self\.db\.counters", src)), 3)   # _table, ensure, bump
        self.assertIn('KEY = "node"', src)

    def test_only_node_counters_name_the_table(self):
        for name in os.listdir(PKG):
            if name.endswith(".py") and name not in ("dbio.py", "telemetry.py"):
                self.assertNotIn("TOPOVALID_COUNTERS", _source(name), name)


class SummaryFieldTests(unittest.TestCase):
    def test_every_verdict_field_is_written_even_at_zero(self):
        s = sfve.node_summary({"Ethernet0": PortVerdict.MATCH})
        f = s.to_fields()
        for v in PortVerdict:
            if v != PortVerdict.NOT_IN_INTENT:
                self.assertIn("n_" + v.value.lower(), f)
        self.assertEqual(f["n_match"], "1")
        self.assertEqual(f["n_mismatch"], "0")      # not stale: it is rewritten every time

    def test_not_in_intent_is_not_a_summary_field(self):
        s = sfve.node_summary({"Ethernet0": PortVerdict.NOT_IN_INTENT})
        self.assertNotIn("n_not_in_intent", s.to_fields())


class AssuredRenameTests(unittest.TestCase):
    def test_tokens_are_assured_not_enforcer(self):
        ids = {m.id for m in syslogx.CATALOG}
        self.assertEqual(sorted(i for i in ids if i.startswith("ASSURED_")),
                         ["ASSURED_NO_CONFIRM", "ASSURED_PORT_DOWN", "ASSURED_PORT_UP",
                          "ASSURED_RECOVERED", "ASSURED_REFUSED", "ASSURED_RESTORE_RETRY",
                          "ASSURED_SUPERSEDED"])
        self.assertFalse([i for i in ids if i.startswith("ENFORCER_")])

    def test_the_catalog_is_33_tokens_and_5_errors(self):
        self.assertEqual(len(syslogx.CATALOG), 33)
        self.assertEqual(sorted(m.id for m in syslogx.CATALOG if m.level == syslogx.ERR),
                         ["ALARM_RAISED", "ASSURED_NO_CONFIRM", "FATAL", "HOLD_ESCALATED",
                          "NODE_ADMISSION_FAIL"])

    def test_assured_tokens_come_from_the_assured_process(self):
        for m in syslogx.CATALOG:
            if m.id.startswith("ASSURED_"):
                self.assertEqual(m.source, "assured")

    def test_the_five_roles_in_the_v8_start_order(self):
        self.assertEqual(daemons._roles(),
                         ("intentd", "engined", "mitigationd", "assured", "telemetryd"))

    def test_the_module_names(self):
        self.assertTrue(os.path.isfile(os.path.join(PKG, "assured.py")))
        self.assertTrue(os.path.isfile(os.path.join(PKG, "assurance.py")))
        self.assertFalse(os.path.exists(os.path.join(PKG, "enforcerd.py")))
        self.assertFalse(os.path.exists(os.path.join(PKG, "enforcer.py")))

    def test_the_mitigation_machine_has_eight_states_and_no_alarmed(self):
        # D.14: IDLE, PENDING, OBSERVED, ADVISED, HOLDING, HELD, PROBING, ESCALATED
        names = {getattr(mit_states, n) for n in ("IDLE", "PENDING", "OBSERVED", "ADVISED", "HOLDING",
                                                  "HELD", "PROBING", "ESCALATED")}
        self.assertEqual(len(names), 8)
        self.assertFalse(hasattr(mit_states, "ALARMED"))


if __name__ == "__main__":
    unittest.main()
