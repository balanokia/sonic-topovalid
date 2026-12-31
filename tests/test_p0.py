"""Scale and performance fixes P0-1 .. P0-6 (HLD_TOPOVALID_SCALE_PERF.md section 12.1).

Status: written, NOT run by the author (nothing in this series has been built or executed).

  P0-1  Db.table() keeps one swsscommon.Table per (connection, name)
  P0-2  the engine caches intent, LAG members and the PFC map; an event costs one read
  P0-3  no KEYS scan of LLDP_ENTRY_TABLE on a timer
  P0-4  an age-only LLDP refresh stops at the digest comparison: no write, no reload
  P0-5  Telemetry writes a row only when it changed, and refreshes last_update once per heartbeat
  P0-6  mitigationd reads TOPOVALID_CONFIG on its event, not once per second
"""
import json
import os
import re
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import daemons                                          # noqa: E402
from topovalid.dbio import Db                                          # noqa: E402
from topovalid.models import Mode, PortVerdict                         # noqa: E402
from topovalid.telemetry import Telemetry                              # noqa: E402

from tests.test_topovalid import APPL_E4, cfg, mk_intent               # noqa: E402

PKG = os.path.join(os.path.dirname(__file__), "..", "topovalid")


def _source(name):
    with open(os.path.join(PKG, name)) as fh:
        return fh.read()


# ------------------------------------------------------------------ P0-1
class TableCacheTests(unittest.TestCase):
    def test_one_table_object_per_connection_and_name(self):
        built = []

        class Table:
            def __init__(self, conn, name):
                built.append((conn, name))

        db = Db.__new__(Db)                       # no live swsscommon: only the cache is under test
        db.s = types.SimpleNamespace(Table=Table)
        db._tables = {}
        state, appl = object(), object()
        a = db.table(state, "T")
        self.assertIs(db.table(state, "T"), a)
        self.assertIsNot(db.table(appl, "T"), a)          # same name, other database
        self.assertIsNot(db.table(state, "U"), a)         # same database, other name
        self.assertEqual(len(built), 3)

    def test_dbio_and_assured_build_a_table_in_one_place_only(self):
        self.assertEqual(len(re.findall(r"\.Table\(", _source("dbio.py"))), 1)
        self.assertEqual(len(re.findall(r"\.Table\(", _source("assured.py"))), 0)


# ------------------------------------------------------------------ P0-2 .. P0-4 (the engine loop)
class _Stop(BaseException):
    """Raised by the scripted select() to leave the daemon's endless loop."""


class _Sst:
    def __init__(self):
        self.q = []

    def hasData(self):                 # noqa: N802 (swsscommon name)
        return bool(self.q)

    def pop(self):
        return self.q.pop(0)


class FakeDb:
    """In-memory stand-in for dbio.Db with counters, driven by a script of select() steps."""
    OBJECT = 0

    def __init__(self, script):
        self.appl, self.config, self.state, self.counters = "APPL", "CONFIG", "STATE", "COUNTERS"
        self.data = {}                  # (conn, table) -> {key: {field: value}}
        self.reads = 0
        self.scans = 0
        self.ssts = {}
        outer = self

        class Select:
            OBJECT = FakeDb.OBJECT
            TIMEOUT = 1

            def select(self, _ms):
                if not script:
                    raise _Stop()
                script.pop(0)()
                return Select.OBJECT, None

        self.s = types.SimpleNamespace(Select=Select)
        self.outer = outer

    def put(self, conn, table, key, fields):
        self.data.setdefault((conn, table), {})[key] = dict(fields)

    def get_all(self, conn, table, key):
        self.reads += 1
        return dict(self.data.get((conn, table), {}).get(key, {}))

    def keys(self, conn, table):
        self.scans += 1
        return list(self.data.get((conn, table), {}))

    def subscribe(self, _sel, conn, table):
        return self.ssts.setdefault((conn, table), _Sst())

    def drain(self, sst):
        while sst.hasData():
            key, op, fvs = sst.pop()
            yield key, op, dict(fvs)


class FakeWriter:
    sets = []

    def __init__(self, _db):
        pass

    def set(self, table, key, fields):
        FakeWriter.sets.append((table, key))

    def delete(self, table, key):
        FakeWriter.sets.append((table, key, "del"))


class EngineLoopTests(unittest.TestCase):
    def setUp(self):
        self._db, self._w = daemons.Db, daemons.StateWriter
        FakeWriter.sets = []
        self.snap = {}

    def tearDown(self):
        daemons.Db, daemons.StateWriter = self._db, self._w

    def _run(self, steps):
        script = list(steps)
        db = FakeDb(script)
        db.put(db.state, "TOPOVALID_INTENT_STATE", "Ethernet4",
               {"valid": "true", "waived": "false", "canonical": json.dumps(cfg())})
        db.put(db.appl, "LLDP_ENTRY_TABLE", "Ethernet4", APPL_E4)
        daemons.Db = lambda: db
        daemons.StateWriter = FakeWriter
        self.db = db
        return db

    def _event(self, db, **over):
        row = dict(APPL_E4)
        row.update(over)
        db.put(db.appl, "LLDP_ENTRY_TABLE", "Ethernet4", row)
        db.ssts[(db.appl, "LLDP_ENTRY_TABLE")].q.append(("Ethernet4", "SET", list(row.items())))

    def test_age_only_refreshes_cost_one_read_each_and_no_write_and_no_scan(self):
        steps, holder = [], {}

        def first():
            holder["start"] = (holder["db"].reads, holder["db"].scans, len(FakeWriter.sets))
            self._event(holder["db"], lldp_rem_time_mark="1001")

        def again(n):
            return lambda: self._event(holder["db"], lldp_rem_time_mark=str(1001 + n))

        def snap():
            holder["end"] = (holder["db"].reads, holder["db"].scans, len(FakeWriter.sets))

        steps = [first] + [again(n) for n in range(1, 5)] + [snap]
        db = self._run(steps)
        holder["db"] = db
        with self.assertRaises(_Stop):
            daemons.engined("adjacency")
        r0, s0, w0 = holder["start"]
        r1, s1, w1 = holder["end"]
        self.assertEqual(r1 - r0, 5)         # one cached-handle read of the LLDP row per event
        self.assertEqual(s1 - s0, 0)         # no KEYS: intent and LAG members come from the cache
        self.assertEqual(w1 - w0, 0)         # time_mark only: the digest is unchanged

    def test_a_real_change_is_evaluated_and_written_once(self):
        holder = {}

        def change():
            holder["start"] = len(FakeWriter.sets)
            self._event(holder["db"], lldp_rem_chassis_id="aa:bb:cc:dd:ee:ff")

        def snap():
            holder["end"] = len(FakeWriter.sets)

        db = self._run([change, snap])
        holder["db"] = db
        with self.assertRaises(_Stop):
            daemons.engined("adjacency")
        self.assertEqual(holder["end"] - holder["start"], 1)
        self.assertEqual(FakeWriter.sets[-1], ("TOPOVALID_ENGINE_RESULT", "Ethernet4|adjacency"))

    def test_an_intent_event_reloads_the_cache(self):
        holder = {}

        def intent():
            holder["start"] = holder["db"].scans
            holder["db"].ssts[(holder["db"].state, "TOPOVALID_INTENT_STATE")].q.append(
                ("Ethernet4", "SET", [("valid", "true")]))

        def snap():
            holder["end"] = holder["db"].scans

        db = self._run([intent, snap])
        holder["db"] = db
        with self.assertRaises(_Stop):
            daemons.engined("adjacency")
        self.assertGreater(holder["end"] - holder["start"], 0)     # the one place that scans


# ------------------------------------------------------------------ P0-3, P0-6 (source structure)
class StructureTests(unittest.TestCase):
    def test_lldp_entry_table_is_scanned_once_at_start_only(self):
        src = _source("daemons.py")
        self.assertEqual(len(re.findall(r'keys\(db\.appl, "LLDP_ENTRY_TABLE"\)', src)), 1)

    def test_mitigationd_does_not_read_the_global_row_every_second(self):
        src = _source("daemons.py")
        body = src[src.index("def mitigationd"):src.index("def _log_mode")]
        loop = body[body.index("while True:"):]
        self.assertNotIn("read_global(", loop)
        self.assertIn("parse_global(row)", loop)
        self.assertIn("SAFETY_SECS", loop)

    def test_the_loops_keep_a_safety_pass(self):
        src = _source("daemons.py")
        self.assertIn("SAFETY_SECS = 30.0", src)
        self.assertIn("HEARTBEAT_SECS = 30.0", src)

    def test_parse_global_is_the_pure_half_of_read_global(self):
        c = daemons.parse_global({"mode": "operator-override", "override_ack": "true", "hold_secs": "7"})
        self.assertEqual(c.mode, Mode.OVERRIDE)
        self.assertEqual(c.hold_secs, 7.0)
        self.assertEqual(daemons.parse_global({}).mode, Mode.MONITOR)


# ------------------------------------------------------------------ P0-5
class Ev:
    def __init__(self):
        self.seen = []

    def emit(self, name, port, **params):
        self.seen.append((name, port))


class Rec:
    def __init__(self):
        self.sets, self.dels = [], []

    def set(self, table, key, fields):
        self.sets.append((table, key, dict(fields)))

    def delete(self, table, key):
        self.dels.append((table, key))


def _publish(t, now, verdict=PortVerdict.MATCH):
    t.publish("Ethernet4", verdict, [] if verdict == PortVerdict.MATCH else ["chassis_id"], [],
              mk_intent(), {}, "IDLE", "", "monitor", now)


class HeartbeatTests(unittest.TestCase):
    def test_no_heartbeat_writes_every_time_as_before(self):
        w = Rec()
        t = Telemetry(w, Ev())
        _publish(t, 100.0)
        _publish(t, 101.0)
        self.assertEqual(len(w.sets), 2)

    def test_unchanged_row_is_not_rewritten_inside_the_heartbeat(self):
        w = Rec()
        t = Telemetry(w, Ev(), heartbeat=30.0)
        _publish(t, 100.0)
        _publish(t, 105.0)
        _publish(t, 129.0)
        self.assertEqual(len(w.sets), 1)

    def test_last_update_is_refreshed_once_per_heartbeat(self):
        w = Rec()
        t = Telemetry(w, Ev(), heartbeat=30.0)
        _publish(t, 100.0)
        _publish(t, 131.0)
        self.assertEqual(len(w.sets), 2)
        self.assertEqual(w.sets[1][2]["last_update"], "131")

    def test_a_changed_row_is_written_at_once(self):
        w = Rec()
        ev = Ev()
        t = Telemetry(w, ev, heartbeat=30.0)
        _publish(t, 100.0)
        _publish(t, 101.0, PortVerdict.MISMATCH)
        self.assertEqual(len(w.sets), 2)
        self.assertEqual(w.sets[1][2]["status"], "MISMATCH")
        self.assertIn(("topology-mismatch", "Ethernet4"), ev.seen)      # the event is not delayed

    def test_a_dropped_port_is_written_again_when_it_returns(self):
        w = Rec()
        t = Telemetry(w, Ev(), heartbeat=30.0)
        _publish(t, 100.0)
        t.drop("Ethernet4")
        _publish(t, 101.0)
        self.assertEqual(len(w.sets), 2)
        self.assertIn(("TOPOLOGY_VALIDATION_TABLE", "Ethernet4"), w.dels)


if __name__ == "__main__":
    unittest.main()
