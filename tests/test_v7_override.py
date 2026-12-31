"""v7: the three modes, and operator-override's temporary shutdown of mismatching ports.

Layers
  controller  mitigation.py  (decides, requests, never writes CONFIG_DB)
  assured    assurance.py    (rules E1..E8; the only writer, through confwriter)
  rig         both wired together over in-memory stand-ins for the databases

STATUS: written, NOT run by the author (no SONiC image, no test run was requested).
Run:  cd src && python3 -m unittest tests.test_v7_override
"""
import glob
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import daemons, telemetry                                     # noqa: E402
from topovalid.confwriter import ConfigWriter                                # noqa: E402
from topovalid.assurance import OWNED, Assurance                               # noqa: E402
from topovalid.mitigation import (ADVISED, ESCALATED, HELD, HOLDING,  # noqa: E402
                                  PROBING, OBSERVED, MitigationConfig,
                                  MitigationController, hold_seconds)
from topovalid.models import Mode, PortVerdict                               # noqa: E402

from tests.test_topovalid import Fake, mk_intent                             # noqa: E402

HERE = os.path.dirname(__file__)
PKG = os.path.join(HERE, "..", "topovalid")
YANG = os.path.join(HERE, "..", "..", "yang")
P = "Ethernet4"
MISMATCH, MATCH = PortVerdict.MISMATCH, PortVerdict.MATCH


# ---------------------------------------------------------------------------- rig
class Rig:
    """Controller + assured over fake databases.

    The rig plays the role of Redis subscriptions (pump) and of portmgrd (auto_apply:
    an admin_status written to CONFIG_DB shows up in APPL_DB immediately; set it False
    to hold the confirmation back)."""

    def __init__(self, mode=Mode.OVERRIDE, ack="true", intent=True, ports=(P,),
                 auto_apply=True, glob_extra=None, **cfgkw):
        self.fk = Fake()
        self.auto_apply = auto_apply
        self.glob = {"mode": mode.value, "override_ack": ack}
        self.glob.update(glob_extra or {})
        self.declared = {p for p in ports if intent}      # an explicit TOPOLOGY_INTENT entry
        self.cfg_admin = {p: "up" for p in ports}       # CONFIG_DB PORT admin_status
        self.applied = dict(self.cfg_admin)             # APPL_DB PORT_TABLE admin_status
        self.acks, self.lag = {}, set()                 # STATE_DB rows (the hold record), LAG members
        self.writes = []                                # ("admin", port, value): the only CONFIG_DB write
        self.rows_at_write = []                         # (value, state of the port's row at that moment)
        self.intents = {p: mk_intent(p) for p in ports}
        kw = dict(mode=mode, confirm_count=3, confirm_secs=5, release_count=2,
                  hold_secs=20, hold_backoff=2, hold_max_secs=300, probe_secs=45, hold_max_cycles=3)
        kw.update(cfgkw)
        self.ctl = MitigationController(MitigationConfig(**kw), self.fk, self.fk, self.fk,
                                        mono=self.mono)
        self.ctl.total_ports = 20
        self.enf = Assurance(self, self, self, self, self.mono, self.fk)
        self._seen_req, self._seen_ack = {}, {}

    # time
    def mono(self):
        return self.fk.t - 950.0

    def step(self, dt=1.0):
        self.fk.t += dt
        self.enf.tick()
        self.ctl.tick()
        self.pump()

    def run(self, secs):
        for _ in range(int(secs)):
            self.step(1.0)

    # verdicts
    def verdict(self, v, port=P, n=1, dt=3.0, failed=("chassis_id",), fresh=True):
        for _ in range(n):
            self.fk.t += dt
            self.ctl.on_verdict(port, v, self.intents[port], list(failed), fresh)
            self.enf.tick()
            self.pump()

    # redis stand-ins
    def pump(self):
        for _ in range(10):                             # until nothing changes
            changed = False
            for port, rec in list(self.fk.saved.items()):
                if self._seen_req.get(port) != rec:
                    self._seen_req[port] = dict(rec)
                    self.enf.on_mitigation(port, "SET", rec)
                    changed = True
            for port in [p for p in self._seen_req if p not in self.fk.saved]:
                del self._seen_req[port]
                self.enf.on_mitigation(port, "DEL", {})
                changed = True
            for port, ack in list(self.acks.items()):
                if self._seen_ack.get(port) != ack:
                    self._seen_ack[port] = dict(ack)
                    self.ctl.on_ack(port, ack["state"], ack.get("reason", ""), ack.get("episode_id", ""))
                    changed = True
            for port in [p for p in self._seen_ack if p not in self.acks]:
                del self._seen_ack[port]
            if not changed:
                return

    # View
    def global_cfg(self): return dict(self.glob)
    def intent_declared(self, port): return port in self.declared
    def port_admin(self, port): return self.cfg_admin.get(port, "")
    def lag_member(self, port): return port in self.lag
    # Writer
    def set_admin(self, port, value):
        assert value in ("up", "down")
        self.writes.append(("admin", port, value))
        self.rows_at_write.append((value, self.acks.get(port, {}).get("state")))
        self.cfg_admin[port] = value
        if self.auto_apply:
            self.applied[port] = value

    # Acks
    def save(self, port, fields): self.acks[port] = dict(fields)
    def delete(self, port): self.acks.pop(port, None)
    def keys(self): return list(self.acks)
    def rows(self): return {k: dict(v) for k, v in self.acks.items()}
    # Applied
    def admin(self, port): return self.applied.get(port, "")


def rig(**kw):
    return Rig(**kw)


def owned(r, port=P):
    """The ownership predicate of HLD Appendix D: the port's STATE_DB row is HOLDING or HELD."""
    return r.acks.get(port, {}).get("state") in OWNED


def to_held(r, port=P):
    """Drive a rig through confirmation until the port is HELD."""
    r.verdict(MISMATCH, port=port, n=3)
    r.step(1)
    return r


def req(r, port=P, **over):
    f = {"request": "hold", "hold_secs": "20", "hold_cycle": "1", "episode_id": "ep-9",
         "lease_expires": "%.0f" % (r.fk.t + 60)}
    f.update(over)
    return f


# ------------------------------------------------------------ the three modes
class ModeTests(unittest.TestCase):
    def test_monitor_shows_observed_and_never_requests(self):
        r = rig(mode=Mode.MONITOR)
        r.verdict(MISMATCH, n=3)
        m = r.ctl.ports[P]
        self.assertEqual(m.state, OBSERVED)
        self.assertEqual(m.request, "")
        self.assertEqual(r.fk.saved[P]["advertised"], "false")
        self.assertEqual(r.fk.saved[P]["would_hold"], "true")
        self.assertEqual(r.writes, [])

    def test_advisory_treats_hold_as_advise_and_writes_nothing(self):
        r = rig(mode=Mode.ADVISORY)
        r.verdict(MISMATCH, n=3)
        self.assertEqual(r.ctl.ports[P].state, ADVISED)
        self.assertEqual(r.fk.saved[P]["request"], "")
        self.assertEqual(r.writes, [])
        self.assertEqual(r.cfg_admin[P], "up")

    def test_override_takes_a_hold_port_down(self):
        r = rig()
        r.verdict(MISMATCH, n=3)
        self.assertEqual(r.ctl.ports[P].state, HOLDING)
        self.assertEqual(r.fk.saved[P]["request"], "hold")
        self.assertEqual(r.cfg_admin[P], "down")

    def test_override_on_an_excluded_port_stays_advised_and_never_writes(self):
        r = rig(hold_exclude=frozenset({P}))
        r.verdict(MISMATCH, n=3)
        self.assertEqual(r.ctl.ports[P].state, ADVISED)
        self.assertEqual(r.fk.saved[P]["request"], "")
        self.assertEqual(r.writes, [])

    def test_attribute_only_mismatch_never_holds(self):
        r = rig()
        r.verdict(MISMATCH, n=3, failed=("pvid",))
        self.assertEqual(r.ctl.ports[P].state, ADVISED)
        self.assertEqual(r.writes, [])

    def test_override_without_ack_is_downgraded_by_the_daemon(self):
        class Db:
            config = "cfg"

            def get_all(self, conn, table, key):
                return {"mode": "operator-override"}
        self.assertEqual(daemons.read_global(Db()).mode, Mode.ADVISORY)

        class Db2(Db):
            def get_all(self, conn, table, key):
                return {"mode": "operator-override", "override_ack": "true", "hold_secs": "30",
                        "hold_exclude@": "Ethernet0,Ethernet8", "hold_checks@": "port_id",
                        "escalation": "quarantine", "hold_max_cycles": "4"}
        c = daemons.read_global(Db2())
        self.assertEqual(c.mode, Mode.OVERRIDE)
        self.assertEqual((c.hold_secs, c.hold_max_cycles, c.escalation), (30.0, 4, "quarantine"))
        self.assertEqual(c.hold_exclude, frozenset({"Ethernet0", "Ethernet8"}))
        self.assertEqual(c.hold_checks, ("port_id",))

    def test_mode_enum(self):
        self.assertEqual(Mode("operator-override"), Mode.OVERRIDE)
        with self.assertRaises(ValueError):
            Mode("enforce")


# ----------------------------------------------------------- the hold cycle
class HoldCycleTests(unittest.TestCase):
    def test_full_cycle_order_of_writes(self):
        r = rig()
        r.verdict(MISMATCH, n=3)
        r.step(1)                                            # APPL_DB confirms -> HELD
        self.assertEqual(r.ctl.ports[P].state, HELD)
        self.assertEqual(r.acks[P]["state"], "HELD")
        self.assertEqual(r.acks[P]["episode_id"], r.enf.holds[P].episode)
        self.assertEqual(r.rows_at_write[0], ("down", "HOLDING"))      # E5: the row first, then down
        r.run(23)                                            # timer expires
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertEqual(r.ctl.ports[P].state, PROBING)
        # one CONFIG_DB field, two writes; the row outlives the up until APPL_DB confirms
        self.assertEqual(r.writes, [("admin", P, "down"), ("admin", P, "up")])
        self.assertEqual(r.rows_at_write[1], ("up", "HELD"))

    def test_timer_starts_only_after_appl_db_confirms(self):
        r = rig(auto_apply=False)
        r.verdict(MISMATCH, n=3)
        r.run(8)                                             # confirm_wait is 10
        self.assertEqual(r.ctl.ports[P].state, HOLDING)      # never HELD: not confirmed yet
        self.assertEqual(r.enf.holds[P].phase, "applying")
        r.applied[P] = "down"                                # portmgrd catches up
        r.step(1)
        self.assertEqual(r.ctl.ports[P].state, HELD)
        self.assertGreaterEqual(r.enf.holds[P].deadline - r.mono(), 19.0)

    def test_unconfirmed_hold_is_given_up(self):
        r = rig(auto_apply=False)
        r.verdict(MISMATCH, n=3)
        r.run(12)                                            # beyond confirm_wait
        self.assertEqual(r.cfg_admin[P], "up")                   # restored
        self.assertEqual(r.acks[P]["state"], "REFUSED")
        self.assertEqual(r.acks[P]["reason"], "no-confirm")

    def test_probe_rehold_is_fast_and_backs_off(self):
        r = rig()
        to_held(r)
        r.run(23)
        self.assertEqual(r.ctl.ports[P].state, PROBING)
        r.verdict(MISMATCH, n=1, dt=1)                       # fresh neighbor, still wrong
        self.assertEqual(r.ctl.ports[P].cycle, 2)            # no new confirm wait
        self.assertEqual(r.ctl.ports[P].hold_secs, 40)
        self.assertEqual(r.cfg_admin[P], "down")

    def test_stale_lldp_entry_is_not_evidence(self):
        r = rig()
        to_held(r)
        r.run(23)
        r.verdict(MATCH, n=3, dt=1, fresh=False)             # stale entry of the old neighbor
        self.assertEqual(r.ctl.ports[P].state, PROBING)
        r.verdict(MATCH, n=2, dt=1, fresh=True)
        self.assertNotIn(P, r.ctl.ports)                     # recovered
        self.assertNotIn(P, r.fk.saved)

    def test_freshness_arithmetic(self):
        r = rig()
        to_held(r)
        r.run(23)
        self.assertTrue(r.ctl.is_fresh(P, 1.0))
        r.fk.t += 10
        self.assertTrue(r.ctl.is_fresh(P, 10.0))
        self.assertFalse(r.ctl.is_fresh(P, 300.0))
        self.assertFalse(r.ctl.is_fresh(P, None))

    def test_no_neighbor_after_probe_window_ends_the_episode(self):
        r = rig()
        to_held(r)
        r.run(23)
        r.run(46)
        self.assertNotIn(P, r.ctl.ports)

    def test_backoff_arithmetic(self):
        c = MitigationConfig(hold_secs=20, hold_backoff=2, hold_max_secs=100)
        self.assertEqual([hold_seconds(c, n) for n in (1, 2, 3, 4, 5)], [20, 40, 80, 100, 100])

    def test_escalation_release_leaves_port_up(self):
        r = rig(hold_max_cycles=2, escalation="release")
        to_held(r)
        for _ in range(2):
            r.run(int(r.ctl.ports[P].hold_secs) + 3)
            r.verdict(MISMATCH, n=1, dt=1)
        self.assertEqual(r.ctl.ports[P].state, ESCALATED)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertIn("hold-escalated", [e[0] for e in r.fk.events])

    def test_escalation_quarantine_holds_until_released_by_operator(self):
        r = rig(hold_max_cycles=1, escalation="quarantine",
                glob_extra={"escalation": "quarantine"})
        to_held(r)
        r.run(23)
        r.verdict(MISMATCH, n=1, dt=1)                       # cycle limit reached
        r.step(1)
        m = r.ctl.ports[P]
        self.assertTrue(m.quarantine)
        self.assertEqual(r.cfg_admin[P], "down")
        r.run(400)                                           # no timer
        self.assertEqual(r.cfg_admin[P], "down")
        self.assertEqual(r.enf.holds[P].hold_secs, 0)

    def test_withdrawn_record_releases_a_held_port(self):
        r = rig()
        to_held(r)
        r.intents[P] = None
        r.ctl.on_verdict(P, MISMATCH, None, ["chassis_id"])  # intent removed
        r.pump()
        r.run(2)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertFalse(owned(r))


# -------------------------------------------------- mode changes during a hold
class ModeChangeTests(unittest.TestCase):
    def test_leaving_override_releases_every_held_port(self):
        r = rig()
        to_held(r)
        r.ctl.cfg.mode = Mode.ADVISORY
        r.glob.update(mode="advisory", override_ack="false")
        r.run(3)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertFalse(owned(r))
        self.assertEqual(r.ctl.ports[P].state, ADVISED)

    def test_ack_withdrawn_releases_even_if_mode_stays(self):
        r = rig()
        to_held(r)
        r.glob["override_ack"] = "false"
        r.run(3)
        self.assertEqual(r.cfg_admin[P], "up")

    def test_override_to_monitor_goes_back_to_observed(self):
        r = rig()
        to_held(r)
        r.ctl.cfg.mode = Mode.MONITOR
        r.glob.update(mode="monitor", override_ack="false")
        r.run(3)
        self.assertEqual(r.ctl.ports[P].state, OBSERVED)
        self.assertEqual(r.cfg_admin[P], "up")


# ------------------------------------------------------- operator dominance
class OperatorDominanceTests(unittest.TestCase):
    def test_operator_write_during_hold_supersedes(self):
        r = rig()
        to_held(r)
        writes_before = len(r.writes)
        r.cfg_admin[P] = "up"                                    # operator: config interface startup
        r.enf.on_port_event(P)
        r.pump()
        self.assertFalse(owned(r))
        self.assertEqual(r.acks[P]["state"], "SUPERSEDED")
        self.assertEqual(r.ctl.ports[P].state, ADVISED)
        self.assertTrue(r.ctl.ports[P].latched)
        # assured did not fight back: it wrote nothing at all (no record to remove either)
        self.assertEqual(r.writes[writes_before:], [])
        r.verdict(MISMATCH, n=5)
        self.assertEqual(r.cfg_admin[P], "up")                   # not held again

    def test_echo_of_own_write_is_not_a_supersede(self):
        r = rig()
        to_held(r)
        r.enf.on_port_event(P)
        self.assertEqual(r.enf.holds[P].phase, "held")

    def test_operator_reset_clears_the_latch(self):
        r = rig()
        to_held(r)
        r.cfg_admin[P] = "up"
        r.enf.on_port_event(P)
        r.pump()
        r.ctl.reset()
        self.assertNotIn(P, r.ctl.ports)
        r.verdict(MISMATCH, n=3)
        self.assertEqual(r.ctl.ports[P].state, HOLDING)

    def test_known_limit_same_value_write_is_indistinguishable(self):
        r = rig()
        to_held(r)
        r.cfg_admin[P] = "down"                                  # operator also writes down
        r.enf.on_port_event(P)
        self.assertEqual(r.enf.holds[P].phase, "held")       # documented limitation (HLD 14)


# ---------------------------------------------------------- assured rules
class AssuranceRuleTests(unittest.TestCase):
    def refused(self, r, why, **over):
        r.enf.on_mitigation(P, "SET", req(r, **over))
        self.assertEqual(r.acks[P]["state"], "REFUSED", r.acks.get(P))
        self.assertEqual(r.acks[P]["reason"], why)
        self.assertEqual(r.writes, [], "a refused request must not write anything")

    def test_e3_mode_is_read_from_config_db_not_from_the_request(self):
        r = rig(mode=Mode.ADVISORY, ack="false")
        self.refused(r, "mode")

    def test_e3_ack_missing(self):
        r = rig(ack="false")
        self.refused(r, "mode")

    def test_e3_the_port_must_have_an_explicit_intent_in_config_db(self):
        r = rig(intent=False)
        self.refused(r, "no-intent")

    def test_e4_operator_admin_must_be_up(self):
        r = rig()
        r.cfg_admin[P] = "down"
        self.refused(r, "operator-admin-not-up")

    def test_exclude_list(self):
        r = rig(glob_extra={"hold_exclude@": "Ethernet4"})
        self.refused(r, "excluded")

    def test_lag_member_is_always_refused(self):
        r = rig()
        r.lag.add(P)
        self.refused(r, "lag-member")
        r2 = rig(glob_extra={"hold_lag_members": "true"})   # the knob no longer exists: ignored
        r2.lag.add(P)
        self.refused(r2, "lag-member")
        self.assertNotIn("hold_lag_members", open(os.path.join(YANG, "sonic-topovalid.yang")).read()
                         if os.path.isdir(YANG) else "")

    def test_hold_max_ports(self):
        r = rig(ports=(P, "Ethernet8"))
        r.enf.on_mitigation(P, "SET", req(r))
        r.writes.clear()
        r.enf.on_mitigation("Ethernet8", "SET", req(r, episode_id="ep-10"))
        self.assertEqual(r.acks["Ethernet8"]["reason"], "hold-limit")
        self.assertEqual(r.writes, [])

    def test_unbounded_hold_needs_quarantine_policy(self):
        r = rig()
        self.refused(r, "unbounded-hold-not-allowed", hold_secs="0")

    def test_stale_request_is_refused(self):
        r = rig()
        self.refused(r, "stale-request", lease_expires="%.0f" % (r.fk.t - 5))

    def test_hold_secs_is_clamped_to_hold_max_secs(self):
        r = rig(glob_extra={"hold_max_secs": "60"})
        r.enf.on_mitigation(P, "SET", req(r, hold_secs="3000"))
        r.step(1)
        self.assertEqual(r.enf.holds[P].hold_secs, 60.0)

    def test_duplicate_request_is_idempotent(self):
        r = rig()
        r.enf.on_mitigation(P, "SET", req(r))
        n = len(r.writes)
        for _ in range(3):                                   # lease renewals re-publish the record
            r.enf.on_mitigation(P, "SET", req(r))
        self.assertEqual(len(r.writes), n)

    def test_release_request_and_delete_both_release(self):
        for how in ("request", "delete"):
            r = rig()
            r.enf.on_mitigation(P, "SET", req(r))
            r.step(1)
            if how == "request":
                r.enf.on_mitigation(P, "SET", req(r, request="release"))
            else:
                r.enf.on_mitigation(P, "DEL", {})
            r.step(1)
            self.assertEqual(r.cfg_admin[P], "up", how)
            self.assertFalse(owned(r), how)

    def test_release_is_retried_until_appl_db_shows_up(self):
        r = rig(auto_apply=False)
        r.enf.on_mitigation(P, "SET", req(r))
        r.applied[P] = "down"
        r.step(1)
        r.enf.on_mitigation(P, "DEL", {})
        r.writes.clear()
        r.run(12)                                            # APPL_DB never shows up
        self.assertIn(("admin", P, "up"), r.writes)          # the write was repeated
        self.assertTrue(owned(r))                            # row kept: the port is still explained
        r.applied[P] = "up"
        r.step(1)
        self.assertFalse(owned(r))

    def test_e7_shutdown_restores_everything(self):
        r = rig()
        to_held(r)
        self.assertEqual(r.enf.shutdown(), 1)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertFalse(owned(r))

    def test_e8_recover_reads_the_rows_before_it_clears_them(self):
        r = rig(ports=(P, "Ethernet8", "Ethernet12"))
        r.cfg_admin[P] = "down"
        r.cfg_admin["Ethernet8"] = "down"
        r.acks[P] = {"state": "HELD", "episode_id": "ep-1"}
        r.acks["Ethernet8"] = {"state": "SUPERSEDED", "episode_id": "ep-2"}   # not owned any more
        r.acks["Ethernet12"] = {"state": "HOLDING", "episode_id": "ep-3"}     # crashed before the down
        self.assertEqual(r.enf.recover(), 2)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertEqual(r.cfg_admin["Ethernet8"], "down")       # not topovalid's: left alone
        self.assertEqual(r.writes, [("admin", P, "up")])         # Ethernet12 was already up
        self.assertEqual(r.rows_at_write, [("up", "HELD")])      # the row was still there when it mattered
        self.assertEqual(r.acks, {})                             # and all rows are forgotten afterwards

    def test_crash_between_row_and_down_leaves_an_explained_port(self):
        """E5: the row first.  A crash after the HOLDING row, before admin down, leaves a row
        for a port that is still up; recover() clears it and writes nothing."""
        r = rig()
        r.acks[P] = {"state": "HOLDING", "episode_id": "ep-1"}
        self.assertEqual(r.enf.recover(), 1)
        self.assertEqual(r.cfg_admin[P], "up")
        self.assertEqual(r.writes, [])
        self.assertEqual(r.acks, {})

    def test_mitigationd_ignores_the_holding_row(self):
        """The new HOLDING state is an assured-internal step: the controller keeps waiting
        for HELD, REFUSED or SUPERSEDED."""
        r = rig()
        r.verdict(MISMATCH, n=3)
        before = (r.ctl.ports[P].state, r.ctl.ports[P].latched)
        self.assertEqual(before[0], HOLDING)
        r.ctl.on_ack(P, "HOLDING", "", r.enf.holds[P].episode)
        self.assertEqual((r.ctl.ports[P].state, r.ctl.ports[P].latched), before)

    def test_restore_value_is_always_up(self):
        r = rig()
        to_held(r)
        r.enf.on_mitigation(P, "DEL", {})
        r.step(1)
        self.assertEqual([w[2] for w in r.writes if w[0] == "admin"], ["down", "up"])


# -------------------------------------------------------------- confwriter
class FakeConn:
    def __init__(self):
        self.calls = []

    def mod_entry(self, table, key, data):
        self.calls.append(("mod", table, key, dict(data)))

    def set_entry(self, table, key, data):
        self.calls.append(("set", table, key, None if data is None else dict(data)))


class ConfigWriterTests(unittest.TestCase):
    def setUp(self):
        self.c = FakeConn()
        self.w = ConfigWriter(self.c)

    def test_allowed_writes(self):
        self.w.set_admin(P, "down")
        self.w.set_admin(P, "up")
        self.assertEqual(self.c.calls, [("mod", "PORT", P, {"admin_status": "down"}),
                                        ("mod", "PORT", P, {"admin_status": "up"})])
        self.assertFalse(hasattr(self.w, "put_record") or hasattr(self.w, "del_record"))

    def test_closed_vocabulary(self):
        for bad in (lambda: self.w.set_admin(P, "shutdown"),
                    lambda: self.w.set_admin(P, ""),
                    lambda: self.w.set_admin("PortChannel1", "down"),
                    lambda: self.w.set_admin("PORT|Ethernet4", "down"),
                    lambda: self.w.set_admin("", "down")):
            with self.assertRaises(ValueError):
                bad()
        self.assertEqual(self.c.calls, [])

    def test_only_confwriter_calls_the_generic_write_api(self):
        offenders = []
        for path in glob.glob(os.path.join(PKG, "**", "*.py"), recursive=True):
            if os.path.basename(path) == "confwriter.py":
                continue
            if re.search(r"\b(set_entry|mod_entry)\(", open(path).read()):
                offenders.append(os.path.basename(path))
        self.assertEqual(offenders, [])

    def test_only_assured_imports_confwriter(self):
        users = []
        for path in glob.glob(os.path.join(PKG, "**", "*.py"), recursive=True):
            if re.search(r"^\s*(from\s+\.?(topovalid\.)?confwriter\s+import|import\s+.*confwriter)",
                         open(path).read(), re.M):
                users.append(os.path.basename(path))
        self.assertEqual(sorted(users), ["assured.py"])
        # daemons.py reaches assured lazily, by module name only
        self.assertIn("from .assured import assured", open(os.path.join(PKG, "daemons.py")).read())

    def test_mitigation_and_assured_logic_import_no_db_module(self):
        for name in ("mitigation.py", "assurance.py"):
            src = open(os.path.join(PKG, name)).read()
            self.assertNotRegex(src, r"swsscommon|from \.dbio|import dbio|ConfigDBConnector", name)


# ---------------------------------------------------------- limits / systemic
class LimitTests(unittest.TestCase):
    def test_hold_max_ports_in_controller_falls_back_to_advice(self):
        r = rig(ports=(P, "Ethernet8"), hold_max_ports=1)
        r.verdict(MISMATCH, port=P, n=3)
        r.verdict(MISMATCH, port="Ethernet8", n=3)
        self.assertEqual(r.ctl.ports[P].state, HOLDING)
        self.assertEqual(r.ctl.ports["Ethernet8"].state, ADVISED)
        self.assertEqual(r.cfg_admin["Ethernet8"], "up")

    def test_systemic_guard_blocks_holds(self):
        ports = tuple("Ethernet%d" % (4 * i) for i in range(1, 6))
        r = rig(ports=ports, systemic_pct=25, systemic_min_ports=4)
        r.ctl.total_ports = 8
        for p in ports:
            r.verdict(MISMATCH, port=p, n=3)
        held = [p for p in ports if r.ctl.ports[p].state in (HOLDING, HELD)]
        self.assertLessEqual(len(held), 1)                    # at most the first, before the guard trips
        self.assertTrue(r.ctl.suspect)

    def test_excluded_port_is_alarm_only(self):
        r = rig(hold_exclude=frozenset({P}))
        r.verdict(MISMATCH, n=3)
        self.assertEqual(r.ctl.ports[P].state, ADVISED)
        self.assertEqual(r.writes, [])

    def test_restart_deletes_leftover_records(self):
        r = rig()
        to_held(r)
        n = r.ctl.recover({P: dict(r.fk.saved[P])})
        self.assertEqual(n, 1)
        self.assertNotIn(P, r.fk.saved)


# ---------------------------------------------------------------- telemetry
class TelemetryTests(unittest.TestCase):
    def test_owned_port_fields(self):
        f = telemetry.override_fields(
            {"state": "HELD", "since": "1000", "expires_at": "1020", "cycle": "1"},
            "down", "down", {"hold_cycle": "1"})
        self.assertEqual(f["admin_status"], "down")               # applied value, from APPL_DB
        self.assertEqual(f["admin_status_owner"], "topovalid")
        self.assertEqual(f["admin_status_operator"], "up")
        self.assertEqual((f["override_state"], f["hold_expires_at"], f["hold_cycle"]), ("HELD", "1020", "1"))

    def test_operator_owned_port_fields(self):
        f = telemetry.override_fields({}, "up", "up", {})
        self.assertEqual((f["admin_status_owner"], f["admin_status_operator"], f["override_state"]),
                         ("operator", "up", ""))

    def test_admin_status_never_comes_from_the_request(self):
        # config says down, APPL_DB still says up: the table must report what was applied
        f = telemetry.override_fields({"state": "HOLDING"}, "up", "down", {})
        self.assertEqual(f["admin_status"], "up")
        self.assertEqual(f["admin_status_owner"], "topovalid")      # HOLDING already owns the port

    def test_a_closed_row_does_not_own_the_port(self):
        for state in ("RELEASED", "REFUSED", "SUPERSEDED"):
            f = telemetry.override_fields({"state": state}, "up", "up", {})
            self.assertEqual(f["admin_status_owner"], "operator", state)


# -------------------------------------------------------------------- schema
class SchemaTests(unittest.TestCase):
    def setUp(self):
        if not os.path.isdir(YANG):             # in the sonic-buildimage layout the YANG lives elsewhere
            self.skipTest("yang/ directory is not next to the package")
        self.y = open(os.path.join(YANG, "sonic-topovalid.yang")).read()
        self.e = open(os.path.join(YANG, "sonic-events-topovalid.yang")).read()

    def test_mode_enum_and_no_action_leaf(self):
        self.assertIn("enum operator-override;", self.y)
        self.assertNotIn("enum hold;", self.y)
        self.assertNotIn("leaf action {", self.y)
        for gone in ("enum port_down;", "enum bgp_hold;", "enum enforce;", "leaf bgp_neighbor"):
            self.assertNotIn(gone, self.y)

    def test_override_needs_ack_in_the_schema(self):
        self.assertRegex(self.y, r"must \"mode != 'operator-override' or override_ack = 'true'\"")

    def test_no_ownership_table_and_no_lag_knob(self):
        self.assertNotIn("container TOPOVALID_OVERRIDE", self.y)
        self.assertNotIn("leaf hold_lag_members", self.y)
        self.assertNotIn("operator_admin_status", self.y)

    def test_hold_events_exist(self):
        for ev in ("hold-started", "hold-released", "hold-refused", "hold-superseded", "hold-escalated"):
            self.assertIn("container %s {" % ev, self.e)


if __name__ == "__main__":
    unittest.main()
