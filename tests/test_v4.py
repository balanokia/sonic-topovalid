"""v4 (kept in v7): the advisory tier is config-neutral.

In monitor and advisory a mitigation must never make the running state diverge from the
operator / NBI / YANG view of the desired configuration, so a node or fabric restart
has nothing to undo.  Port shutdown, Rx disable and BGP shutdown are not advisory
mitigations.  These tests pin that down structurally (what the code can write) and
behaviourally (what a restart leaves behind).  v7 adds exactly one exception, the
operator-override writer, which tests/test_v7_override.py constrains in the same way:
confwriter.py is the only module that may call set_entry / mod_entry.

Status: written, NOT run by the author.
Run:  cd src && python3 -m unittest tests.test_topovalid tests.test_v3 tests.test_v4 \
          tests.test_v6_intent tests.test_v7_override
"""
import glob
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import daemons, intent as im, sfve                    # noqa: E402
from topovalid.mitigation import (ADVISED, OBSERVED,       # noqa: E402
                                  MitigationConfig, MitigationController,
                                  advice_for, is_systemic)
from topovalid.models import Mode, PortVerdict               # noqa: E402

from tests.test_topovalid import Fake, cfg, feed, make, mk_intent    # noqa: E402

HERE = os.path.dirname(__file__)
PKG = os.path.join(HERE, "..", "topovalid")
YANG = os.path.join(HERE, "..", "..", "yang")


def _source(path):
    with open(path) as fh:
        return fh.read()


class ConfigNeutralityStructureTests(unittest.TestCase):
    """I1': outside confwriter.py topovalid has no write path to CONFIG_DB / APPL_DB / the device."""

    ALLOWED_CONFIG_WRITER = "confwriter.py"

    FORBIDDEN = [
        (r"Table\([^)]*\.(config|appl)\b", "a Table handle on CONFIG_DB or APPL_DB"),
        (r"set_port_admin|set_bgp_admin|get_port_admin", "a port / BGP admin actuator"),
        (r"BGP_NEIGHBOR", "a BGP_NEIGHBOR reference"),
        (r"\b(vtysh|subprocess|os\.system|Popen)\b", "a shell or vtysh call"),
        (r"\b(set_entry|mod_entry|hset|hmset)\(", "a generic DB write call"),
    ]

    def test_no_forbidden_write_path_in_any_module(self):
        offenders = []
        for path in glob.glob(os.path.join(PKG, "**", "*.py"), recursive=True):
            for lineno, line in enumerate(_source(path).splitlines(), 1):
                code = line.split("#", 1)[0]
                if code.strip().startswith(('"""', "'''")) or not code.strip():
                    continue
                for pat, what in self.FORBIDDEN:
                    if (os.path.basename(path) == self.ALLOWED_CONFIG_WRITER
                            and "generic DB write" in what):
                        continue                    # the one closed-vocabulary writer
                    if re.search(pat, code):
                        offenders.append("%s:%d %s" % (os.path.basename(path), lineno, what))
        self.assertEqual(offenders, [])

    def test_dbio_exposes_no_actuator(self):
        src = _source(os.path.join(PKG, "dbio.py"))
        self.assertNotIn("class Actuator", src)
        # every table handle that is written goes to STATE_DB or COUNTERS_DB (P0-1: Db.table() caches them)
        written = re.findall(r"self\.db\.table\(self\.db\.(\w+)", src)
        self.assertTrue(written)
        self.assertTrue(set(written) <= {"state", "counters"}, written)

    def test_controller_takes_only_a_store_events_and_a_clock(self):
        import inspect
        params = list(inspect.signature(MitigationController.__init__).parameters)
        # v7 adds the optional monotonic clock (R7); still no config writer, no DB handle
        self.assertEqual(params, ["self", "cfg", "store", "events", "clock", "mono"])

    def test_removed_policy_actions_are_not_in_the_schema(self):
        if not os.path.isdir(YANG):
            self.skipTest("yang/ directory is not next to the package")
        y = _source(os.path.join(YANG, "sonic-topovalid.yang"))
        for gone in ("enum port_down;", "enum bgp_hold;", "enum enforce;", "leaf bgp_neighbor",
                     "leaf enforce {", "leaf probe_window", "leaf probe_backoff",
                     "leaf max_actions_per_min", "leaf fresh_slack"):
            self.assertNotIn(gone, y)
        self.assertNotIn("enum advise;", y)       # D.14: the per-port action leaf is gone
        self.assertNotIn("leaf action {", y)

    def test_removed_actions_are_rejected_in_intent(self):
        for bad in ("port_down", "bgp_hold", "rx_disable", "shutdown"):
            _, errs = im.compile_all({"Ethernet4": cfg(action=bad)})
            self.assertIn("Ethernet4", errs, bad)
        _, errs = im.compile_all({"Ethernet4": cfg(action="advise")})   # D.14: no action at all
        self.assertIn("Ethernet4", errs)

    def test_mode_enforce_no_longer_exists_and_fails_safe(self):
        with self.assertRaises(ValueError):
            Mode("enforce")

        class Db:
            config = "cfg"

            def get_all(self, conn, table, key):
                return {"mode": "enforce"}            # a leftover v3 value
        self.assertEqual(daemons.read_global(Db()).mode, Mode.MONITOR)


class RestartAndConsistencyTests(unittest.TestCase):
    """The desired state is untouched by a mitigation, and a restart leaves nothing behind."""

    def _lifecycle(self):
        config_db = {"PORT": {"Ethernet4": {"admin_status": "up"}},
                     "TOPOLOGY_INTENT": {"Ethernet4": cfg()}}
        before = repr(sorted(config_db.items()))
        c, fk = make()
        ad = mk_intent("Ethernet4")
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, ad, n=4)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)
        return config_db, before, c, fk, ad

    def test_config_is_byte_identical_through_raise_and_withdraw(self):
        config_db, before, c, fk, ad = self._lifecycle()
        feed(c, fk, "Ethernet4", PortVerdict.MATCH, ad, n=2)
        self.assertEqual(fk.saved, {})
        self.assertEqual(repr(sorted(config_db.items())), before)
        self.assertEqual(config_db["PORT"]["Ethernet4"]["admin_status"], "up")

    def test_node_restart_mid_mitigation_leaves_no_residue(self):
        config_db, before, c, fk, ad = self._lifecycle()
        crashed = dict(fk.saved)                      # controller dies with a record published
        c2, fk2 = make()
        fk2.saved.update(crashed)
        c2.recover(crashed)
        self.assertEqual(fk2.saved, {})
        self.assertEqual(repr(sorted(config_db.items())), before)

    def test_restart_while_still_miscabled_rederives_the_same_overlay(self):
        _, _, c, fk, ad = self._lifecycle()
        first = {k: v for k, v in fk.saved["Ethernet4"].items() if k in ("state", "advice", "failed_checks")}
        crashed = dict(fk.saved)
        c2, fk2 = make()
        c2.recover(crashed)
        feed(c2, fk2, "Ethernet4", PortVerdict.MISMATCH, ad, n=4)
        again = {k: v for k, v in fk2.saved["Ethernet4"].items() if k in first}
        self.assertEqual(first, again)

    def test_fabric_restart_is_irrelevant_to_the_node(self):
        # The node never waits for, or depends on, an off-box acknowledgement:
        # the same sequence of verdicts gives the same overlay with or without SFVE.
        c1, f1 = make()
        c2, f2 = make()
        ad = mk_intent("Ethernet4")
        for c, f in ((c1, f1), (c2, f2)):
            feed(c, f, "Ethernet4", PortVerdict.MISMATCH, ad, n=4)
        self.assertEqual(f1.saved["Ethernet4"]["state"], f2.saved["Ethernet4"]["state"])

    def test_expired_lease_reads_as_idle(self):
        rec = {"state": ADVISED, "lease_expires": "1000"}
        self.assertEqual(daemons._mit_state(rec, 999.0), ADVISED)
        self.assertEqual(daemons._mit_state(rec, 1001.0), "IDLE")
        self.assertEqual(daemons._mit_state({}, 5.0), "IDLE")

    def test_dead_controller_cannot_leave_a_live_overlay_behind(self):
        # no renewal after the controller stops: the record is expired within lease_secs
        c, fk = make(lease_secs=60)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, mk_intent("Ethernet4"), n=4)
        expires = float(fk.saved["Ethernet4"]["lease_expires"])
        fk.t += 61                                    # controller crashed here: nobody calls tick()
        self.assertLessEqual(expires, fk.t)
        self.assertEqual(daemons._mit_state(fk.saved["Ethernet4"], fk.t), "IDLE")


class SystemicGuardTests(unittest.TestCase):
    def test_threshold_arithmetic(self):
        self.assertFalse(is_systemic(3, 8, 25, 4))     # below the absolute floor
        self.assertTrue(is_systemic(4, 8, 25, 4))
        self.assertFalse(is_systemic(4, 100, 25, 4))   # a floor-sized, small share
        self.assertTrue(is_systemic(25, 100, 25, 4))
        self.assertFalse(is_systemic(5, 0, 25, 4))

    def test_node_summary_carries_intent_suspect(self):
        v = {"e%d" % i: PortVerdict.MISMATCH for i in range(4)}
        v.update({"e%d" % i: PortVerdict.MATCH for i in range(4, 8)})
        s = sfve.node_summary(v)
        self.assertTrue(s.intent_suspect)
        self.assertEqual(s.to_fields()["intent_suspect"], "true")
        ok = sfve.node_summary({"e1": PortVerdict.MISMATCH, "e2": PortVerdict.MATCH})
        self.assertFalse(ok.intent_suspect)

    def test_advice_text(self):
        self.assertEqual(advice_for(["port_id"]), "verify-cabling")
        self.assertEqual(advice_for(["pvid"]), "verify-config")


class WorkedExampleTests(unittest.TestCase):
    def test_monitor_to_advisory_to_recovery(self):
        c, fk = make(mode=Mode.MONITOR)
        ad = mk_intent("Ethernet4")
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, ad, n=4)
        self.assertEqual(c.ports["Ethernet4"].state, OBSERVED)
        c.cfg.mode = Mode.ADVISORY
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, ad, n=1)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)
        self.assertEqual(fk.saved["Ethernet4"]["advertised"], "true")
        feed(c, fk, "Ethernet4", PortVerdict.MATCH, ad, n=2)
        self.assertNotIn("Ethernet4", c.ports)
        names = [e[0] for e in fk.events]
        self.assertNotIn("mitigation-observed", names)   # D.14: monitor is the CLI only
        self.assertIn("mitigation-raised", names)
        self.assertIn("mitigation-withdrawn", names)


if __name__ == "__main__":
    unittest.main()
