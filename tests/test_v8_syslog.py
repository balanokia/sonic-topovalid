"""v8: the syslog interface of topovalid (catalog, severities, edge triggering, event mapping).

What is pinned down
  * the catalog is well formed and every severity follows the policy (only five tokens are ERR)
  * code, catalog and the events YANG cannot drift apart (scanned from the source)
  * advisory mode: a confirmed alarm writes exactly one ERR line, ALARM_RAISED, once, and
    nothing while the alarm persists; monitor writes no syslog line at all (D.14)
  * assured logs every port write and every refusal
  * values are sanitised, and a flapping port is rate limited

STATUS: written, NOT run by the author (no test run was requested).
Run:  cd src && python3 -m unittest tests.test_v8_syslog
"""
import glob
import os
import re
import string
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import daemons, dbio, syslogx                                  # noqa: E402
from topovalid.mitigation import (ADVISED, OBSERVED, MitigationConfig,  # noqa: E402
                                  MitigationController)
from topovalid.models import Mode, PortVerdict                                # noqa: E402
from topovalid.syslogx import (BY_ID, CATALOG, ERR, INFO, NOTICE, WARNING,    # noqa: E402
                               RateLimiter, Syslog)

from tests.test_topovalid import Fake, mk_intent                              # noqa: E402
from tests.test_v7_override import P, Rig, req, to_held                       # noqa: E402

HERE = os.path.dirname(__file__)
PKG = os.path.join(HERE, "..", "topovalid")
ROOT = os.path.join(HERE, "..", "..")
YANG = os.path.join(ROOT, "yang")
MISMATCH, MATCH = PortVerdict.MISMATCH, PortVerdict.MATCH

EXPECTED_ERR = {"ALARM_RAISED", "HOLD_ESCALATED", "NODE_ADMISSION_FAIL", "ASSURED_NO_CONFIRM", "FATAL"}


def mk_log(**kw):
    """A Syslog that collects (level, line) instead of calling syslog(3)."""
    out = []
    s = Syslog("test", writer=lambda lvl, line: out.append((lvl, line)), **kw)
    return s, out


class LoggingFake(Fake):
    """The controller's event sink with the syslog line attached, as dbio.EventSink does."""
    def __init__(self, slog):
        super().__init__()
        self.slog = slog

    def emit(self, name, port, **kw):
        super().emit(name, port, **kw)
        self.slog.event(name, port, kw)


def controller(mode, ports=("Ethernet4",), total=20, **kw):
    slog, out = mk_log()
    fk = LoggingFake(slog)
    cfg = MitigationConfig(mode=mode, confirm_count=3, confirm_secs=5, release_count=2, **kw)
    c = MitigationController(cfg, fk, fk, fk)
    c.total_ports = total
    intents = {p: mk_intent(p) for p in ports}
    return c, fk, out, intents


def feed(c, fk, port, verdict, intent, n=1, dt=3.0, failed=("chassis_id",)):
    for _ in range(n):
        fk.t += dt
        c.on_verdict(port, verdict, intent, list(failed))


def levels(out):
    return [lvl for lvl, _ in out]


def tokens(out):
    return [re.match(r"TOPOVALID_([A-Z_]+):", line).group(1) for _, line in out]


# ------------------------------------------------------------------- the catalog
class CatalogTests(unittest.TestCase):
    def test_ids_are_unique_upper_case_tokens(self):
        ids = [m.id for m in CATALOG]
        self.assertEqual(len(ids), len(set(ids)))
        for i in ids:
            self.assertRegex(i, r"^[A-Z][A-Z_]*$")

    def test_levels_are_known_and_nothing_is_debug(self):
        for m in CATALOG:
            self.assertIn(m.level, syslogx.LEVEL_NAME, m.id)

    def test_templates_use_only_simple_named_fields(self):
        for m in CATALOG:
            for _lit, field, spec, conv in string.Formatter().parse(m.fmt):
                if field is None:
                    continue
                self.assertRegex(field, r"^[a-z_]+$", m.id)
                self.assertFalse(spec or conv, m.id)

    def test_every_template_renders_with_no_fields(self):
        for m in CATALOG:
            line = syslogx.render(m, {})
            self.assertTrue(line.startswith("TOPOVALID_%s: " % m.id))
            self.assertNotIn("{", line)

    def test_only_five_tokens_are_err(self):
        self.assertEqual({m.id for m in CATALOG if m.level == ERR}, EXPECTED_ERR)

    def test_a_node_or_port_state_that_needs_a_person_is_err_and_the_rest_is_not(self):
        self.assertEqual(BY_ID["ALARM_RAISED"].level, ERR)
        self.assertNotIn("ADVICE_RAISED", BY_ID)          # D.14: one line per confirmed alarm
        self.assertNotIn("MISMATCH_OBSERVED", BY_ID)      # D.14: monitor is the CLI only
        self.assertEqual(BY_ID["VERDICT_MISMATCH"].level, INFO)
        self.assertEqual(BY_ID["HOLD_STARTED"].level, WARNING)

    def test_the_documented_alarm_line(self):
        s, out = mk_log()
        s.log("ALARM_RAISED", port="Ethernet4", mode="advisory", checks="port_id,sys_name", systemic="false")
        self.assertEqual(out, [(ERR,
                                "TOPOVALID_ALARM_RAISED: port=Ethernet4 topology mismatch confirmed: "
                                "mode=advisory checks=port_id,sys_name systemic=false; "
                                "see 'show topovalid status Ethernet4'")])

    def test_an_unknown_token_is_a_programming_error(self):
        s, _ = mk_log()
        with self.assertRaises(KeyError):
            s.log("NOT_IN_THE_CATALOG")


# ----------------------------------------------- code, catalog and YANG stay in step
class ConsistencyTests(unittest.TestCase):
    def _sources(self):
        return {os.path.basename(p): open(p).read()
                for p in glob.glob(os.path.join(PKG, "**", "*.py"), recursive=True)}

    def test_every_event_in_the_yang_has_a_syslog_decision(self):
        if not os.path.isdir(YANG):
            self.skipTest("yang/ is not next to the package")
        y = open(os.path.join(YANG, "sonic-events-topovalid.yang")).read()
        names = set(re.findall(r"^        container ([a-z-]+) \{", y, re.M))
        self.assertTrue(names)
        self.assertEqual(names, set(syslogx.MAPPED_EVENTS) | set(syslogx.EVENT_ONLY))

    def test_every_event_the_code_emits_has_a_syslog_decision(self):
        known = set(syslogx.MAPPED_EVENTS) | set(syslogx.EVENT_ONLY)
        emitted = set()
        for name, src in self._sources().items():
            emitted |= set(re.findall(r"\.emit\(\s*\"([a-z-]+)\"", src))
        self.assertTrue(emitted)
        self.assertLessEqual(emitted, known)

    def test_every_token_used_in_code_is_in_the_catalog_and_every_token_is_used(self):
        used = set()
        for name, src in self._sources().items():
            if name == "syslogx.py":
                used |= set(re.findall(r"BY_ID\[\"([A-Z_]+)\"\]", src))
                continue
            used |= set(re.findall(r"(?:slog\.log|self\._log|_log)\(\s*\"([A-Z_]+)\"", src))
        used |= set(syslogx._SIMPLE.values()) | set(syslogx._RAISED.values()) | set(syslogx._ADMISSION.values())
        self.assertEqual(used - set(BY_ID), set(), "used but not in the catalog")
        self.assertEqual(set(BY_ID) - used, set(), "in the catalog but never written")

    def test_syslogx_touches_no_database_and_no_shell(self):
        src = open(os.path.join(PKG, "syslogx.py")).read()
        self.assertNotRegex(src, r"swsscommon|import redis|subprocess|os\.system|Table\(")

    def test_the_event_sink_writes_syslog_through_the_catalog(self):
        src = open(os.path.join(PKG, "dbio.py")).read()
        self.assertIn("self.slog.event(name, port, params)", src)
        self.assertIsNotNone(dbio.EventSink)

    def test_the_generated_catalog_document_is_current(self):
        doc = os.path.join(ROOT, "SYSLOG_CATALOG.md")
        gen = os.path.join(ROOT, "tools", "gen_syslog_catalog.py")
        if not (os.path.isfile(doc) and os.path.isfile(gen)):
            self.skipTest("document or generator not present")
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import gen_syslog_catalog
        self.assertEqual(open(doc).read(), gen_syslog_catalog.render_markdown())


# ------------------------------------------ advisory mode: the ERR line (the point of v8)
class AdvisoryAlarmTests(unittest.TestCase):
    def test_confirmed_alarm_in_advisory_writes_one_err_line(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=3)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)
        err = [line for lvl, line in out if lvl == ERR]
        self.assertEqual(len(err), 1)
        self.assertRegex(err[0], r"^TOPOVALID_ALARM_RAISED: port=Ethernet4 ")
        for part in ("mode=advisory", "checks=chassis_id", "systemic=false"):
            self.assertIn(part, err[0])

    def test_pending_mismatch_is_not_an_error(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=2)
        self.assertNotIn(ERR, levels(out))
        self.assertNotIn(WARNING, levels(out))

    def test_alarm_is_edge_triggered_nothing_while_it_persists(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=3)
        before = len(out)
        for _ in range(60):
            feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=1, dt=1.0)
            c.tick()
        self.assertEqual(len(out), before)

    def test_recovery_writes_one_notice_that_closes_the_alarm(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=3)
        feed(c, fk, "Ethernet4", MATCH, intents["Ethernet4"], n=2)
        self.assertEqual(tokens(out)[-1], "MITIGATION_WITHDRAWN")
        self.assertEqual(out[-1][0], NOTICE)
        self.assertIn("reason", out[-1][1])
        self.assertIn("recovered", out[-1][1])
        self.assertEqual(tokens(out).count("ALARM_RAISED"), 1)

    def test_advisory_has_one_raised_token_and_it_is_the_err_line(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=3)
        self.assertEqual([t for t in tokens(out) if t.endswith("_RAISED")], ["ALARM_RAISED"])
        self.assertEqual(levels(out).count(ERR), 1)

    def test_systemic_is_flagged_on_the_err_line_and_one_suspect_warning(self):
        ports = tuple("Ethernet%d" % (4 * i) for i in range(1, 6))
        c, fk, out, intents = controller(Mode.ADVISORY, ports=ports, total=8,
                                         systemic_pct=25, systemic_min_ports=4)
        for p in ports:
            feed(c, fk, p, MISMATCH, intents[p], n=3)
        alarms = [line for lvl, line in out if lvl == ERR]
        self.assertEqual(len(alarms), len(ports))        # one ERR line per port, none repeated
        self.assertIn("systemic=true", alarms[-1])       # the last port is past the threshold
        self.assertIn("systemic=false", alarms[0])
        self.assertEqual(tokens(out).count("INTENT_SUSPECT"), 1)

    def test_leaving_advisory_withdraws_with_a_notice(self):
        c, fk, out, intents = controller(Mode.ADVISORY)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=3)
        c.cfg.mode = Mode.MONITOR
        c.tick()
        self.assertEqual(tokens(out)[-1], "MITIGATION_WITHDRAWN")
        self.assertIn("mode changed to monitor", out[-1][1])


class MonitorTests(unittest.TestCase):
    def test_monitor_writes_no_syslog_line_at_all(self):
        c, fk, out, intents = controller(Mode.MONITOR)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=4)
        self.assertEqual(c.ports["Ethernet4"].state, OBSERVED)
        self.assertEqual(out, [])                       # D.14: the CLI is the whole report
        self.assertEqual(fk.saved["Ethernet4"]["advertised"], "false")

    def test_monitor_then_advisory_raises_the_alarm_once(self):
        c, fk, out, intents = controller(Mode.MONITOR)
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=4)
        c.cfg.mode = Mode.ADVISORY
        feed(c, fk, "Ethernet4", MISMATCH, intents["Ethernet4"], n=1)
        self.assertEqual(tokens(out).count("ALARM_RAISED"), 1)
        self.assertEqual([lvl for lvl, _ in out if lvl == ERR], [ERR])


# --------------------------------------------------------------------- assured
class AssuredLogTests(unittest.TestCase):
    def _rig(self, **kw):
        r = Rig(**kw)
        r.logged = []
        r.enf._log = lambda msg_id, **f: r.logged.append((msg_id, f))
        return r

    def test_port_down_and_up_are_logged_in_order(self):
        r = self._rig()
        to_held(r)
        r.run(30)
        ids = [i for i, _ in r.logged]
        self.assertEqual(ids[:2], ["ASSURED_PORT_DOWN", "ASSURED_PORT_UP"])
        self.assertEqual(r.logged[0][1]["port"], P)
        self.assertEqual(r.logged[1][1]["reason"], "timer")
        # the pair is joined by the episode id, so a saved `down` can be traced to its window
        self.assertEqual(r.logged[0][1]["episode"], r.logged[1][1]["episode"])
        self.assertNotEqual(r.logged[0][1]["episode"], "")

    def test_a_refusal_is_logged_with_its_reason(self):
        r = self._rig(ack="false")
        r.enf.on_mitigation(P, "SET", req(r))
        self.assertEqual(r.logged, [("ASSURED_REFUSED", {"port": P, "reason": "mode"})])

    def test_a_foreign_write_is_logged_as_superseded(self):
        r = self._rig()
        to_held(r)
        ep = r.enf.holds[P].episode
        r.cfg_admin[P] = "up"
        r.enf.on_port_event(P)
        self.assertIn(("ASSURED_SUPERSEDED", {"port": P, "value": "up", "episode": ep}), r.logged)

    def test_start_up_recovery_is_logged_per_port(self):
        r = self._rig()
        r.acks[P] = {"state": "HELD", "episode_id": "ep-1"}
        r.cfg_admin[P] = "down"
        r.enf.recover()
        self.assertEqual(r.logged, [("ASSURED_RECOVERED", {"port": P, "episode": "ep-1"})])

    def test_shutdown_logs_the_restore(self):
        r = self._rig()
        to_held(r)
        ep = r.enf.holds[P].episode
        r.logged.clear()
        r.enf.shutdown()
        self.assertEqual(r.logged, [("ASSURED_PORT_UP", {"port": P, "reason": "shutdown", "episode": ep})])

    def test_no_confirmation_is_logged_as_an_error_condition(self):
        r = self._rig(auto_apply=False)
        r.verdict(MISMATCH, n=3)
        r.run(15)
        self.assertIn("ASSURED_NO_CONFIRM", [i for i, _ in r.logged])
        self.assertEqual(BY_ID["ASSURED_NO_CONFIRM"].level, ERR)

    def test_the_assured_works_without_a_logger(self):
        r = Rig()
        to_held(r)
        r.run(30)                                   # default log hook: nothing to assert, must not raise
        self.assertEqual(r.cfg_admin[P], "up")


# ------------------------------------------------------------------- mode logging
class ModeLogTests(unittest.TestCase):
    class Db:
        config = "cfg"

        def __init__(self, g):
            self.g = g

        def get_all(self, conn, table, key):
            return dict(self.g)

    def test_override_without_ack_gets_a_note(self):
        c = daemons.read_global(self.Db({"mode": "operator-override"}))
        self.assertEqual(c.mode, Mode.ADVISORY)
        self.assertIn("override_ack", c.mode_note)

    def test_unknown_mode_gets_a_note(self):
        c = daemons.read_global(self.Db({"mode": "enforce"}))
        self.assertEqual(c.mode, Mode.MONITOR)
        self.assertIn("enforce", c.mode_note)

    def test_honoured_mode_has_no_note(self):
        self.assertEqual(daemons.read_global(self.Db({"mode": "advisory"})).mode_note, "")

    def test_mode_changes_are_logged_once(self):
        s, out = mk_log()
        seen = {"mode": "monitor", "note": ""}
        cfg = MitigationConfig(mode=Mode.ADVISORY)
        daemons._log_mode(s, cfg, seen)
        daemons._log_mode(s, cfg, seen)             # no change: nothing
        self.assertEqual(tokens(out), ["MODE_CHANGED"])
        self.assertIn("monitor -> advisory", out[0][1])

    def test_arming_override_is_a_warning(self):
        s, out = mk_log()
        seen = {"mode": "advisory", "note": ""}
        daemons._log_mode(s, MitigationConfig(mode=Mode.OVERRIDE), seen)
        self.assertEqual(tokens(out), ["MODE_CHANGED", "OVERRIDE_ARMED"])
        self.assertEqual(out[1][0], WARNING)

    def test_a_downgrade_is_logged_once(self):
        s, out = mk_log()
        seen = {"mode": "advisory", "note": ""}
        cfg = MitigationConfig(mode=Mode.ADVISORY, mode_note="operator-override needs override_ack = true")
        daemons._log_mode(s, cfg, seen)
        daemons._log_mode(s, cfg, seen)
        self.assertEqual(tokens(out), ["MODE_DOWNGRADED"])
        self.assertIn("running advisory", out[0][1])


# ---------------------------------------------------------- sanitising, rate limit
class SafetyTests(unittest.TestCase):
    def test_control_characters_and_length_are_neutralised(self):
        s, out = mk_log()
        s.log("INTENT_INVALID", port="Ethernet0", error="bad\nTOPOVALID_FAKE: injected\r\x00" + "x" * 500)
        line = out[0][1]
        self.assertNotIn("\n", line)
        self.assertNotIn("\r", line)
        self.assertNotIn("\x00", line)
        self.assertLessEqual(len(line), 300)
        self.assertTrue(line.endswith("..."))

    def test_empty_values_render_as_a_dash(self):
        self.assertEqual(syslogx.clean(""), "-")
        self.assertEqual(syslogx.clean("   "), "-")

    def test_rate_limit_drops_the_excess_and_summarises_once(self):
        clock = [0.0]
        s, out = mk_log(limiter=RateLimiter(burst=3, window=60.0, clock=lambda: clock[0]))
        for _ in range(5):
            s.log("VERDICT_MISMATCH", port="Ethernet4", checks="port_id")
        self.assertEqual(len(out), 3)
        clock[0] = 61.0
        s.log("VERDICT_MISMATCH", port="Ethernet4", checks="port_id")
        self.assertEqual(tokens(out)[-2:], ["SUPPRESSED", "VERDICT_MISMATCH"])
        self.assertIn("2 message(s)", out[-2][1])
        self.assertIn("TOPOVALID_VERDICT_MISMATCH", out[-2][1])

    def test_the_limit_is_per_port(self):
        s, out = mk_log(limiter=RateLimiter(burst=1, window=60.0, clock=lambda: 0.0))
        s.log("VERDICT_MISMATCH", port="Ethernet0", checks="a")
        s.log("VERDICT_MISMATCH", port="Ethernet4", checks="a")
        self.assertEqual(len(out), 2)

    def test_a_failing_writer_never_raises(self):
        def boom(_lvl, _line):
            raise OSError("no /dev/log")
        s = Syslog("t", writer=boom)
        self.assertIsNotNone(s.log("STARTED", process="x", mode="-"))

    def test_event_only_events_write_nothing(self):
        s, out = mk_log()
        self.assertIsNone(s.event("mitigation-state", "Ethernet4", {"old": "IDLE", "new": "PENDING"}))
        self.assertEqual(out, [])

    def test_node_admission_severity_follows_the_value(self):
        s, out = mk_log()
        for adm in ("pass", "quarantine", "fail"):
            s.event("node-admission-changed", "", {"admission": adm, "score": "90.0"})
        self.assertEqual(levels(out), [NOTICE, WARNING, ERR])


if __name__ == "__main__":
    unittest.main()
