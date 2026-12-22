import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import intent as im                                   # noqa: E402
from topovalid.engines import AdjacencyEngine, AttributeEngine       # noqa: E402
from topovalid.engines.base import EngineContext                     # noqa: E402
from topovalid.mitigation import (ADVISED, IDLE, PENDING,  # noqa: E402
                                  OBSERVED, MitigationConfig, MitigationController)
from topovalid.models import (CheckStatus, EngineResult, Mode,  # noqa: E402
                              PortVerdict)
from topovalid.telemetry import Telemetry                            # noqa: E402
from topovalid.tlv import (decode_ets_config, decode_pfc, get_dcbx_pfc,  # noqa: E402
                           neighbor_from_appl)
from topovalid.verdict import aggregate, consistent                  # noqa: E402

# --------------------------------------------------------------- fixtures
APPL_E4 = {  # shape taken from live DUT1 LLDP_ENTRY_TABLE:Ethernet4 (see appendix)
    "lldp_rem_chassis_id": "78:1f:7c:f0:a4:85", "lldp_rem_chassis_id_subtype": "4",
    "lldp_rem_port_id": "Ethernet8", "lldp_rem_port_id_subtype": "7",
    "lldp_rem_port_desc": "to-leaf1", "lldp_rem_sys_name": "blrsonic-vrrp-dut2",
    "lldp_rem_sys_desc": "SONiC Software Version: SONiC.master Platform: x86_64",
    "lldp_rem_sys_cap_supported": "Bridge Router", "lldp_rem_sys_cap_enabled": "Bridge Router",
    "lldp_rem_port_vlan_id": "1", "lldp_rem_max_frame_size": "9216",
    "lldp_rem_agg_port_id": "0", "lldp_rem_time_mark": "1000",
}


def cfg(**kw):
    base = {"peer_chassis_id": "78:1f:7c:f0:a4:85", "peer_port_id": "Ethernet8",
            "peer_sys_name": "blrsonic-vrrp-dut2"}
    base.update(kw)
    return base


def mk_intent(port="Ethernet4", **kw):
    return im.compile_port(port, cfg(**kw))


def nbr(**over):
    f = dict(APPL_E4)
    f.update(over)
    return neighbor_from_appl("Ethernet4", f)


def status(results, check):
    return [r for r in results if r.check == check][0].status


# --------------------------------------------- sample + live-shaped data
LIVE_DUT1_E4 = {   # exact values from APPENDIX_DUT1_LIVE_REDIS_COPP_ASIC.md (live DUT1, LLDP_ENTRY_TABLE:Ethernet4)
    "lldp_rem_chassis_id_subtype": "4", "lldp_rem_chassis_id": "78:1f:7c:f0:a4:85",
    "lldp_rem_sys_name": "blrsonic-vrrp-dut2", "lldp_rem_port_id_subtype": "7",
    "lldp_rem_port_id": "Ethernet3/1", "lldp_rem_port_desc": "ARISTA01VRRP:Ethernet3",
    "lldp_rem_man_addr": "10.254.142.4", "lldp_rem_time_mark": "86612",
}


class SampleTests(unittest.TestCase):
    def setUp(self):
        import json
        p = os.path.join(os.path.dirname(__file__), "..", "..", "samples", "config_db_topovalid.json")
        if not os.path.exists(p):               # samples/ is not shipped inside the sonic-buildimage package
            self.skipTest("samples/ directory is not next to the package")
        with open(p) as fh:
            self.cfg = json.load(fh)["TOPOLOGY_INTENT"]

    def test_sample_compiles_incl_leaf_list_forms(self):
        good, errs = im.compile_all(self.cfg)
        self.assertFalse(errs, errs)
        self.assertEqual(good["Ethernet4"].enforce_checks, ["chassis_id", "port_id", "swap_detect"])
        redis_form = dict(self.cfg["Ethernet4"])
        redis_form["enforce_checks@"] = "chassis_id,port_id"
        del redis_form["enforce_checks"]
        self.assertEqual(im.compile_port("Ethernet4", redis_form).enforce_checks, ["chassis_id", "port_id"])

    def test_live_dut1_neighbor_matches_sample_intent(self):
        good, _ = im.compile_all(self.cfg)
        i = good["Ethernet4"]
        n = neighbor_from_appl("Ethernet4", LIVE_DUT1_E4)
        v, hard, soft = aggregate(i, None, True, run_engines(i, n, EngineContext(good)))
        self.assertEqual(hard, [])
        self.assertIn(v, (PortVerdict.MATCH, PortVerdict.WARN))   # WARN: DUT2 sends no PVID/MFS/DCBX in dump
        self.assertIn("dcbx_pfc?", soft)

    def test_live_dut1_miscabled_is_mismatch(self):
        good, _ = im.compile_all(self.cfg)
        i = good["Ethernet4"]
        bad = dict(LIVE_DUT1_E4, lldp_rem_port_id="Ethernet9/9")
        v, hard, _ = aggregate(i, None, True, run_engines(i, neighbor_from_appl("Ethernet4", bad), EngineContext(good)))
        self.assertEqual((v, hard), (PortVerdict.MISMATCH, ["port_id"]))


# ------------------------------------------------------------------ TLV
class TlvTests(unittest.TestCase):
    def test_neighbor_parse(self):
        n = nbr()
        self.assertEqual(n.pvid, 1)
        self.assertEqual(n.max_frame_size, 9216)
        self.assertEqual(n.cap_enabled, ["bridge", "router"])

    def test_pfc_decode(self):
        self.assertEqual(decode_pfc(bytes([0x08, 0b00011000]))["enabled_priorities"], [3, 4])
        self.assertIsNone(decode_pfc(b"\x00"))

    def test_ets_decode(self):
        body = bytes([0x08, 0, 0, 0, 0] + [0, 0, 0, 50, 50, 0, 0, 0] + [2] * 8)
        e = decode_ets_config(body)
        self.assertEqual(e["tc_bandwidth"][3], 50)

    def test_custom_lookup_tolerates_oui_formats(self):
        n = nbr(lldp_rem_custom_tlvs='[{"type":127,"oui":"00,80,c2","oui-subtype":"11","value":"0818"}]')
        self.assertEqual(get_dcbx_pfc(n)["enabled_priorities"], [3, 4])

    def test_bad_custom_json_ignored(self):
        self.assertEqual(nbr(lldp_rem_custom_tlvs="not-json").custom_tlvs, [])


# --------------------------------------------------------------- intent
class IntentTests(unittest.TestCase):
    def test_valid(self):
        good, errs = im.compile_all({"Ethernet4": cfg(expected_pvid="1", pfc_enable="3,4")})
        self.assertFalse(errs)
        self.assertEqual(good["Ethernet4"].pfc_enable, [3, 4])

    def test_the_per_port_action_was_removed(self):
        for old in ("alarm", "advise", "hold"):
            _, errs = im.compile_all({"Ethernet4": cfg(action=old)})
            self.assertIn("Ethernet4", errs, old)
            self.assertIn("mode is the only dial", errs["Ethernet4"])
        good, errs = im.compile_all({"Ethernet4": cfg(action="")})
        self.assertFalse(errs)

    def test_errors_reported_not_dropped(self):
        for bad in ({"expected_pvid": "5000"}, {"pfc_enable": "9"}, {"ets_tc_bandwidth": "3:60,4:60"},
                    {"peer_sys_desc_regex": "("}, {"action": "nuke"}, {"action": "bgp_hold"},
                    {"enforce_checks": "bogus"}):
            good, errs = im.compile_all({"Ethernet4": cfg(**bad)})
            self.assertIn("Ethernet4", errs, bad)
            self.assertNotIn("Ethernet4", good)

    def test_duplicate_peer_detected(self):
        _, errs = im.compile_all({"Ethernet4": cfg(), "Ethernet8": cfg()})
        self.assertEqual(len(errs), 1)

    def test_digest_changes_with_intent(self):
        self.assertNotEqual(mk_intent().digest(), mk_intent(expected_pvid="10").digest())


# ------------------------------------------------------- Engine 1 (adj)
class AdjacencyTests(unittest.TestCase):
    e = AdjacencyEngine()

    def run_e(self, intent, n, ctx=None):
        return self.e.evaluate(intent, n, ctx or EngineContext({intent.port: intent}))

    def test_match_case_insensitive(self):
        r = self.run_e(mk_intent(peer_chassis_id="78:1F:7C:F0:A4:85"), nbr())
        self.assertEqual(status(r, "chassis_id"), CheckStatus.PASS)
        self.assertEqual(status(r, "swap_detect"), CheckStatus.PASS)

    def test_wrong_peer_port(self):
        r = self.run_e(mk_intent(), nbr(lldp_rem_port_id="Ethernet12"))
        self.assertEqual(status(r, "port_id"), CheckStatus.FAIL)

    def test_swap_detected(self):
        i4 = mk_intent("Ethernet4", peer_port_id="Ethernet8")
        i8 = mk_intent("Ethernet8", peer_port_id="Ethernet12")
        ctx = EngineContext({"Ethernet4": i4, "Ethernet8": i8})
        r = self.run_e(i4, nbr(lldp_rem_port_id="Ethernet12"), ctx)
        sw = [x for x in r if x.check == "swap_detect"][0]
        self.assertEqual(sw.status, CheckStatus.FAIL)
        self.assertIn("Ethernet8", sw.detail)

    def test_capabilities_and_regex(self):
        r = self.run_e(mk_intent(peer_capabilities="router,bridge", peer_sys_desc_regex="^SONiC"), nbr())
        self.assertEqual(status(r, "capabilities"), CheckStatus.PASS)
        self.assertEqual(status(r, "sys_desc"), CheckStatus.PASS)
        r = self.run_e(mk_intent(peer_capabilities="station"), nbr())
        self.assertEqual(status(r, "capabilities"), CheckStatus.FAIL)

    def test_missing_tlv_policy(self):
        n = nbr()
        n.sys_name = None
        r = self.run_e(mk_intent(), n)
        self.assertEqual(status(r, "sys_name"), CheckStatus.UNKNOWN)
        r = self.run_e(mk_intent(missing_tlv_policy="fail"), n)
        self.assertEqual(status(r, "sys_name"), CheckStatus.FAIL)


# ------------------------------------------------------ Engine 2 (attr)
class AttributeTests(unittest.TestCase):
    e = AttributeEngine()

    def run_e(self, intent, n, ctx=None):
        return self.e.evaluate(intent, n, ctx or EngineContext())

    def test_pvid_mfs(self):
        r = self.run_e(mk_intent(expected_pvid="1", expected_max_frame_size="9216"), nbr())
        self.assertEqual(status(r, "pvid"), CheckStatus.PASS)
        self.assertEqual(status(r, "max_frame_size"), CheckStatus.PASS)
        r = self.run_e(mk_intent(expected_pvid="100", expected_max_frame_size="1522"), nbr())
        self.assertEqual(status(r, "pvid"), CheckStatus.FAIL)
        self.assertEqual(status(r, "max_frame_size"), CheckStatus.FAIL)

    def test_lag(self):
        i = mk_intent(expected_lag="PortChannel1")
        self.assertEqual(status(self.run_e(i, nbr(lldp_rem_agg_port_id="7"),
                         EngineContext(local_lag_of={"Ethernet4": "PortChannel1"})), "lag"), CheckStatus.PASS)
        self.assertEqual(status(self.run_e(i, nbr(lldp_rem_agg_port_id="0"),
                         EngineContext(local_lag_of={"Ethernet4": "PortChannel1"})), "lag"), CheckStatus.FAIL)
        self.assertEqual(status(self.run_e(i, nbr(), EngineContext()), "lag"), CheckStatus.FAIL)
        self.assertEqual(status(self.run_e(mk_intent(expected_lag="none"), nbr(),
                         EngineContext()), "lag"), CheckStatus.PASS)

    def test_pfc_dcbx(self):
        i = mk_intent(pfc_enable="3,4")
        good = nbr(lldp_rem_custom_tlvs='[{"oui":"0080c2","oui-subtype":"11","value":"0818"}]')
        bad = nbr(lldp_rem_custom_tlvs='[{"oui":"0080c2","oui-subtype":"11","value":"0808"}]')
        self.assertEqual(status(self.run_e(i, good), "dcbx_pfc"), CheckStatus.PASS)
        self.assertEqual(status(self.run_e(i, bad), "dcbx_pfc"), CheckStatus.FAIL)
        # peer ok but local PORT_QOS_MAP disagrees
        r = self.run_e(i, good, EngineContext(local_pfc={"Ethernet4": [3]}))
        self.assertEqual(status(r, "dcbx_pfc"), CheckStatus.FAIL)

    def test_dcbx_absent(self):
        self.assertEqual(status(self.run_e(mk_intent(pfc_enable="3,4"), nbr()), "dcbx_pfc"), CheckStatus.UNKNOWN)
        self.assertEqual(status(self.run_e(mk_intent(pfc_enable="3,4", dcbx_required="true"), nbr()),
                                "dcbx_pfc"), CheckStatus.FAIL)

    def test_ets(self):
        body = ("08" "00000000" "0000003232000000" + "02" * 8)
        n = nbr(lldp_rem_custom_tlvs='[{"oui":"0080c2","oui-subtype":"9","value":"%s"}]' % body)
        self.assertEqual(status(self.run_e(mk_intent(ets_tc_bandwidth="3:50,4:50"), n), "dcbx_ets"), CheckStatus.PASS)
        self.assertEqual(status(self.run_e(mk_intent(ets_tc_bandwidth="3:30,4:70"), n), "dcbx_ets"), CheckStatus.FAIL)


# -------------------------------------------------------------- verdict
def run_engines(intent, n, ctx=None):
    ctx = ctx or EngineContext({intent.port: intent})
    out = {}
    for e in (AdjacencyEngine(), AttributeEngine()):
        out[e.name] = EngineResult(e.name, intent.port, intent.digest(), n.digest(),
                                   e.evaluate(intent, n, ctx))
    return out


class VerdictTests(unittest.TestCase):
    def test_match(self):
        i, n = mk_intent(), nbr()
        v, hard, soft = aggregate(i, None, True, run_engines(i, n))
        self.assertEqual(v, PortVerdict.MATCH)

    def test_default_critical_identity_only(self):
        i, n = mk_intent(expected_pvid="99"), nbr()
        v, hard, soft = aggregate(i, None, True, run_engines(i, n))
        self.assertEqual(v, PortVerdict.WARN)          # pvid FAIL is non-critical by default
        i = mk_intent(expected_pvid="99", enforce_checks="pvid")
        v, hard, _ = aggregate(i, None, True, run_engines(i, n))
        self.assertEqual((v, hard), (PortVerdict.MISMATCH, ["pvid"]))

    def test_identity_mismatch(self):
        i, n = mk_intent(), nbr(lldp_rem_chassis_id="aa:bb:cc:dd:ee:ff")
        v, hard, _ = aggregate(i, None, True, run_engines(i, n))
        self.assertEqual(v, PortVerdict.MISMATCH)
        self.assertIn("chassis_id", hard)

    def test_special_verdicts(self):
        self.assertEqual(aggregate(None, None, True, {})[0], PortVerdict.NOT_IN_INTENT)
        self.assertEqual(aggregate(None, "bad", False, {})[0], PortVerdict.INTENT_INVALID)
        self.assertEqual(aggregate(mk_intent(), None, False, {})[0], PortVerdict.NO_NEIGHBOR)

    def test_consistency_guard(self):
        i, n = mk_intent(), nbr()
        r = run_engines(i, n)
        self.assertTrue(consistent(r, i, n.digest()))
        self.assertFalse(consistent(r, mk_intent(expected_pvid="2"), n.digest()))   # stale intent
        self.assertFalse(consistent(r, i, nbr(lldp_rem_port_id="Ethernet99").digest()))  # stale neighbor
        r.pop("attribute")
        self.assertFalse(consistent(r, i, n.digest()))

    def test_time_mark_refresh_does_not_change_snapshot_identity(self):
        # lldp_syncd rewrites lldp_rem_time_mark (age) every cycle (daemon.py sync())
        self.assertEqual(nbr(lldp_rem_time_mark="1000").digest(), nbr(lldp_rem_time_mark="1010").digest())
        i = mk_intent()
        r = run_engines(i, nbr(lldp_rem_time_mark="1000"))
        self.assertTrue(consistent(r, i, nbr(lldp_rem_time_mark="1010").digest()))


# ----------------------------------------------------------- mitigation (v4)
class Fake:
    """Injected clock + store + event sink.  There is deliberately NO actuator."""
    def __init__(self):
        self.t = 1000.0
        self.saved, self.events = {}, []

    def __call__(self):
        return self.t

    # store (STATE_DB TOPOVALID_MITIGATION)
    def save(self, p, f): self.saved[p] = f
    def delete(self, p): self.saved.pop(p, None)
    # events
    def emit(self, name, port, **kw): self.events.append((name, port, kw))


def make(mode=Mode.ADVISORY, total=20, **kw):
    fk = Fake()
    cfg_ = MitigationConfig(mode=mode, confirm_count=3, confirm_secs=5, release_count=2, **kw)
    c = MitigationController(cfg_, fk, fk, fk)
    c.total_ports = total
    return c, fk


def feed(c, fk, port, verdict, intent, n=1, dt=3.0, failed=("chassis_id",)):
    for _ in range(n):
        fk.t += dt
        c.on_verdict(port, verdict, intent, list(failed))


class MitigationTests(unittest.TestCase):
    def setUp(self):
        self.al = mk_intent("Ethernet4")
        self.ad = mk_intent("Ethernet4")

    def test_hysteresis_requires_n_and_time(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.al, n=2, dt=1)
        self.assertEqual(c.ports["Ethernet4"].state, PENDING)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.al, n=1, dt=6)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)

    def test_transient_mismatch_resets(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.al, n=2)
        feed(c, fk, "Ethernet4", PortVerdict.MATCH, self.al, n=1)
        self.assertNotIn("Ethernet4", c.ports)
        self.assertNotIn("Ethernet4", fk.saved)

    def test_monitor_shows_observed_and_advertises_nothing(self):
        c, fk = make(mode=Mode.MONITOR)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual(c.ports["Ethernet4"].state, OBSERVED)
        self.assertEqual(fk.saved["Ethernet4"]["advertised"], "false")
        self.assertFalse(any(e[0] in ("mitigation-raised", "mitigation-observed") for e in fk.events))

    def test_arming_advisory_raises_an_already_confirmed_mismatch(self):
        c, fk = make(mode=Mode.MONITOR)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        c.cfg.mode = Mode.ADVISORY
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=1)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)

    def test_leaving_advisory_withdraws_every_advertised_record(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual(fk.saved["Ethernet4"]["advertised"], "true")
        c.cfg.mode = Mode.MONITOR
        c.tick()
        self.assertEqual(c.ports["Ethernet4"].state, OBSERVED)
        self.assertEqual(fk.saved["Ethernet4"]["advertised"], "false")
        self.assertTrue(any(e[0] == "mitigation-withdrawn" for e in fk.events))

    def test_advisory_gives_one_state_with_the_advice_and_one_alarm_event(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual((fk.saved["Ethernet4"]["state"], fk.saved["Ethernet4"]["advice"]),
                         (ADVISED, "verify-cabling"))
        self.assertNotIn("action", fk.saved["Ethernet4"])
        raised = [e for e in fk.events if e[0] == "mitigation-raised"]
        self.assertEqual([e[2]["mitigation"] for e in raised], ["alarm"])

    def test_monitor_would_hold_is_the_dry_eligibility_test(self):
        c, fk = make(mode=Mode.MONITOR)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual(fk.saved["Ethernet4"]["would_hold"], "true")    # chassis_id is a hold check
        c, fk = make(mode=Mode.MONITOR, hold_exclude=("Ethernet4",))
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual(fk.saved["Ethernet4"]["would_hold"], "false")   # an excluded port is never held
        c, fk = make(mode=Mode.MONITOR)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4, failed=("pvid",))
        self.assertEqual(fk.saved["Ethernet4"]["would_hold"], "false")   # attribute-only

    def test_release_needs_n_non_mismatch_verdicts_and_no_probe(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        feed(c, fk, "Ethernet4", PortVerdict.MATCH, self.ad, n=1)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)
        feed(c, fk, "Ethernet4", PortVerdict.MATCH, self.ad, n=1)
        self.assertNotIn("Ethernet4", c.ports)
        self.assertNotIn("Ethernet4", fk.saved)
        self.assertTrue(any(e[0] == "mitigation-withdrawn" and e[2]["reason"] == "recovered" for e in fk.events))

    def test_no_neighbor_and_warn_withdraw_but_never_escalate(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.NO_NEIGHBOR, self.ad, n=6, failed=())
        feed(c, fk, "Ethernet4", PortVerdict.WARN, self.ad, n=6, failed=())
        self.assertNotIn("Ethernet4", c.ports)
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        feed(c, fk, "Ethernet4", PortVerdict.NO_NEIGHBOR, self.ad, n=2, failed=())
        self.assertNotIn("Ethernet4", c.ports)       # cable pulled: evidence withdrawn
        self.assertTrue(any("evidence withdrawn" in e[2].get("reason", "") for e in fk.events))

    def test_intent_removed_withdraws(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        c.on_verdict("Ethernet4", PortVerdict.MISMATCH, None, [])
        self.assertNotIn("Ethernet4", c.ports)
        self.assertNotIn("Ethernet4", fk.saved)

    def test_lease_is_renewed_while_the_condition_holds(self):
        c, fk = make(lease_secs=60)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        first = float(fk.saved["Ethernet4"]["lease_expires"])
        fk.t += 20
        c.tick()
        self.assertEqual(float(fk.saved["Ethernet4"]["lease_expires"]), first)   # more than half left
        fk.t += 20
        c.tick()
        self.assertGreater(float(fk.saved["Ethernet4"]["lease_expires"]), first)

    def test_systemic_mismatch_downgrades_advice_and_flags_the_intent(self):
        c, fk = make(total=8, systemic_pct=25, systemic_min_ports=4)
        for n in range(4):
            p = "Ethernet%d" % (n * 4)
            i = mk_intent(p)
            feed(c, fk, p, PortVerdict.MISMATCH, i, n=4)
        states = [c.ports["Ethernet%d" % (n * 4)].state for n in range(4)]
        self.assertEqual(states, [ADVISED] * 4)             # the state is the same ...
        self.assertEqual(fk.saved["Ethernet0"]["systemic"], "false")   # ... below the threshold
        self.assertEqual(fk.saved["Ethernet12"]["systemic"], "true")
        self.assertTrue(any(e[0] == "intent-suspect" for e in fk.events))
        c.tick()
        self.assertTrue(c.suspect)

    def test_small_deployment_is_not_called_systemic(self):
        c, fk = make(total=2)
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        self.assertEqual(c.ports["Ethernet4"].state, ADVISED)

    def test_restart_withdraws_leftovers_and_rederives(self):
        c, fk = make()
        feed(c, fk, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)
        leftovers = dict(fk.saved)                          # what a crashed instance left in STATE_DB
        c2, fk2 = make()
        fk2.saved.update(leftovers)
        self.assertEqual(c2.recover(leftovers), 1)
        self.assertEqual(fk2.saved, {})                     # nothing carried over
        feed(c2, fk2, "Ethernet4", PortVerdict.MISMATCH, self.ad, n=4)   # re-derived from evidence
        self.assertEqual(c2.ports["Ethernet4"].state, ADVISED)


class W:
    def __init__(self):
        self.t = {}

    def set(self, table, key, f): self.t[(table, key)] = f
    def delete(self, table, key): self.t.pop((table, key), None)


class TelemetryTests(unittest.TestCase):
    def test_publish_and_events(self):
        w, fk = W(), Fake()
        t = Telemetry(w, fk)
        i, n = mk_intent(), nbr(lldp_rem_chassis_id="aa:bb:cc:dd:ee:ff")
        res = run_engines(i, n)
        v, hard, soft = aggregate(i, None, True, res)
        t.publish("Ethernet4", v, hard, soft, i, res, "PENDING", "", "advisory", 10)
        e = w.t[("TOPOLOGY_VALIDATION_TABLE", "Ethernet4")]
        self.assertEqual(e["status"], "MISMATCH")
        self.assertEqual(e["adjacency.chassis_id"], "FAIL")
        self.assertEqual([e[0] for e in fk.events].count("topology-mismatch"), 1)
        t.publish("Ethernet4", v, hard, soft, i, res, "PENDING", "", "advisory", 11)
        self.assertEqual([e[0] for e in fk.events].count("topology-mismatch"), 1)   # on transition only
        i2, n2 = mk_intent(), nbr()
        res2 = run_engines(i2, n2)
        t.publish("Ethernet4", PortVerdict.MATCH, [], [], i2, res2, "IDLE", "", "advisory", 20)
        self.assertTrue(any(e[0] == "topology-recovered" for e in fk.events))

    def test_engine_result_roundtrip(self):
        i, n = mk_intent(expected_pvid="9"), nbr()
        r = run_engines(i, n)["attribute"]
        r2 = EngineResult.from_state_fields("attribute", "Ethernet4", r.to_state_fields())
        self.assertEqual([(x.check, x.status) for x in r.results], [(x.check, x.status) for x in r2.results])


if __name__ == "__main__":
    unittest.main()
