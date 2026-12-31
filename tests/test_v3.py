"""v3 additions kept in v4: IEEE 802.1AB-2026 conformance of identity handling
and SFVE integration (defect taxonomy, node score, evidence).

Run:  cd v4/src && python3 -m unittest tests.test_topovalid tests.test_v3
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from topovalid import intent as im                                       # noqa: E402
from topovalid import sfve, stdref                                       # noqa: E402
from topovalid.models import CheckStatus, PortVerdict                    # noqa: E402
from topovalid.telemetry import Telemetry                                # noqa: E402
from topovalid.verdict import aggregate                                  # noqa: E402

from tests.test_topovalid import (Fake, W, cfg, feed, make, mk_intent,   # noqa: E402
                                  nbr, run_engines, status)


class StdRefTests(unittest.TestCase):
    def test_chassis_and_port_subtype_numbering_differ(self):
        # Tables 8-2 / 8-3: MAC address is 4 for chassis, 3 for port
        self.assertEqual(stdref.subtype_name("chassis", 4), "mac-address")
        self.assertEqual(stdref.subtype_name("port", 3), "mac-address")
        self.assertEqual(stdref.subtype_name("chassis", "6"), "interface-name")
        self.assertEqual(stdref.subtype_name("port", "5"), "interface-name")
        self.assertEqual(stdref.subtype_name("port", "7"), "local")
        self.assertEqual(stdref.subtype_name("chassis", "mac"), "mac-address")
        self.assertIsNone(stdref.subtype_name("chassis", None))

    def test_reserved_subtypes_rejected(self):
        for kind, n in (("chassis", 0), ("chassis", 8), ("port", 0), ("port", 9)):
            with self.assertRaises(ValueError):
                stdref.subtype_name(kind, n)
        with self.assertRaises(ValueError):
            stdref.subtype_name("port", "bogus")

    def test_tx_ttl_formula_and_defaults(self):
        self.assertEqual(stdref.tx_ttl(), 121)                  # 30 * 4 + 1
        self.assertEqual(stdref.tx_ttl(65535, 10), 65535)       # capped

    def test_mac_compare_ignores_case_and_separators(self):
        self.assertTrue(stdref.ids_equal("chassis", "78:1F:7C:F0:A4:85", "mac-address",
                                         "78-1f-7c-f0-a4-85", "4"))

    def test_local_and_ifname_are_case_sensitive(self):
        self.assertFalse(stdref.ids_equal("port", "ethernet8", None, "Ethernet8", "7"))
        self.assertFalse(stdref.ids_equal("port", "ethernet8", "interface-name",
                                          "Ethernet8", "5"))

    def test_same_text_different_subtype_is_not_equal(self):
        # a *locally assigned* string that looks like a MAC is not that MAC
        self.assertFalse(stdref.ids_equal("chassis", "78:1f:7c:f0:a4:85", "mac-address",
                                          "78:1f:7c:f0:a4:85", "7"))

    def test_capability_table_has_2026_bits_lldpd_lacks(self):
        self.assertEqual(len(stdref.CAPABILITY_BITS), 11)
        missing = set(stdref.CAPABILITY_BITS.values()) - stdref.LLDPD_1_0_16_CAPS
        self.assertEqual(missing, {"c-vlan", "s-vlan", "tpmr"})


class IdentityEngineTests(unittest.TestCase):
    def test_numeric_and_named_subtype_in_intent_match(self):
        # v2 compared "4" with "mac" as strings -> spurious FAIL
        for sub in ("4", "mac", "mac-address"):
            i = mk_intent(peer_chassis_id_subtype=sub)
            self.assertEqual(status(run_engines(i, nbr())["adjacency"].results, "chassis_id"),
                             CheckStatus.PASS, sub)

    def test_wrong_subtype_fails_even_when_text_equal(self):
        i = mk_intent(peer_chassis_id_subtype="mac-address")
        r = run_engines(i, nbr(lldp_rem_chassis_id_subtype="7"))["adjacency"].results
        self.assertEqual(status(r, "chassis_id"), CheckStatus.FAIL)

    def test_port_id_case_is_significant(self):
        i = mk_intent(peer_port_id="ethernet8")
        r = run_engines(i, nbr())["adjacency"].results
        self.assertEqual(status(r, "port_id"), CheckStatus.FAIL)

    def test_mac_chassis_case_insensitive_in_engine(self):
        i = mk_intent(peer_chassis_id="78:1F:7C:F0:A4:85")
        r = run_engines(i, nbr())["adjacency"].results
        self.assertEqual(status(r, "chassis_id"), CheckStatus.PASS)

    def test_swap_detection_uses_subtype_aware_identity(self):
        a = im.compile_port("Ethernet4", cfg(peer_chassis_id="aa:aa:aa:aa:aa:01", peer_port_id="Eth1"))
        b = im.compile_port("Ethernet8", cfg(peer_chassis_id="AA:AA:AA:AA:AA:02", peer_port_id="Eth1"))
        from topovalid.engines.base import EngineContext
        ctx = EngineContext({"Ethernet4": a, "Ethernet8": b})
        n = nbr(lldp_rem_chassis_id="aa:aa:aa:aa:aa:02", lldp_rem_port_id="Eth1")
        r = run_engines(a, n, ctx)["adjacency"].results
        self.assertEqual(status(r, "swap_detect"), CheckStatus.FAIL)


class IntentValidationTests(unittest.TestCase):
    def test_reserved_subtype_is_intent_invalid(self):
        good, errs = im.compile_all({"Ethernet4": cfg(peer_chassis_id_subtype="9")})
        self.assertIn("Ethernet4", errs)
        self.assertNotIn("Ethernet4", good)

    def test_id_longer_than_255_octets_invalid(self):
        _, errs = im.compile_all({"Ethernet4": cfg(peer_port_id="x" * 256)})
        self.assertIn("255", errs["Ethernet4"])
        good, errs = im.compile_all({"Ethernet4": cfg(peer_port_id="x" * 255)})
        self.assertIn("Ethernet4", good)

    def test_multibyte_counts_octets_not_characters(self):
        _, errs = im.compile_all({"Ethernet4": cfg(peer_port_id="é" * 128)})   # 256 octets
        self.assertIn("Ethernet4", errs)

    def test_unknown_capability_rejected(self):
        _, errs = im.compile_all({"Ethernet4": cfg(peer_capabilities="bridge,toaster")})
        self.assertIn("toaster", errs["Ethernet4"])

    def test_new_2026_capability_accepted(self):
        good, _ = im.compile_all({"Ethernet4": cfg(peer_capabilities="c-vlan")})
        self.assertIn("Ethernet4", good)

    def test_duplicate_peer_detected_across_mac_spelling(self):
        good, errs = im.compile_all({
            "Ethernet4": cfg(peer_chassis_id="aa:bb:cc:dd:ee:01", peer_port_id="p1",
                             peer_chassis_id_subtype="mac-address"),
            "Ethernet8": cfg(peer_chassis_id="AA-BB-CC-DD-EE-01", peer_port_id="p1",
                             peer_chassis_id_subtype="4"),
        })
        self.assertEqual(len(errs), 1)
        self.assertIn("duplicate peer", list(errs.values())[0])


def _classify(i, n, others=None, link_up=True, verdict=None):
    res = run_engines(i, n, None) if n else {}
    if n:
        from topovalid.engines.base import EngineContext
        ctx = EngineContext({i.port: i, **(others or {})})
        res = run_engines(i, n, ctx)
        v, _, _ = aggregate(i, None, True, res)
    else:
        v = PortVerdict.NO_NEIGHBOR
    return sfve.classify(i.port, verdict or v, i, n, res, {i.port: i, **(others or {})}, link_up)


class SfveTests(unittest.TestCase):
    def test_swap_is_a1_critical(self):
        a = im.compile_port("Ethernet4", cfg(peer_chassis_id="aa:aa:aa:aa:aa:01", peer_port_id="e1"))
        b = im.compile_port("Ethernet8", cfg(peer_chassis_id="aa:aa:aa:aa:aa:02", peer_port_id="e1"))
        n = nbr(lldp_rem_chassis_id="aa:aa:aa:aa:aa:02", lldp_rem_port_id="e1")
        d = _classify(a, n, {"Ethernet8": b})
        self.assertEqual([(x.cls, x.severity) for x in d], [("A1", "critical")])
        self.assertGreaterEqual(d[0].confidence, 0.9)

    def test_known_other_device_is_a1_unknown_device_is_a3(self):
        a = im.compile_port("Ethernet4", cfg(peer_chassis_id="aa:aa:aa:aa:aa:01", peer_port_id="e1"))
        b = im.compile_port("Ethernet8", cfg(peer_chassis_id="aa:aa:aa:aa:aa:02", peer_port_id="e9"))
        known = _classify(a, nbr(lldp_rem_chassis_id="aa:aa:aa:aa:aa:02", lldp_rem_port_id="e5"),
                          {"Ethernet8": b})
        self.assertEqual(known[0].cls, "A1")
        rogue = _classify(a, nbr(lldp_rem_chassis_id="de:ad:be:ef:00:01", lldp_rem_port_id="e1"),
                          {"Ethernet8": b})
        self.assertEqual(rogue[0].cls, "A3")

    def test_wrong_port_same_device_is_a1_and_breakout_shape_is_a6_hint(self):
        i = mk_intent(peer_port_id="Ethernet3")
        d = _classify(i, nbr(lldp_rem_port_id="Ethernet3/1"))
        self.assertEqual({x.cls for x in d}, {"A1", "A6"})
        a6 = [x for x in d if x.cls == "A6"][0]
        self.assertTrue(a6.needs_corroboration)
        self.assertLess(a6.confidence, 0.5)

    def test_no_neighbor_with_carrier_is_a4_candidate_never_certain(self):
        d = _classify(mk_intent(), None, link_up=True)
        self.assertEqual({x.cls for x in d}, {"A2", "A4"})
        self.assertTrue(all(x.needs_corroboration for x in d))
        self.assertTrue(all(x.confidence < 0.5 for x in d))

    def test_no_neighbor_carrier_down_is_a2_only(self):
        d = _classify(mk_intent(), None, link_up=False)
        self.assertEqual([x.cls for x in d], ["A2"])

    def test_undeclared_port_with_neighbor_is_a3(self):
        d = sfve.classify("Ethernet99", PortVerdict.NOT_IN_INTENT, None, nbr(), {}, {}, True)
        self.assertEqual([x.cls for x in d], ["A3"])

    def test_role_fingerprint_is_a5(self):
        i = mk_intent(peer_capabilities="router,bridge", peer_sys_desc_regex="^NOPE")
        d = _classify(i, nbr(), verdict=PortVerdict.WARN)
        self.assertIn("A5", {x.cls for x in d})

    def test_match_has_no_defects(self):
        self.assertEqual(_classify(mk_intent(), nbr()), [])


class NodeScoreTests(unittest.TestCase):
    V = PortVerdict

    def test_all_match_passes_at_100(self):
        s = sfve.node_summary({"e%d" % i: self.V.MATCH for i in range(8)})
        self.assertEqual((s.score, s.admission), (100.0, "pass"))

    def test_single_mismatch_in_48_never_passes(self):
        v = {"e%d" % i: self.V.MATCH for i in range(47)}
        v["x"] = self.V.MISMATCH
        s = sfve.node_summary(v)
        self.assertGreaterEqual(s.score, 97.9)        # score alone would pass...
        self.assertEqual(s.admission, "quarantine")   # ...hard mismatch forbids it

    def test_many_mismatches_fail(self):
        v = {"e%d" % i: self.V.MATCH for i in range(10)}
        for k in range(4):
            v["m%d" % k] = self.V.MISMATCH
        s = sfve.node_summary(v)
        self.assertEqual(s.admission, "fail")

    def test_rogue_neighbor_blocks_pass(self):
        v = {"e%d" % i: self.V.MATCH for i in range(47)}
        s = sfve.node_summary(v, rogue_ports=1)
        self.assertGreater(s.score, 97.0)
        self.assertEqual(s.admission, "quarantine")
        # ...and on a tiny node the same rogue port is enough to fail it
        self.assertEqual(sfve.node_summary({"e1": self.V.MATCH}, rogue_ports=1).admission, "fail")

    def test_not_in_intent_is_not_scored(self):
        s = sfve.node_summary({"e1": self.V.MATCH, "e2": self.V.NOT_IN_INTENT})
        self.assertEqual((s.ports, s.score), (1, 100.0))

    def test_empty_node_is_100_pass(self):
        s = sfve.node_summary({})
        self.assertEqual((s.score, s.admission), (100.0, "pass"))

    def test_custom_weights(self):
        v = {"uplink": self.V.MISMATCH, "e1": self.V.MATCH}
        s = sfve.node_summary(v, weights={"uplink": 3.0})
        self.assertEqual(s.score, 25.0)


class EvidenceTests(unittest.TestCase):
    def _defect(self, corr=False):
        return sfve.Defect("A1", "Miswire", "critical", 0.95, "Ethernet4",
                           "topovalid/adjacency/swap_detect", {"expected": "x"},
                           needs_corroboration=corr)

    def test_record_is_content_addressed_and_deterministic(self):
        r1 = sfve.evidence_record("dut1", self._defect(), PortVerdict.MISMATCH, "h", "ADVISED", "advise", 100.0)
        r2 = sfve.evidence_record("dut1", self._defect(), PortVerdict.MISMATCH, "h", "ADVISED", "advise", 100.0)
        r3 = sfve.evidence_record("dut1", self._defect(), PortVerdict.MISMATCH, "h", "ADVISED", "advise", 101.0)
        self.assertEqual(r1["id"], r2["id"])
        self.assertNotEqual(r1["id"], r3["id"])
        self.assertIsNone(r1["signature"])            # explicitly not signed here

    def test_evidence_declares_zero_blast_radius_and_nothing_to_roll_back(self):
        r = sfve.evidence_record("dut1", self._defect(corr=True), PortVerdict.MISMATCH, "h",
                                 "ADVISED", "advise", 1.0)
        self.assertEqual(r["schema"], "topovalid.evidence/2")
        self.assertEqual(r["blast_radius"], {"config_changes": 0, "ports_affected": 0, "bgp_sessions": 0})
        self.assertIn("none required", r["rollback"])
        self.assertEqual(r["approval"]["scope"], "remediation")   # approval belongs to the change, not to topovalid

    def test_telemetry_publishes_defects_once_and_clears(self):
        w, fk = W(), Fake()
        t = Telemetry(w, fk)
        d = [self._defect()]
        t.publish_defects("dut1", "Ethernet4", d, PortVerdict.MISMATCH, "h", "IDLE", "", 1.0)
        t.publish_defects("dut1", "Ethernet4", d, PortVerdict.MISMATCH, "h", "IDLE", "", 2.0)
        self.assertEqual(sum(1 for e in fk.events if e[0] == "defect-detected"), 1)
        self.assertIn(("TOPOVALID_DEFECT", "Ethernet4|A1"), w.t)
        self.assertEqual(w.c[("Ethernet4", "defects")], 1)
        t.publish_defects("dut1", "Ethernet4", [], PortVerdict.MATCH, "h", "IDLE", "", 3.0)
        self.assertNotIn(("TOPOVALID_DEFECT", "Ethernet4|A1"), w.t)

    def test_node_admission_event_only_on_change(self):
        w, fk = W(), Fake()
        t = Telemetry(w, fk)
        ok = sfve.node_summary({"e1": PortVerdict.MATCH})
        bad = sfve.node_summary({"e1": PortVerdict.MISMATCH})
        t.publish_node(ok, 1.0)
        t.publish_node(ok, 2.0)
        self.assertEqual([e for e in fk.events if e[0] == "node-admission-changed"], [])
        t.publish_node(bad, 3.0)
        self.assertEqual(len([e for e in fk.events if e[0] == "node-admission-changed"]), 1)
        self.assertEqual(w.t[("TOPOVALID_NODE", "summary")]["admission"], "fail")


class StandardTimingTests(unittest.TestCase):
    """cl. 9.2.5.x / 9.1.5 driven timing."""

    def test_standard_ttl_formula_has_plus_one(self):
        # standard: interval*hold+1.  lldpd itself sends 120 (lldpd.c:1911).
        self.assertEqual(stdref.tx_ttl(), 121)
        self.assertEqual(stdref.tx_ttl(30, 4) - 1, 30 * 4)

    def test_latency_estimate_covers_a_peer_that_does_not_fast_start(self):
        w = stdref.recommended_probe_window()
        self.assertGreaterEqual(w, stdref.MSG_TX_INTERVAL_DEFAULT + stdref.LLDP_SYNCD_PERIOD)
        # the v2 default (20 s) would have expired before such a peer's next LLDPDU
        self.assertGreater(w, 20)

    def test_longer_peer_interval_widens_window(self):
        self.assertGreater(stdref.recommended_probe_window(msg_tx_interval=60),
                           stdref.recommended_probe_window())


class DuplicateTlvTests(unittest.TestCase):
    """cl. 9.2.8.7.3: copies with different content are all kept."""

    def _dup(self, a, b):
        import json
        tl = [{"type": 127, "oui": "00,80,c2", "oui-subtype": "11", "value": a},
              {"type": 127, "oui": "00,80,c2", "oui-subtype": "11", "value": b}]
        return nbr(lldp_rem_custom_tlvs=json.dumps(tl))

    def test_identical_copies_collapse(self):
        from topovalid.tlv import get_dcbx_pfc
        self.assertEqual(get_dcbx_pfc(self._dup("0818", "0818"))["enabled_priorities"], [3, 4])

    def test_differing_copies_are_ambiguous(self):
        from topovalid.tlv import AmbiguousTlv, get_dcbx_pfc
        with self.assertRaises(AmbiguousTlv):
            get_dcbx_pfc(self._dup("0818", "0808"))

    def test_attribute_engine_reports_unknown_not_a_guess(self):
        i = mk_intent(pfc_enable="3,4", dcbx_required=True)
        res = run_engines(i, self._dup("0818", "0808"), None)
        self.assertEqual(status(res["attribute"].results, "dcbx_pfc"), CheckStatus.UNKNOWN)


class SilenceDiagnosisTests(unittest.TestCase):
    def test_diagnose(self):
        d = sfve.diagnose_silence
        self.assertEqual(d(False, 0, 0), "link-down")
        self.assertIsNone(d(True, None, None))
        self.assertIsNone(d(None, 5, 0))
        self.assertEqual(d(True, 0, 0), "peer-silent")
        self.assertEqual(d(True, 6, 6), "frames-discarded")
        self.assertEqual(d(True, 6, 0), "frames-no-entry")

    def test_peer_silent_raises_a4_with_higher_confidence(self):
        d = _classify_silence("peer-silent")
        a4 = [x for x in d if x.cls == "A4"][0]
        self.assertGreater(a4.confidence, 0.35)
        self.assertTrue(a4.needs_corroboration)

    def test_discarded_frames_are_not_a_one_way_link(self):
        d = _classify_silence("frames-discarded")
        self.assertEqual([x.cls for x in d], ["A2"])
        self.assertIn("9.2.8.7.1", d[0].note)

    def test_no_counters_keeps_v3_0_behaviour(self):
        d = _classify_silence(None)
        self.assertEqual({x.cls for x in d}, {"A2", "A4"})
        self.assertEqual([x.confidence for x in d if x.cls == "A4"], [0.35])


def _classify_silence(silence):
    i = mk_intent()
    return sfve.classify(i.port, PortVerdict.NO_NEIGHBOR, i, None, {}, {i.port: i}, True, silence)


if __name__ == "__main__":
    unittest.main()
