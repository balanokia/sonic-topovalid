"""v6 intent-configuration revision: profiles, waiver, DEVICE_NEIGHBOR fallback.

Pure tests (no database).  Written for the v6 design; NOT yet run in the design
session (see TEST_PLAN_V6.md, T6-8).
"""
import json
import unittest

from topovalid import intent as I

PORTS = {"Ethernet0", "Ethernet4", "Ethernet8"}
PROF = {"uplink": {"peer_capabilities": "router", "expected_max_frame_size": "9100",
                   "enforce_checks@": "chassis_id,port_id", "missing_tlv_policy": "fail"}}


class ResolveTests(unittest.TestCase):
    def test_explicit_leaf_beats_profile(self):
        cfg = {"Ethernet0": {"profile": "uplink", "expected_max_frame_size": "9216",
                             "peer_chassis_id": "aa:bb:cc:00:00:01", "peer_port_id": "Eth1"}}
        eff, errs, waived, src = I.resolve(cfg, PROF)
        self.assertEqual(errs, {})
        self.assertEqual(eff["Ethernet0"]["expected_max_frame_size"], "9216")
        self.assertEqual(eff["Ethernet0"]["peer_capabilities"], "router")
        self.assertEqual(eff["Ethernet0"]["missing_tlv_policy"], "fail")
        self.assertEqual(src["Ethernet0"], "profile:uplink")
        self.assertNotIn("profile", eff["Ethernet0"])

    def test_leaf_list_from_profile_compiles(self):
        cfg = {"Ethernet0": {"profile": "uplink", "peer_chassis_id": "sw1", "peer_port_id": "e1"}}
        good, errs, waived, src, eff = I.compile_resolved(cfg, PROF)
        self.assertEqual(errs, {})
        self.assertEqual(good["Ethernet0"].enforce_checks, ["chassis_id", "port_id"])

    def test_unknown_profile_is_an_error_not_a_crash(self):
        eff, errs, _, _ = I.resolve({"Ethernet0": {"profile": "nope"}}, PROF)
        self.assertIn("unknown profile", errs["Ethernet0"])

    def test_waived_port_is_not_compiled_and_not_invalid(self):
        cfg = {"Ethernet0": {"admin": "disabled", "peer_chassis_id": "x", "expected_pvid": "99999"}}
        good, errs, waived, _, _ = I.compile_resolved(cfg)
        self.assertEqual(good, {})
        self.assertEqual(errs, {})
        self.assertEqual(waived, {"Ethernet0"})

    def test_waived_port_does_not_trigger_duplicate_peer_check(self):
        same = {"peer_chassis_id": "sw1", "peer_port_id": "e1"}
        cfg = {"Ethernet0": dict(same), "Ethernet4": dict(same, admin="disabled")}
        good, errs, waived, _, _ = I.compile_resolved(cfg)
        self.assertIn("Ethernet0", good)
        self.assertEqual(errs, {})

    def test_bad_admin_value(self):
        _, errs, _, _ = I.resolve({"Ethernet0": {"admin": "maybe"}})
        self.assertIn("bad admin", errs["Ethernet0"])

    def test_effective_entry_is_json_stable(self):
        cfg = {"Ethernet0": {"profile": "uplink", "peer_chassis_id": "sw1", "peer_port_id": "e1"}}
        eff = I.resolve(cfg, PROF)[0]["Ethernet0"]
        self.assertEqual(json.loads(json.dumps(eff, sort_keys=True)), eff)
        I.compile_port("Ethernet0", eff)          # what an engine does with `canonical`


class DeviceNeighborTests(unittest.TestCase):
    DN = {"spine1": {"name": "spine1.lab", "local_port": "Ethernet0", "port": "Ethernet12"},
          "mgmt": {"name": "oob", "local_port": "eth0"}}

    def test_derivation_only_for_port_table_ports(self):
        out, errs = I.derive_from_device_neighbor(self.DN, PORTS)
        self.assertEqual(set(out), {"Ethernet0"})
        self.assertEqual(out["Ethernet0"]["peer_sys_name"], "spine1.lab")
        self.assertEqual(out["Ethernet0"]["enforce_checks"], "sys_name")

    def test_fallback_off_by_default(self):
        eff, _, _, _ = I.resolve({}, None, self.DN, "none", PORTS)
        self.assertEqual(eff, {})

    def test_explicit_entry_wins_and_is_not_merged(self):
        cfg = {"Ethernet0": {"peer_chassis_id": "sw9", "peer_port_id": "p9"}}
        eff, _, _, src = I.resolve(cfg, None, self.DN, "device_neighbor", PORTS)
        self.assertNotIn("peer_sys_name", eff["Ethernet0"])
        self.assertEqual(src["Ethernet0"], "explicit")

    def test_disabled_explicit_entry_blocks_fallback(self):
        cfg = {"Ethernet0": {"admin": "disabled"}}
        eff, _, waived, _ = I.resolve(cfg, None, self.DN, "device_neighbor", PORTS)
        self.assertEqual(waived, {"Ethernet0"})
        self.assertNotIn("peer_sys_name", eff["Ethernet0"])

    def test_two_neighbors_on_one_port_are_ambiguous(self):
        dn = {"a": {"name": "a", "local_port": "Ethernet4"}, "b": {"name": "b", "local_port": "Ethernet4"}}
        good, errs, _, src, _ = I.compile_resolved({}, None, dn, "device_neighbor", PORTS)
        self.assertEqual(good, {})
        self.assertIn("more than one", errs["Ethernet4"])

    def test_fallback_source_label(self):
        good, errs, _, src, _ = I.compile_resolved({}, None, self.DN, "device_neighbor", PORTS)
        self.assertEqual(src["Ethernet0"], "device_neighbor")
        self.assertIn("Ethernet0", good)


if __name__ == "__main__":
    unittest.main()
