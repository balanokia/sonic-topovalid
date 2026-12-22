"""Engine 2 - Link-attribute / QoS engine  (operational contract).

Answers: "does the link carry the VLAN / LAG / frame-size / lossless-QoS
contract the design declares?"
IEEE 802.1 OUI 00-80-c2 : Port VLAN ID (subtype 1; 802.1Q-2022 Annex D),
                          DCBX PFC / ETS (802.1Q-2022 cl. 38.4, per 802.1AB-2026 cl. 6.8)
IEEE 802.3 OUI 00-12-0f : Max Frame Size (subtype 4; 802.3-2022 cl. 79),
                          Link Aggregation (subtype 3; 802.1AB-2026 cl. 6.8 points to
                          802.1AX-2020 Annex F for its definition)
Organizationally specific TLV definitions are NOT in 802.1AB itself (cl. 8.7);
OUI/subtype numbers here come from lldpd's decoder and remain TO VERIFY
against those documents.
"""
from typing import List

from ..models import (CheckResult, CheckStatus, ENGINE_ATTRIBUTE, Neighbor,
                      PortIntent)
from ..tlv import AmbiguousTlv, get_dcbx_ets, get_dcbx_pfc
from .base import EngineContext, ValidationEngine


class AttributeEngine(ValidationEngine):
    name = ENGINE_ATTRIBUTE
    checks = ("pvid", "lag", "max_frame_size", "dcbx_pfc", "dcbx_ets")

    def evaluate(self, intent: PortIntent, nbr: Neighbor,
                 ctx: EngineContext) -> List[CheckResult]:
        return [self._pvid(intent, nbr), self._lag(intent, nbr, ctx),
                self._mfs(intent, nbr), self._pfc(intent, nbr, ctx),
                self._ets(intent, nbr)]

    def _pvid(self, i, n):
        if i.expected_pvid is None:
            return CheckResult("pvid", CheckStatus.SKIP)
        if n.pvid is None:
            return self.missing(i, "pvid", str(i.expected_pvid))
        return self.cmp("pvid", i.expected_pvid, n.pvid, n.pvid == i.expected_pvid)

    def _lag(self, i, n, ctx):
        if i.expected_lag is None:
            return CheckResult("lag", CheckStatus.SKIP)
        local = ctx.local_lag_of.get(i.port)           # CONFIG_DB PORTCHANNEL_MEMBER
        want_none = i.expected_lag.lower() == "none"
        if want_none:
            ok = local is None and not n.agg_port_id
            return self.cmp("lag", "none", "local=%s,peer_agg=%s" % (local, n.agg_port_id), ok)
        if local != i.expected_lag:
            return self.cmp("lag", i.expected_lag, local, False, "local membership differs")
        if n.agg_port_id is None:
            return self.missing(i, "lag", i.expected_lag)
        return self.cmp("lag", i.expected_lag, "peer_agg=%s" % n.agg_port_id,
                        n.agg_port_id != 0, "peer not aggregated" if n.agg_port_id == 0 else None)

    def _mfs(self, i, n):
        if i.expected_max_frame_size is None:
            return CheckResult("max_frame_size", CheckStatus.SKIP)
        if n.max_frame_size is None:
            return self.missing(i, "max_frame_size", str(i.expected_max_frame_size))
        return self.cmp("max_frame_size", i.expected_max_frame_size, n.max_frame_size,
                        n.max_frame_size == i.expected_max_frame_size)

    def _pfc(self, i, n, ctx):
        if i.pfc_enable is None:
            return CheckResult("dcbx_pfc", CheckStatus.SKIP)
        try:
            pfc = get_dcbx_pfc(n)
        except AmbiguousTlv as e:
            return CheckResult("dcbx_pfc", CheckStatus.UNKNOWN,
                               ",".join(map(str, i.pfc_enable)), None, str(e))
        if pfc is None:
            if i.dcbx_required:
                return CheckResult("dcbx_pfc", CheckStatus.FAIL, ",".join(map(str, i.pfc_enable)),
                                   None, "DCBX PFC TLV required but absent")
            return self.missing(i, "dcbx_pfc", ",".join(map(str, i.pfc_enable)))
        want, got = sorted(i.pfc_enable), pfc["enabled_priorities"]
        local = ctx.local_pfc.get(i.port)
        detail = None
        ok = want == got
        if ok and local is not None and sorted(local) != want:
            ok, detail = False, "peer matches intent but local PORT_QOS_MAP pfc_enable=%s" % local
        return self.cmp("dcbx_pfc", ",".join(map(str, want)), ",".join(map(str, got)), ok, detail)

    def _ets(self, i, n):
        if i.ets_tc_bandwidth is None:
            return CheckResult("dcbx_ets", CheckStatus.SKIP)
        exp = ",".join("%d:%d" % kv for kv in sorted(i.ets_tc_bandwidth.items()))
        try:
            ets = get_dcbx_ets(n)
        except AmbiguousTlv as e:
            return CheckResult("dcbx_ets", CheckStatus.UNKNOWN, exp, None, str(e))
        if ets is None:
            if i.dcbx_required:
                return CheckResult("dcbx_ets", CheckStatus.FAIL, exp, None,
                                   "DCBX ETS TLV required but absent")
            return self.missing(i, "dcbx_ets", exp)
        got = {tc: bw for tc, bw in ets["tc_bandwidth"].items() if tc in i.ets_tc_bandwidth}
        obs = ",".join("%d:%d" % kv for kv in sorted(got.items()))
        return self.cmp("dcbx_ets", exp, obs, got == i.ets_tc_bandwidth)
