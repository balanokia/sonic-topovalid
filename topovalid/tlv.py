"""TLV helpers: APPL_DB LLDP_ENTRY_TABLE -> Neighbor, plus DCBX decoding.

VERIFIED against sonic-buildimage in this workspace
  * lldp_syncd publishes lldp_rem_* fields and lldp_rem_custom_tlvs
    (JSON array of {type, oui, oui-subtype, value-hex}).      daemon.py
  * lldpd 1.0.16 decodes DOT1 subtype 1-4 and DOT3 subtype 1-4 natively;
    any other DOT1/DOT3 subtype and DCBX OUI 00-1b-21 are kept in the
    "custom" list because ENABLE_CUSTOM is defined at build time.

NOT VERIFIED (flagged; confirm against IEEE Std 802.1Q Annex D / 802.1Qaz):
  * IEEE DCBX subtypes under OUI 00-80-c2:
        0x09 ETS Configuration, 0x0A ETS Recommendation,
        0x0B PFC Configuration, 0x0C Application Priority
  * bit/byte layout of the PFC and ETS TLV bodies below.
  Constants live in DCBX_SUBTYPES / the two decode_* functions so that a
  single reviewed change fixes them.
"""
import json
from typing import Dict, List, Optional

from .models import Neighbor

OUI_DOT1 = "0080c2"
OUI_DOT3 = "00120f"
OUI_DCBX_LEGACY = "001b21"      # lldpd LLDP_TLV_ORG_DCBX (CEE-era, unsupported)

DCBX_SUBTYPES = {              # TO VERIFY against the standard
    "ets_config": 0x09,
    "ets_recommendation": 0x0A,
    "pfc_config": 0x0B,
    "app_priority": 0x0C,
}

# Capability names: IEEE 802.1AB-2026 Table 8-4 has 11 bits.  lldpd 1.0.16
# renders bits 1..8 only (see stdref.LLDPD_1_0_16_CAPS); C-VLAN / S-VLAN / TPMR
# (bits 9..11) can therefore never be validated on a stock SONiC lldpd.
from .stdref import CAPABILITY_BITS as _CAPBITS            # noqa: E402
_CAP_NAMES = {n: n for n in _CAPBITS.values()}


def _norm_oui(s: str) -> str:
    return str(s).replace(":", "").replace("-", "").replace(",", "").replace(" ", "").lower()


def _csv(s: Optional[str]) -> List[str]:
    if not s:
        return []
    return [x.strip().lower() for x in str(s).replace(",", " ").split() if x.strip()]


def _int(s) -> Optional[int]:
    try:
        return int(str(s))
    except (TypeError, ValueError):
        return None


def neighbor_from_appl(port: str, f: Dict[str, str]) -> Neighbor:
    """Build a Neighbor from the hash stored at LLDP_ENTRY_TABLE:<port>."""
    customs = []
    raw = f.get("lldp_rem_custom_tlvs")
    if raw:
        try:
            customs = json.loads(raw)
        except ValueError:
            customs = []
    return Neighbor(
        port=port,
        chassis_id=f.get("lldp_rem_chassis_id"),
        chassis_id_subtype=f.get("lldp_rem_chassis_id_subtype"),
        port_id=f.get("lldp_rem_port_id"),
        port_id_subtype=f.get("lldp_rem_port_id_subtype"),
        port_desc=f.get("lldp_rem_port_desc"),
        sys_name=f.get("lldp_rem_sys_name"),
        sys_desc=f.get("lldp_rem_sys_desc"),
        cap_supported=_csv(f.get("lldp_rem_sys_cap_supported")),
        cap_enabled=_csv(f.get("lldp_rem_sys_cap_enabled")),
        pvid=_int(f.get("lldp_rem_port_vlan_id")),
        max_frame_size=_int(f.get("lldp_rem_max_frame_size")),
        agg_port_id=_int(f.get("lldp_rem_agg_port_id")),
        time_mark=f.get("lldp_rem_time_mark"),
        custom_tlvs=customs,
    )


class AmbiguousTlv(Exception):
    """Several copies of one organizationally specific TLV with different
    content.  IEEE Std 802.1AB-2026 cl. 9.2.8.7.3 keeps every such copy (the
    YANG model gives each an info-index), so picking "the first" would be a
    guess about the sender's intent."""


def find_custom_all(nbr: Neighbor, oui: str, subtype: int) -> List[bytes]:
    """All raw TLV info strings for (oui, subtype), in lldpctl order."""
    want = _norm_oui(oui)
    out: List[bytes] = []
    for t in nbr.custom_tlvs:
        if _norm_oui(t.get("oui", "")) != want:
            continue
        if _int(t.get("oui-subtype")) != subtype:
            continue
        hexs = str(t.get("value", "")).replace(" ", "").replace(":", "")
        try:
            out.append(bytes.fromhex(hexs))
        except ValueError:
            continue
    return out


def find_custom(nbr: Neighbor, oui: str, subtype: int) -> Optional[bytes]:
    """Return the raw TLV info string for (oui, subtype) or None.

    Byte-identical duplicates collapse to one value.  Differing duplicates
    raise AmbiguousTlv (cl. 9.2.8.7.3)."""
    copies = find_custom_all(nbr, oui, subtype)
    if not copies:
        return None
    if len(set(copies)) > 1:
        raise AmbiguousTlv("%d differing copies of %s/%d"
                           % (len(set(copies)), oui, subtype))
    return copies[0]


# --- DCBX decoders -------------------------------------------------------
# Layouts follow IEEE 802.1Qaz as remembered; they are *isolated here and
# must be reviewed against the standard before upstreaming* (see module doc).

def decode_pfc(body: bytes) -> Optional[Dict]:
    """PFC Configuration TLV body: byte0 = Willing|MBC|reserved|PFC cap(4b),
    byte1 = PFC enable bitmap (bit i = priority i)."""
    if len(body) < 2:
        return None
    enable = body[1]
    return {"willing": bool(body[0] & 0x80), "mbc": bool(body[0] & 0x40),
            "cap": body[0] & 0x0F,
            "enabled_priorities": [p for p in range(8) if enable & (1 << p)]}


def decode_ets_config(body: bytes) -> Optional[Dict]:
    """ETS Configuration TLV body: byte0 = Willing|CBS|reserved|max TCs(3b),
    bytes1-4 = priority->TC (8 x 4 bit), bytes5-12 = TC bandwidth (8 x 1B %),
    bytes13-20 = TSA (8 x 1B)."""
    if len(body) < 13:
        return None
    prio_to_tc = {}
    for i in range(4):
        prio_to_tc[2 * i] = (body[1 + i] >> 4) & 0x0F
        prio_to_tc[2 * i + 1] = body[1 + i] & 0x0F
    bw = {tc: body[5 + tc] for tc in range(8)}
    return {"willing": bool(body[0] & 0x80), "cbs": bool(body[0] & 0x40),
            "max_tcs": (body[0] & 0x07) or 8,
            "prio_to_tc": prio_to_tc, "tc_bandwidth": bw}


def get_dcbx_pfc(nbr: Neighbor) -> Optional[Dict]:
    body = find_custom(nbr, OUI_DOT1, DCBX_SUBTYPES["pfc_config"])
    return decode_pfc(body) if body is not None else None


def get_dcbx_ets(nbr: Neighbor) -> Optional[Dict]:
    body = find_custom(nbr, OUI_DOT1, DCBX_SUBTYPES["ets_config"])
    return decode_ets_config(body) if body is not None else None
