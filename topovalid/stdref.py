"""Protocol facts from IEEE Std 802.1AB-2026, used by the validation engines.

Only *facts* (enumerations, numeric limits, formulas) are encoded here, each
with a clause reference to the standard.  No text of the standard is
reproduced.  Obtain the standard from IEEE to read the normative wording.

Why this module exists
----------------------
v2 compared every identifier case-insensitively and treated the subtype as an
opaque string.  The 2026 text shows that is wrong in two ways:

  * Chassis ID and Port ID use DIFFERENT subtype numbering
    (MAC address is 4 for chassis, 3 for port; interface name is 6 / 5).
  * Whether two values are "equal" depends on the subtype: a MAC address is a
    binary value (case is only a rendering detail) while `locally assigned`
    and `interface name` are strings for which case is significant.
"""
import re
from typing import Optional

# --- Table 8-1  TLV type values (cl. 8.4.1) -------------------------------
TLV_END = 0
TLV_CHASSIS_ID = 1
TLV_PORT_ID = 2
TLV_TTL = 3
TLV_PORT_DESC = 4
TLV_SYS_NAME = 5
TLV_SYS_DESC = 6
TLV_SYS_CAP = 7
TLV_MGMT_ADDR = 8
TLV_MANIFEST = 9            # XLLDP (cl. 8.6.1; Extended LLDP is cl. 6.9)
TLV_EXT_REQUEST = 10        # XLLDP (cl. 8.6.2)
TLV_EXT_IDENT = 11          # XLLDP (cl. 8.6.3)
TLV_ORG_SPECIFIC = 127      # cl. 8.7

# --- Table 8-2  chassis ID subtype (cl. 8.5.2.2) ---------------------------
CHASSIS_SUBTYPES = {
    1: "chassis-component", 2: "interface-alias", 3: "port-component",
    4: "mac-address", 5: "network-address", 6: "interface-name", 7: "local",
}
# --- Table 8-3  port ID subtype (cl. 8.5.3.2) ------------------------------
PORT_SUBTYPES = {
    1: "interface-alias", 2: "port-component", 3: "mac-address",
    4: "network-address", 5: "interface-name", 6: "agent-circuit-id", 7: "local",
}

# --- Table 8-4  system capabilities, bit positions 1..11 (cl. 8.5.8.1) ------
CAPABILITY_BITS = {
    1: "other", 2: "repeater", 3: "bridge", 4: "wlan", 5: "router",
    6: "telephone", 7: "docsis", 8: "station", 9: "c-vlan", 10: "s-vlan",
    11: "tpmr",
}
# VERIFIED in sonic-buildimage src/lldpd/lldpd-1.0.16/src/lldp-const.h:250-257:
# lldpd defines only LLDP_CAP_* 0x01..0x80 = bits 1..8 (Other, Repeater, Bridge,
# WLAN, Router, Telephone, DOCSIS, Station).  Bits 9..11 (C-VLAN, S-VLAN, TPMR)
# cannot be represented by lldpd, so a peer running lldpd never shows them; the
# intent validator accepts all 11 names because other peers may advertise them.
LLDPD_1_0_16_CAPS = {"other", "repeater", "bridge", "wlan", "router",
                     "telephone", "docsis", "station"}

# --- Field length limits ---------------------------------------------------
MAX_TLV_INFO_STRING = 511       # 9-bit length field (cl. 8.4)
MAX_ID_OCTETS = 255             # chassis ID / port ID value, subtype excluded (Fig. 8-4/8-5)
MIN_ID_INFO_LEN, MAX_ID_INFO_LEN = 2, 256   # rx validation range (cl. 9.2.8.7.1)

# --- Recommended defaults (cl. 9.2.5.x) ------------------------------------
MSG_TX_INTERVAL_DEFAULT = 30    # s
MSG_TX_HOLD_DEFAULT = 4
TX_FAST_INIT_DEFAULT = 4        # LLDPDUs in the fast-start burst
MSG_FAST_TX_DEFAULT = 1         # s between fast-start LLDPDUs
REINIT_DELAY_DEFAULT = 2        # s


def tx_ttl(msg_tx_interval: int = MSG_TX_INTERVAL_DEFAULT,
           msg_tx_hold: int = MSG_TX_HOLD_DEFAULT) -> int:
    """txTTL = min(65535, msgTxInterval * msgTxHold + 1)   (cl. 9.2.5.23).

    NOTE: lldpd 1.0.16 sends interval * hold (no +1): lldpd.c:1911-1912, so a
    SONiC peer advertises 120 s where the standard formula gives 121 s."""
    return min(65535, msg_tx_interval * msg_tx_hold + 1)


LLDP_SYNCD_PERIOD = 10          # s, lldp_syncd DEFAULT_UPDATE_INTERVAL (sonic-buildimage)


# v4: topovalid never takes a port down, so it no longer probes.  The helper is kept as a
# latency estimate (derived, unmeasured): how long a changed link can take to appear in
# APPL_DB when its peer does not fast-start.
def recommended_probe_window(msg_tx_interval: int = MSG_TX_INTERVAL_DEFAULT,
                             sync_period: int = LLDP_SYNCD_PERIOD,
                             slack: int = 10) -> int:
    """Shortest probe window that still observes a conformant peer.

    Cl. 9.1.5 lets a peer keep its entry for us across our port bounce, so it
    may not see a "new neighbor" (cl. 9.2.5.7) and therefore not fast-start
    (cl. 9.2.5.19).  Its next LLDPDU can then be a full msgTxInterval away,
    and lldp_syncd adds up to one sync period before APPL_DB shows it.
    """
    return msg_tx_interval + sync_period + slack


# ---------------------------------------------------------------------------
_MAC_RE = re.compile(r"^[0-9a-f]{2}([:\-.]?[0-9a-f]{2}){5}$", re.I)


def subtype_name(kind: str, value) -> Optional[str]:
    """Normalise a subtype given as number ("4"), name ("mac"), or None.

    kind: "chassis" | "port".  Returns the canonical name or None if the value
    is empty; raises ValueError for an unknown subtype.
    """
    if value is None or str(value).strip() == "":
        return None
    table = CHASSIS_SUBTYPES if kind == "chassis" else PORT_SUBTYPES
    s = str(value).strip().lower()
    if s.isdigit():
        n = int(s)
        if n not in table:
            raise ValueError("%s ID subtype %d is reserved/unknown" % (kind, n))
        return table[n]
    aliases = {"mac": "mac-address", "macaddr": "mac-address",
               "ifname": "interface-name", "if-name": "interface-name",
               "ifalias": "interface-alias", "netaddr": "network-address",
               "ip": "network-address", "locally-assigned": "local",
               "circuit-id": "agent-circuit-id"}
    s = aliases.get(s, s.replace("_", "-"))
    if s not in table.values():
        raise ValueError("unknown %s ID subtype %r" % (kind, value))
    return s


def _mac_canon(s: str) -> str:
    h = re.sub(r"[^0-9a-f]", "", s.lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def canon_id(subtype: Optional[str], value: Optional[str]) -> str:
    """Canonical comparison form of a Chassis ID / Port ID value.

    * mac-address      : 6 octets, case/separator insensitive
    * network-address  : decoded form is what lldpd/lldp_syncd render; compare
                         case-insensitively (IPv6 hex digits)
    * everything else  : exact, case-sensitive string (locally assigned,
                         interface name/alias, ...)  - cl. 8.5.2/8.5.3
    """
    v = (value or "").strip()
    if subtype == "mac-address" and _MAC_RE.match(v):
        return _mac_canon(v)
    if subtype == "network-address":
        return v.lower()
    if subtype is None and _MAC_RE.match(v):
        # subtype unknown (not in intent / not exported): a MAC-shaped value is
        # compared as a MAC; anything else exactly.
        return _mac_canon(v)
    return v


def ids_equal(kind: str, exp_value: Optional[str], exp_subtype,
              obs_value: Optional[str], obs_subtype) -> bool:
    """Subtype-aware identifier comparison.

    If the intent names a subtype and the neighbor advertises a different one,
    the identifiers are NOT equal even if the strings happen to coincide
    (a local string "00:11:22:33:44:55" is not the MAC address 00-11-22-33-44-55).
    """
    try:
        es = subtype_name(kind, exp_subtype)
    except ValueError:
        es = None
    try:
        os_ = subtype_name(kind, obs_subtype)
    except ValueError:
        os_ = None
    if es and os_ and es != os_:
        return False
    st = es or os_
    return canon_id(st, exp_value) == canon_id(st, obs_value)


def id_octets(value: str) -> int:
    return len((value or "").encode("utf-8"))


def parse_age_seconds(time_mark) -> Optional[float]:
    """lldp_syncd publishes lldp_rem_time_mark as str(int(seconds)) of lldpd's
    port *age* (lldpctl_k_port_age == p_lastchange).  Returns None if absent."""
    try:
        return float(str(time_mark))
    except (TypeError, ValueError):
        return None
