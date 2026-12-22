"""Intent Manager logic: CONFIG_DB TOPOLOGY_INTENT|<port> -> PortIntent.

Compilation = parse + range/enum validation + cross-port consistency checks.
Invalid entries are *reported* (STATE_DB TOPOVALID_INTENT_STATE) and never
silently dropped, so a bad ZTP payload cannot disable validation unnoticed.
"""
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .models import (CHECKS_ADJACENCY, CHECKS_ATTRIBUTE, PortIntent)
from .stdref import (CAPABILITY_BITS, MAX_ID_OCTETS, canon_id, id_octets,
                     subtype_name)

_ALL_CHECKS = set(CHECKS_ADJACENCY) | set(CHECKS_ATTRIBUTE)


def _list(s) -> List[str]:
    if s is None or s == "":
        return []
    if isinstance(s, (list, tuple)):
        return [str(x) for x in s]
    return [x.strip() for x in str(s).split(",") if x.strip()]


def _bitmap(s):
    if s is None or s == "":
        return None
    out = sorted({int(x) for x in _list(s)})
    if any(p < 0 or p > 7 for p in out):
        raise ValueError("pfc priority out of range 0..7")
    return out


def _ets(s):
    if s is None or s == "":
        return None
    out = {}
    for item in _list(s):
        tc, bw = item.split(":")
        tc, bw = int(tc), int(bw)
        if not (0 <= tc <= 7 and 0 <= bw <= 100):
            raise ValueError("ets tc/bw out of range")
        out[tc] = bw
    if sum(out.values()) > 100:
        raise ValueError("ets bandwidth sum > 100")
    return out


def compile_port(port: str, f: Dict[str, str]) -> PortIntent:
    """Raise ValueError with a human-readable reason on bad intent."""
    i = PortIntent(port=port)
    i.peer_chassis_id = f.get("peer_chassis_id") or None
    # subtype: accept number or name; store the canonical name (IEEE 802.1AB-2026 Tables 8-2/8-3)
    i.peer_chassis_id_subtype = subtype_name("chassis", f.get("peer_chassis_id_subtype"))
    i.peer_port_id = f.get("peer_port_id") or None
    i.peer_port_id_subtype = subtype_name("port", f.get("peer_port_id_subtype"))
    for what, v in (("peer_chassis_id", i.peer_chassis_id), ("peer_port_id", i.peer_port_id)):
        if v and id_octets(v) > MAX_ID_OCTETS:
            raise ValueError("%s longer than %d octets (cannot be advertised)" % (what, MAX_ID_OCTETS))
    i.peer_port_desc = f.get("peer_port_desc") or None
    i.peer_sys_name = f.get("peer_sys_name") or None
    i.peer_sys_desc_regex = f.get("peer_sys_desc_regex") or None
    if i.peer_sys_desc_regex:
        try:
            re.compile(i.peer_sys_desc_regex)
        except re.error as e:
            raise ValueError("bad peer_sys_desc_regex: %s" % e)
    i.peer_capabilities = [c.lower() for c in _list(f.get("peer_capabilities"))]
    badcap = [c for c in i.peer_capabilities if c not in CAPABILITY_BITS.values()]
    if badcap:
        raise ValueError("unknown capability %s (IEEE 802.1AB-2026 Table 8-4)" % ",".join(badcap))
    if f.get("expected_pvid"):
        i.expected_pvid = int(f["expected_pvid"])
        if not 1 <= i.expected_pvid <= 4094:
            raise ValueError("expected_pvid out of range 1..4094")
    i.expected_lag = f.get("expected_lag") or None
    if f.get("expected_max_frame_size"):
        i.expected_max_frame_size = int(f["expected_max_frame_size"])
        if not 64 <= i.expected_max_frame_size <= 16000:
            raise ValueError("expected_max_frame_size out of range")
    i.pfc_enable = _bitmap(f.get("pfc_enable"))
    i.ets_tc_bandwidth = _ets(f.get("ets_tc_bandwidth"))
    i.dcbx_required = str(f.get("dcbx_required", "false")).lower() == "true"
    # leaf-lists are stored in Redis as "<name>@" (comma separated); the JSON/ConfigDBConnector
    # view uses "<name>" (list).  Accept both.
    i.enforce_checks = _list(f.get("enforce_checks", f.get("enforce_checks@")))
    bad = [c for c in i.enforce_checks if c not in _ALL_CHECKS]
    if bad:
        raise ValueError("unknown enforce_checks: %s" % ",".join(bad))
    if f.get("action") not in (None, ""):
        # v9 first cut had a per-port action (alarm | advise | hold).  The mode is the only dial now
        # (HLD D.14); say so instead of silently ignoring a leftover leaf that used to allow a hold.
        raise ValueError("action was removed: the global mode is the only dial "
                         "(use hold_exclude and hold_max_ports to limit holds)")
    i.missing_tlv_policy = f.get("missing_tlv_policy", "unknown")
    if i.missing_tlv_policy not in ("unknown", "fail"):
        raise ValueError("bad missing_tlv_policy")
    return i


def compile_all(cfg: Dict[str, Dict[str, str]]
                ) -> Tuple[Dict[str, PortIntent], Dict[str, str]]:
    """Return (valid intents, {port: error}) incl. cross-port checks."""
    good: Dict[str, PortIntent] = {}
    errors: Dict[str, str] = {}
    for port, f in cfg.items():
        try:
            good[port] = compile_port(port, f)
        except (ValueError, KeyError) as e:
            errors[port] = str(e)
    # Cross-port: two local ports must not claim the same remote (chassis,port).
    seen: Dict[Tuple[str, str], str] = {}
    for port, i in sorted(good.items()):
        if i.peer_chassis_id and i.peer_port_id:
            key = (canon_id(i.peer_chassis_id_subtype, i.peer_chassis_id),
                   canon_id(i.peer_port_id_subtype, i.peer_port_id))
            if key in seen:
                errors[port] = "duplicate peer %s/%s also on %s" % (
                    key[0], key[1], seen[key])
            else:
                seen[key] = port
    for port in errors:
        good.pop(port, None)
    return good, errors


# ===================================================================== resolution
# v6 intent-configuration revision.  The CONFIG_DB intent a human or ZTP writes is
# *resolved* into one effective entry per port before it is compiled:
#
#   explicit TOPOLOGY_INTENT entry   (per leaf, wins)
#     <- TOPOLOGY_PROFILE named by its `profile` leaf   (fills unset leaves)
#   no entry at all, intent_fallback = device_neighbor
#     <- fields derived from DEVICE_NEIGHBOR
#
# `admin = disabled` waives the port.  Everything here is pure (no database); intentd
# feeds it dictionaries read from CONFIG_DB and stores the *effective* entry in STATE_DB,
# so the engines never need to know about profiles.

# Leaves a profile may carry (mirrors the `link-attributes` grouping in the YANG).
PROFILE_FIELDS = ("peer_sys_desc_regex", "peer_capabilities", "expected_pvid",
                  "expected_max_frame_size", "pfc_enable", "ets_tc_bandwidth",
                  "dcbx_required", "enforce_checks", "missing_tlv_policy")
_LEAF_LISTS = ("enforce_checks",)

SRC_EXPLICIT = "explicit"
SRC_DEVICE_NEIGHBOR = "device_neighbor"


def _has(f: Dict, k: str) -> bool:
    return f.get(k) not in (None, "") or f.get(k + "@") not in (None, "")


def _val(f: Dict, k: str):
    return f[k] if f.get(k) not in (None, "") else f.get(k + "@")


def _norm(f: Dict) -> Dict:
    """Copy of f with every leaf-list under its plain name (never `name@`)."""
    out = {k: v for k, v in f.items() if not k.endswith("@")}
    for k in _LEAF_LISTS:
        if _has(f, k):
            out[k] = _val(f, k)
    return out


def derive_from_device_neighbor(dn: Dict[str, Dict[str, str]],
                                ports: Optional[Iterable[str]] = None
                                ) -> Tuple[Dict[str, Dict[str, str]], Dict[str, str]]:
    """DEVICE_NEIGHBOR|<peer_name> {name, port, local_port, ...} -> intent per local port.

    Only the neighbor's hostname is made critical: DEVICE_NEIGHBOR carries the neighbor's
    port *name*, and which Port ID subtype a peer advertises varies, so port_id is checked
    but advisory.  There is no chassis ID, so swap detection has nothing to compare and
    stays SKIP.  Two entries for one local port are ambiguous: neither is used.
    """
    allowed = set(ports) if ports is not None else None
    out: Dict[str, Dict[str, str]] = {}
    errors: Dict[str, str] = {}
    for key in sorted(dn):
        f = dn[key]
        lp = f.get("local_port")
        if not lp or (allowed is not None and lp not in allowed):
            continue
        if not f.get("name") and not f.get("port"):
            continue
        if lp in out or lp in errors:
            errors[lp] = "DEVICE_NEIGHBOR lists more than one neighbor for %s" % lp
            out.pop(lp, None)
            continue
        e = {"enforce_checks": "sys_name"}
        if f.get("name"):
            e["peer_sys_name"] = f["name"]
        if f.get("port"):
            e["peer_port_id"] = f["port"]
        out[lp] = e
    return out, errors


def resolve(cfg: Dict[str, Dict[str, str]],
            profiles: Optional[Dict[str, Dict[str, str]]] = None,
            device_neighbor: Optional[Dict[str, Dict[str, str]]] = None,
            fallback: str = "none",
            ports: Optional[Iterable[str]] = None
            ) -> Tuple[Dict[str, Dict], Dict[str, str], Set[str], Dict[str, str]]:
    """Return (effective entry per port, {port: error}, waived ports, {port: source}).

    `ports`, when given, limits DEVICE_NEIGHBOR derivation to PORT-table ports.
    """
    profiles = profiles or {}
    effective: Dict[str, Dict] = {}
    errors: Dict[str, str] = {}
    waived: Set[str] = set()
    source: Dict[str, str] = {}
    for port, f in cfg.items():
        e = _norm(f)
        src = SRC_EXPLICIT
        name = e.pop("profile", None)
        if name:
            prof = profiles.get(name)
            if prof is None:
                errors[port] = "unknown profile %r" % name
                effective[port] = e
                continue
            for k in PROFILE_FIELDS:
                if not _has(e, k) and _has(prof, k):
                    e[k] = _val(prof, k)
            src = "profile:%s" % name
        admin = e.pop("admin", "enabled") or "enabled"
        e.pop("description", None)
        if admin not in ("enabled", "disabled"):
            errors[port] = "bad admin %r (enabled | disabled)" % admin
        elif admin == "disabled":
            waived.add(port)
        effective[port] = e
        source[port] = src
    if fallback == "device_neighbor" and device_neighbor:
        derived, derr = derive_from_device_neighbor(device_neighbor, ports)
        for port, e in derived.items():
            if port not in cfg:
                effective[port] = e
                source[port] = SRC_DEVICE_NEIGHBOR
        for port, msg in derr.items():
            if port not in cfg:
                errors[port] = msg
                effective.setdefault(port, {})
    return effective, errors, waived, source


def compile_resolved(cfg: Dict[str, Dict[str, str]],
                     profiles: Optional[Dict[str, Dict[str, str]]] = None,
                     device_neighbor: Optional[Dict[str, Dict[str, str]]] = None,
                     fallback: str = "none",
                     ports: Optional[Iterable[str]] = None):
    """resolve() then compile_all().

    Returns (good intents, {port: error}, waived ports, {port: source}, {port: effective entry}).
    A waived port is neither compiled nor reported invalid, and is not part of the
    cross-port duplicate check.
    """
    effective, errors, waived, source = resolve(cfg, profiles, device_neighbor, fallback, ports)
    todo = {p: e for p, e in effective.items() if p not in errors and p not in waived}
    good, cerrs = compile_all(todo)
    errors.update(cerrs)
    return good, errors, waived, source, effective
