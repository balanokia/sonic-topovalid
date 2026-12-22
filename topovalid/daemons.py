"""Daemon entry points (REFERENCE SKELETON; logic lives in pure modules).

    topovalid-intentd      compile + validate CONFIG_DB intent                (writes STATE_DB)
    topovalid-engined E    run engine E (adjacency | attribute)               (writes STATE_DB)
    topovalid-mitigationd  verdicts -> leased overlay records, events and,
                           in operator-override, hold REQUESTS; counts the two
                           node action counters           (STATE_DB, COUNTERS_DB)
    topovalid-assured      carries out hold requests: the ONLY CONFIG_DB
                           writer (PORT admin_status only)                  (see assured.py)
    topovalid-telemetryd   consolidated STATE_DB view + events               (writes STATE_DB)
"""
import json
import signal
import sys
import time

from . import intent as intent_mod
from .dbio import Db, EventSink, MitStore, NodeCounters, StateWriter
from .engines import ENGINES
from .engines.base import EngineContext
from .mitigation import DEFAULT_HOLD_CHECKS, MitigationConfig, MitigationController
from .models import (EngineResult, Mode, PortIntent, PortVerdict,
                     ENGINE_ADJACENCY, ENGINE_ATTRIBUTE)
from .sfve import ScoreConfig, classify, diagnose_silence, node_summary
from .stdref import parse_age_seconds
from .syslogx import NullSyslog, Syslog
from .telemetry import Telemetry, override_fields
from .tlv import neighbor_from_appl
from .verdict import aggregate, consistent

SAFETY_SECS = 30.0       # full re-read of cached state, a net under a missed event (P0-2)
HEARTBEAT_SECS = 30.0    # telemetryd: full pass, and the longest a row goes without a write (P0-5)

INTENT_T = "TOPOLOGY_INTENT"
INTENT_STATE_T = "TOPOVALID_INTENT_STATE"
ENGINE_T = "TOPOVALID_ENGINE_RESULT"


def _select(db):
    return db.s.Select()


def load_intent_state(db):
    """One scan of TOPOVALID_INTENT_STATE: (intents, errors, waived ports).  The stored
    `canonical` is the *effective* entry (profile and fallback already applied), so a
    consumer never needs TOPOLOGY_PROFILE.  Waived ports are not intents."""
    out, errs, waived = {}, {}, set()
    for k in db.keys(db.state, INTENT_STATE_T):
        f = db.get_all(db.state, INTENT_STATE_T, k)
        if f.get("waived") == "true":
            waived.add(k)
            continue
        if f.get("valid") == "true":
            out[k] = intent_mod.compile_port(k, json.loads(f["canonical"]))
        else:
            errs[k] = f.get("error", "invalid")
    return out, errs, waived


def load_intents(db):
    """Engines consume *compiled* intent from STATE_DB (single compiler)."""
    out, errs, _ = load_intent_state(db)
    return out, errs


def load_waived(db):
    """Ports an operator has set `admin disabled` on (still in TOPOVALID_INTENT_STATE)."""
    return load_intent_state(db)[2]


def _table(db, conn, name):
    return {k: db.get_all(conn, name, k) for k in db.keys(conn, name)}


def _port_names(db):
    return set(db.keys(db.config, "PORT"))


# ---------------------------------------------------------------- intentd
def intentd(slog=None):
    """The one compiler.  Reads CONFIG_DB TOPOLOGY_INTENT, TOPOLOGY_PROFILE,
    TOPOVALID_CONFIG (intent_fallback) and DEVICE_NEIGHBOR; writes STATE_DB
    TOPOVALID_INTENT_STATE only (invariant I1)."""
    slog = slog or NullSyslog()
    db = Db()
    sel = _select(db)
    subs = [db.subscribe(sel, db.config, t)
            for t in (INTENT_T, "TOPOLOGY_PROFILE", "TOPOVALID_CONFIG", "DEVICE_NEIGHBOR")]
    w = StateWriter(db)
    last = {}            # port -> record last written, so unchanged ports cause no STATE_DB event
    counts = [None]      # (valid, invalid, waived) last logged
    slog.log("STARTED", process="intentd", mode="-")

    def recompile():
        cfg = _table(db, db.config, INTENT_T)
        profiles = _table(db, db.config, "TOPOLOGY_PROFILE")
        fallback = db.get_all(db.config, "TOPOVALID_CONFIG", "global").get("intent_fallback", "none")
        dn = _table(db, db.config, "DEVICE_NEIGHBOR") if fallback == "device_neighbor" else {}
        good, errs, waived, source, effective = intent_mod.compile_resolved(
            cfg, profiles, dn, fallback, _port_names(db))
        existing = set(db.keys(db.state, INTENT_STATE_T))
        for port in existing - set(effective):
            w.delete(INTENT_STATE_T, port)
            last.pop(port, None)
        for port in effective:
            canon = json.dumps(effective[port], sort_keys=True)
            base = {"source": source.get(port, "explicit"), "canonical": canon}
            if port in errs:
                rec = dict(base, valid="false", hash="", waived="false", error=errs[port])
            elif port in waived:
                rec = dict(base, valid="true", hash="", waived="true", error="")
            else:
                rec = dict(base, valid="true", hash=good[port].digest(), waived="false", error="")
            if last.get(port) != rec or port not in existing:   # rewrite only on change
                w.set(INTENT_STATE_T, port, rec)
                if port in errs and (last.get(port) or {}).get("error") != errs[port]:
                    slog.log("INTENT_INVALID", port=port, error=errs[port])    # once per change
                last[port] = rec
        now_counts = (len(good), len(errs), len(waived))
        if now_counts != counts[0]:
            counts[0] = now_counts
            slog.log("INTENT_COMPILED", valid=now_counts[0], invalid=now_counts[1], waived=now_counts[2])
    recompile()
    while True:
        st, _ = sel.select(5000)
        if st == db.s.Select.OBJECT:
            for sst in subs:
                list(db.drain(sst))
            recompile()


# ---------------------------------------------------------------- engined
def engined(name, slog=None):
    """One validation engine.  P0-2 / P0-4: the intent, the LAG members and the PFC map are read
    once (start, an INTENT_STATE event, the 30 s safety pass) and kept in `cache`; an LLDP event
    then costs one read of its own row and a digest comparison, and an age-only change stops
    there.  v9 first cut reloaded all of it for every event (2N + 4 reads, O(N squared))."""
    slog = slog or NullSyslog()
    db = Db()
    eng = ENGINES[name]()
    sel = _select(db)
    s_nbr = db.subscribe(sel, db.appl, "LLDP_ENTRY_TABLE")
    s_int = db.subscribe(sel, db.state, INTENT_STATE_T)
    w = StateWriter(db)

    seen = {}
    cache = {"intents": {}, "idig": {}, "ctx": EngineContext({}, {}, {})}

    def reload():
        """Full read of everything an evaluation needs besides the neighbor row."""
        intents, _ = load_intents(db)
        for gone in [p for p in seen if p not in intents]:     # deleted, waived or now invalid
            seen.pop(gone)
            w.delete(ENGINE_T, "%s|%s" % (gone, name))
        lag = {}
        for k in db.keys(db.config, "PORTCHANNEL_MEMBER"):       # "PortChannel1|Ethernet0"
            pc, _, member = k.partition("|")
            lag[member] = pc
        pfc = {}
        for p in intents:
            v = db.get_all(db.config, "PORT_QOS_MAP", p).get("pfc_enable")
            if v:
                pfc[p] = [int(x) for x in v.split(",")]
        cache["intents"] = intents
        cache["idig"] = {p: i.digest() for p, i in intents.items()}
        cache["ctx"] = EngineContext(intents, lag, pfc)

    def evaluate(port):
        i = cache["intents"].get(port)
        if i is None:                      # not an intent port: nothing to validate
            return
        f = db.get_all(db.appl, "LLDP_ENTRY_TABLE", port)
        if not f:
            seen.pop(port, None)
            w.delete(ENGINE_T, "%s|%s" % (port, name))
            return
        nbr = neighbor_from_appl(port, f)
        idig, ndig = cache["idig"][port], nbr.digest()
        key = (port, idig, ndig)
        if seen.get(port) == key:          # time_mark-only refresh: nothing to do
            return
        seen[port] = key
        res = EngineResult(name, port, idig, ndig, eng.evaluate(i, nbr, cache["ctx"]), time.time())
        w.set(ENGINE_T, "%s|%s" % (port, name), res.to_state_fields())

    def evaluate_all():
        reload()
        for port in cache["intents"]:
            evaluate(port)

    slog.log("STARTED", process="engine-" + name, mode="-")
    evaluate_all()
    while True:
        st, obj = sel.select(30000)       # periodic safety re-evaluation
        if st == db.s.Select.OBJECT:
            # SWIG hands back a fresh wrapper, so `obj is s_nbr` is not reliable: always
            # drain both subscribers (otherwise select() keeps firing on undrained data).
            keys = [k for k, _op, _ in db.drain(s_nbr)]
            had_intent = bool(list(db.drain(s_int)))
            if had_intent or not keys:
                evaluate_all()
            else:
                for k in set(keys):
                    evaluate(k)
        else:
            evaluate_all()


# ----------------------------------------------------------- mitigationd
def _csv(v):
    return tuple(x.strip() for x in str(v or "").split(",") if x.strip())


def read_global(db):
    return parse_global(db.get_all(db.config, "TOPOVALID_CONFIG", "global"))


def parse_global(g):
    """MitigationConfig from the TOPOVALID_CONFIG|global row (pure)."""
    c = MitigationConfig()
    try:
        c.mode = Mode(g.get("mode", "monitor"))
    except ValueError:                       # e.g. a leftover v3 "enforce": fail safe to monitor
        c.mode = Mode.MONITOR
        c.mode_note = "unknown mode value %r" % g.get("mode")
    if c.mode == Mode.OVERRIDE and str(g.get("override_ack", "false")).lower() != "true":
        c.mode = Mode.ADVISORY               # operator-override without the acknowledgement: fail safe
        c.mode_note = "operator-override needs override_ack = true"
    for k, cast in (("confirm_count", int), ("confirm_secs", float), ("release_count", int),
                    ("lease_secs", float), ("systemic_pct", float), ("systemic_min_ports", int),
                    ("hold_secs", float), ("hold_backoff", float), ("hold_max_secs", float),
                    ("probe_secs", float), ("hold_max_cycles", int), ("hold_max_ports", int)):
        if g.get(k):
            setattr(c, k, cast(g[k]))
    c.hold_checks = _csv(g.get("hold_checks@", g.get("hold_checks"))) or DEFAULT_HOLD_CHECKS
    c.hold_exclude = frozenset(_csv(g.get("hold_exclude@", g.get("hold_exclude"))))
    if g.get("escalation") in ("release", "quarantine"):
        c.escalation = g["escalation"]
    return c


def collect_verdict(db, port, intents, errs):
    f = db.get_all(db.appl, "LLDP_ENTRY_TABLE", port)
    intent = intents.get(port)
    results = {}
    for e in (ENGINE_ADJACENCY, ENGINE_ATTRIBUTE):
        row = db.get_all(db.state, ENGINE_T, "%s|%s" % (port, e))
        if row:
            results[e] = EngineResult.from_state_fields(e, port, row)
    if intent and f and not consistent(results, intent, neighbor_from_appl(port, f).digest()):
        return None                       # engines still catching up
    return aggregate(intent, errs.get(port), bool(f), results) + (intent, results)


def mitigationd(slog=None):
    """Level-triggered: engine events start a verdict sequence, then every port
    whose mitigation state is not IDLE is re-sampled once per second.  (v3 only reacted to
    engine events, which are suppressed when nothing changes, so a static mismatch
    would have stayed at PENDING 1 of N.)"""
    slog = slog or NullSyslog()
    db = Db()
    cfg = read_global(db)
    # wall clock for leases and display, monotonic clock for hold and probe timing (R7)
    counters = NodeCounters(db)
    counters.ensure()                  # COUNTERS_DB TOPOVALID_COUNTERS:node, never reset by a restart
    ctl = MitigationController(cfg, MitStore(db), EventSink(slog, counters), time.time, time.monotonic)
    slog.log("STARTED", process="mitigationd", mode=cfg.mode.value)
    if cfg.mode == Mode.OVERRIDE:
        slog.log("OVERRIDE_ARMED", hold_max_ports=cfg.hold_max_ports)
    stale = ctl.recover(MitStore(db).load_all())     # withdraw whatever a previous run left; re-derive
    if stale:
        slog.log("RECOVERED", count=stale)
    seen = {"mode": cfg.mode.value, "note": ""}      # last values logged
    sel = _select(db)
    subs = [db.subscribe(sel, db.state, ENGINE_T), db.subscribe(sel, db.config, "TOPOVALID_CONFIG"),
            db.subscribe(sel, db.state, "TOPOVALID_OVERRIDE_STATE"),
            db.subscribe(sel, db.state, INTENT_STATE_T)]
    last_sample = {}
    epoch = [db.get_all(db.config, "TOPOVALID_CONFIG", "global").get("override_epoch")]
    # P0-2 / P0-6: compiled intent and the global row are read at start, on their own events,
    # and every SAFETY_SECS as a net under a missed event; not once per second as in the first cut
    intents, errs = load_intents(db)
    ctl.total_ports = len(intents)
    last_full = time.monotonic()

    def feed(p, intents, errs):
        r = collect_verdict(db, p, intents, errs)
        if r:
            v, failed, adv, i, _ = r
            fresh = True
            m = ctl.ports.get(p)
            if m is not None and m.state == "PROBING":      # only neighbors learned after the release count
                f = db.get_all(db.appl, "LLDP_ENTRY_TABLE", p)
                age = parse_age_seconds(neighbor_from_appl(p, f).time_mark) if f else None
                fresh = ctl.is_fresh(p, age)
            ctl.on_verdict(p, v, i, failed, fresh)
            last_sample[p] = time.time()

    while True:
        st, obj = sel.select(1000)
        full = time.monotonic() - last_full >= SAFETY_SECS
        cfg_event = reload_intents = full
        ports, acks = set(), []
        if st == db.s.Select.OBJECT:
            # drain every subscriber (see engined: `obj is sst` is not reliable under SWIG)
            for k, op, f in db.drain(subs[0]):
                ports.add(k.split("|")[0])
            if list(db.drain(subs[1])):
                cfg_event = True
            for k, op, f in db.drain(subs[2]):             # acknowledgements from assured
                if op == "SET":
                    acks.append((k, f))
            if list(db.drain(subs[3])):
                reload_intents = True
        if any(p not in intents and p not in errs for p in ports):
            reload_intents = True                          # an engine result for an intent we do not know yet
        if full:
            last_full = time.monotonic()
        if reload_intents:
            intents, errs = load_intents(db)
            ctl.total_ports = len(intents)
        if cfg_event:
            row = db.get_all(db.config, "TOPOVALID_CONFIG", "global")
            ctl.cfg.__dict__.update(parse_global(row).__dict__)
            _log_mode(slog, ctl.cfg, seen)
        for k, f in acks:
            ctl.on_ack(k, f.get("state", ""), f.get("reason", ""), f.get("episode_id", ""))
        if cfg_event:
            new_epoch = row.get("override_epoch")
            if new_epoch != epoch[0]:                      # `config topovalid override reset`
                epoch[0] = new_epoch
                ctl.reset()
        now = time.time()
        ports |= {p for p, m in ctl.ports.items() if now - last_sample.get(p, 0) >= 1.0}
        for p in ports:
            feed(p, intents, errs)
        ctl.tick()


def _log_mode(slog, cfg, seen):
    """Syslog the effective mode when it changes, and when a configured mode is not honoured.
    `seen` holds what was logged last, so a persistent condition is logged once."""
    eff = cfg.mode.value
    if eff != seen["mode"]:
        slog.log("MODE_CHANGED", old=seen["mode"], new=eff)
        if cfg.mode == Mode.OVERRIDE:
            slog.log("OVERRIDE_ARMED", hold_max_ports=cfg.hold_max_ports)
        seen["mode"] = eff
    if cfg.mode_note != seen["note"]:
        seen["note"] = cfg.mode_note
        if cfg.mode_note:
            slog.log("MODE_DOWNGRADED", effective=eff, reason=cfg.mode_note)


# ---------------------------------------------------------- telemetryd
def telemetryd(slog=None):
    """Consolidated STATE_DB view.  P0-5: event driven.  An engine result, an overlay record, an
    acknowledgement, a PORT_TABLE change or an undeclared neighbor makes ONE port dirty and only
    that port is looked at; a change of intent or of TOPOVALID_CONFIG, and a safety pass every
    HEARTBEAT_SECS, look at all ports.  A row is written only when its content changed, or to
    refresh `last_update` once per HEARTBEAT_SECS (telemetry.Telemetry, heartbeat).  The first
    cut looked at every port every 5 s and rewrote every row (about 13 reads and one write per
    port per pass)."""
    slog = slog or NullSyslog()
    db = Db()
    tel = Telemetry(StateWriter(db), EventSink(slog), heartbeat=HEARTBEAT_SECS)
    slog.log("STARTED", process="telemetryd", mode="-")
    sel = _select(db)
    s_eng = db.subscribe(sel, db.state, ENGINE_T)
    s_mit = db.subscribe(sel, db.state, MitStore.TABLE)
    s_ovr = db.subscribe(sel, db.state, "TOPOVALID_OVERRIDE_STATE")
    s_port = db.subscribe(sel, db.appl, "PORT_TABLE")
    s_int = db.subscribe(sel, db.state, INTENT_STATE_T)
    s_cfg = db.subscribe(sel, db.config, "TOPOVALID_CONFIG")
    s_nbr = db.subscribe(sel, db.appl, "LLDP_ENTRY_TABLE")
    rx_prev = {}          # port -> (frame_in, frame_discard) at the previous look
    published = set()     # ports with per-port records published by this process
    verdicts = {}         # port -> PortVerdict at its last look (the node summary needs all of them)
    rogue_now = set()     # undeclared ports with a neighbor, as last reported (class A3)
    rogue_dig = {}        # port -> digest of the neighbor last reported
    lldp_ports = set(db.keys(db.appl, "LLDP_ENTRY_TABLE"))   # one KEYS at start (P0-3), then events
    c = {}                # cached state, replaced by reload()

    def reload():
        intents, errs, waived = load_intent_state(db)
        g = db.get_all(db.config, "TOPOVALID_CONFIG", "global")
        sc = ScoreConfig()
        if g.get("score_pass_min"):
            sc.pass_min = float(g["score_pass_min"])
        if g.get("score_fail_below"):
            sc.fail_below = float(g["score_fail_below"])
        c.update(intents=intents, errs=errs, waived=waived, ports=_port_names(db), g=g, sc=sc,
                 sc_pct=float(g.get("systemic_pct") or 25.0),
                 sc_min=int(g.get("systemic_min_ports") or 4),
                 mode=g.get("mode", "monitor"),
                 node=db.get_all(db.config, "DEVICE_METADATA", "localhost").get("hostname", "unknown"))

    def look(p, now):
        """Verdict, per-port record and defects of one declared port."""
        intents, errs = c["intents"], c["errs"]
        r = collect_verdict(db, p, intents, errs)
        if not r:
            return                             # the engines are still catching up
        v, failed, adv, i, res = r
        m = db.get_all(db.state, MitStore.TABLE, p)
        tel.publish(p, v, failed, adv, i, res, _mit_state(m, now),
                    m.get("reason", ""), c["mode"], now, override=_override(db, p, m))
        verdicts[p] = v
        published.add(p)
        f = db.get_all(db.appl, "LLDP_ENTRY_TABLE", p)
        nbr = neighbor_from_appl(p, f) if f else None
        link_up = _link_up(db, p)
        silence = None
        if nbr is None:
            silence = diagnose_silence(link_up, *_rx_delta(db, p, rx_prev))
        defects = classify(p, v, i, nbr, res, intents, link_up, silence)
        tel.publish_defects(c["node"], p, defects, v, i.digest() if i else "",
                            _mit_state(m, now), now)

    def rogue_look(p, full, now):
        """An undeclared port that still has an LLDP neighbor (class A3).  Only PORT-table ports
        count (eth0 and friends are not part of the fabric), only when the operator wants them
        reported, and a waived port is never rogue.  True if something was (re)published."""
        intents, errs = c["intents"], c["errs"]
        declared = p in intents or p in errs
        f = {}
        if (p in lldp_ports and not declared and p not in c["waived"] and p in c["ports"]
                and c["g"].get("undeclared_policy", "report") == "report"):
            f = db.get_all(db.appl, "LLDP_ENTRY_TABLE", p)
        if f:
            nbr = neighbor_from_appl(p, f)
            d = nbr.digest()
            if not full and p in rogue_now and rogue_dig.get(p) == d:
                return False                   # age-only refresh of a neighbor already reported
            rogue_now.add(p)
            rogue_dig[p] = d
            tel.publish_defects(c["node"], p, classify(p, PortVerdict.NOT_IN_INTENT, None, nbr, {},
                                                       intents, _link_up(db, p)),
                                PortVerdict.NOT_IN_INTENT, "", "IDLE", now)
            return True
        if p in rogue_now:                     # neighbor gone, or the port got an intent
            rogue_now.discard(p)
            rogue_dig.pop(p, None)
            if not declared:
                tel.publish_defects(c["node"], p, [], PortVerdict.NOT_IN_INTENT, "", "IDLE", now)
            return True
        return False

    def run_pass(full, dirty, nbr_ports):
        now = time.time()
        if full:
            reload()
            keep = set(c["intents"]) | set(c["errs"])
            for p in published - keep:         # left the intent: its records must not outlive it
                tel.drop(p)
                verdicts.pop(p, None)
            published.intersection_update(keep)
            dirty, nbr_ports = keep, lldp_ports | rogue_now
        else:
            dirty = {p for p in dirty if p in c["intents"] or p in c["errs"]}
        for p in dirty:
            look(p, now)
        rogue_changed = False
        for p in nbr_ports:
            rogue_changed |= rogue_look(p, full, now)
        if (full or dirty or rogue_changed) and (verdicts or rogue_now or c["waived"]):
            meta = db.get_all(db.config, "TOPOLOGY_INTENT_META", "current")
            tel.publish_node(node_summary(verdicts, len(rogue_now), cfg=c["sc"],
                                          systemic_pct=c["sc_pct"], systemic_min_ports=c["sc_min"]), now,
                             extra={"intent_source": meta.get("source", ""),
                                    "intent_revision": meta.get("revision", ""),
                                    "waived_ports": str(len(c["waived"]))})

    run_pass(True, set(), set())
    last_full = time.monotonic()
    while True:
        st, obj = sel.select(5000)
        dirty, nbr_ports, everything = set(), set(), False
        if st == db.s.Select.OBJECT:
            # drain every subscriber (see engined: `obj is sst` is not reliable under SWIG)
            for sst in (s_eng, s_mit, s_ovr, s_port):
                for k, _op, _f in db.drain(sst):
                    dirty.add(k.split("|")[0])
            for k, op, _f in db.drain(s_nbr):
                nbr_ports.add(k)
                if op == "DEL":
                    lldp_ports.discard(k)
                else:
                    lldp_ports.add(k)
            everything = bool(list(db.drain(s_int))) | bool(list(db.drain(s_cfg)))
        full = everything or time.monotonic() - last_full >= HEARTBEAT_SECS
        if full:
            last_full = time.monotonic()
        if full or dirty or nbr_ports:
            run_pass(full, dirty, nbr_ports)


def _override(db, port, mit):
    """Effective admin_status, its owner and the hold state, for TOPOLOGY_VALIDATION_TABLE.
    admin_status comes from APPL_DB (what portmgrd applied), never from a request."""
    return override_fields(db.get_all(db.state, "TOPOVALID_OVERRIDE_STATE", port),
                           db.get_all(db.appl, "PORT_TABLE", port).get("admin_status", ""),
                           db.get_all(db.config, "PORT", port).get("admin_status", ""), mit)


def _mit_state(m, now):
    """State of an overlay record, treating an expired lease as IDLE (R6)."""
    if not m or float(m.get("lease_expires", "0") or 0) < now:
        return "IDLE"
    return m.get("state", "IDLE")


def _rx_delta(db, port, prev):
    """(frames, discarded) received since the last call, from COUNTERS_DB
    LLDP_STATISTICS:<port> (written by lldp_syncd).  (None, None) on the first
    look or when the counters are absent."""
    f = db.get_all(db.counters, "LLDP_STATISTICS", port)
    try:
        cur = (int(f["frame_in"]), int(f.get("frame_discard", 0)))
    except (KeyError, ValueError):
        return None, None
    old = prev.get(port)
    prev[port] = cur
    if old is None or cur[0] < old[0]:       # first look, or lldpd restarted
        return None, None
    return cur[0] - old[0], cur[1] - old[1]


def _link_up(db, port):
    """APPL_DB PORT_TABLE|<port> oper_status; None if unknown."""
    o = db.get_all(db.appl, "PORT_TABLE", port).get("oper_status")
    return None if not o else o == "up"


def _roles():
    return "intentd", "engined", "mitigationd", "assured", "telemetryd"


def _install_term(slog, process):
    """SIGTERM / SIGINT: one NOTICE line, then a clean exit (supervisord stops us this way)."""
    def _term(_sig, _frm):
        slog.log("STOPPING", process=process, reason="signal")
        sys.exit(0)
    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)


def main():
    role = sys.argv[1] if len(sys.argv) > 1 else ""
    if role not in _roles():
        sys.exit("usage: topovalid {intentd|engined <adjacency|attribute>|mitigationd|assured|telemetryd}")
    process = ("engine-" + sys.argv[2]) if role == "engined" and len(sys.argv) > 2 else role
    slog = Syslog(process)                      # ident topovalid#<process>
    if role != "assured":                     # assured installs its own handler (rule E7)
        _install_term(slog, process)
    try:
        if role == "intentd":
            intentd(slog)
        elif role == "engined":
            engined(sys.argv[2], slog)
        elif role == "mitigationd":
            mitigationd(slog)
        elif role == "assured":
            from .assured import assured     # the only importer of confwriter
            assured(slog)
        elif role == "telemetryd":
            telemetryd(slog)
    except SystemExit:
        raise
    except Exception as e:                       # one ERR line, then let supervisord restart the container
        slog.log("FATAL", process=process, error="%s: %s" % (type(e).__name__, e))
        raise


if __name__ == "__main__":
    main()
