"""The ONLY CONFIG_DB write path of topovalid (rules E1 and E2).

Used by topovalid-assured and by nothing else (tests/test_v7_override.py scans for it).
The vocabulary is closed: one field of one table.  Anything else raises, so a bug
elsewhere cannot widen what topovalid may write.

    PORT|<ifname>              admin_status  = "up" | "down"        (mod_entry: other fields kept)

There is no ownership record in CONFIG_DB (HLD Appendix D): who holds a port is the
volatile STATE_DB row TOPOVALID_OVERRIDE_STATE, written by assured through its own
acknowledgement store, not through this module.

Writes go through swsscommon's ConfigDBConnector, the same Python path every SONiC
daemon uses for CONFIG_DB.  `connector` is injectable for tests.
"""

PORT_TABLE = "PORT"
ADMIN_VALUES = ("up", "down")


def _connect():
    from swsscommon.swsscommon import ConfigDBConnector   # imported lazily: tests need no swss
    c = ConfigDBConnector()
    c.connect(wait_for_init=False)
    return c


class ConfigWriter:
    def __init__(self, connector=None):
        self.c = connector or _connect()

    def set_admin(self, port: str, value: str) -> None:
        if value not in ADMIN_VALUES:
            raise ValueError("admin_status must be up or down, not %r" % (value,))
        self._check_port(port)
        self.c.mod_entry(PORT_TABLE, port, {"admin_status": value})

    @staticmethod
    def _check_port(port: str) -> None:
        if not port or "|" in port or not port.startswith("Ethernet"):
            raise ValueError("not a port name: %r" % (port,))
