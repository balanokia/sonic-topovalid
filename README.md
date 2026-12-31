# sonic-topovalid

Topology assurance for SONiC (topovalid). It compares the LLDP neighbor a port
has with the neighbor the operator declared for it, and publishes the result in
STATE_DB. Redis is its only interface.

The package runs as six processes inside the `topovalid` container of
[sonic-buildimage](https://github.com/sonic-net/sonic-buildimage):
`intentd`, `engine-adjacency`, `engine-attribute`, `assured`, `mitigationd`
and `telemetryd`. The container is opt-in (`INCLUDE_TOPOVALID=y`) and the
feature is disabled by default.

Modes: `monitor` (default, report only), `advisory`, and `operator-override`.
Only `operator-override`, after an explicit acknowledgement, can change
`PORT admin_status` of a mismatching port.

## Layout

- `topovalid/` - the daemons and the shared library
- `tests/` - unit tests (`python3 -m pytest`); the tests that check the YANG
  models against the code are skipped unless the models are next to the package

The YANG models (`sonic-topovalid.yang`, `sonic-events-topovalid.yang`) are in
`sonic-buildimage/src/sonic-yang-models`. The CLI is in `sonic-utilities`.
