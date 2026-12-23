# Local readiness check for the dedicated test Pi

Use this alongside the [independent validation checklist](independent-validation.md) for the JAVC lab Pi. Only connect the Ethernet cable after a network administrator verifies the physical patch, dedicated access port, VLAN and firewall policy. A disconnected bench run will have incomplete link evidence.

Run at the Pi's console as an ordinary user with Python 3.11 or newer. The script reads local files and prints JSON. It sends no traffic, changes no configuration and needs no credentials.

```sh
python3 -B diagnostics/pi_preflight.py
```

Read the checks individually. Exit 0 means all local checks passed. Exit 1 means at least one failed or lacks evidence. Missing or unreadable evidence normally appears as `unknown`. Keep a failed or inconclusive Pi out of the live test until reviewed.

| Signal | What the check looks for |
| --- | --- |
| Platform and interpreter | A Raspberry Pi device-tree model, a Debian or Raspbian OS ID, and Python 3.11 or newer. Confirm image source, version and patches separately. |
| Wired link | A hardware-backed Ethernet-type `eth0` with no Wi-Fi markers, carrier present and operational state up. Different interface naming needs review. |
| Secondary paths | Every visible network interface except `eth0` and loopback is administratively down, including unassociated Wi-Fi. This cannot verify radio power or hidden interfaces. |
| Time evidence | A regular systemd-timesyncd synchronization marker written within the last hour, according to the local clock. The hour is a pilot threshold. A different time service may yield unknown. Verify actual clock agreement independently. |

The UTC timestamp comes from the Pi's clock. Even a local pass leaves upstream isolation unverified and live detection untested. Never use this snapshot as proof that an endpoint was continuously observed, an alert arrived, or an intrusion was prevented.

The tests use synthetic local files and do not require a Pi.

```sh
python3 -B -m unittest discover -s diagnostics -p 'test_pi_preflight.py' -v
```
