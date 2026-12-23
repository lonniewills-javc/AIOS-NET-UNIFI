# Independent evidence checks for JAVC

ADR-AIOS-NET-UNIFI-261222-001 (proposed) / CR-AIOS-NET-UNIFI-261222-001 (draft)

This first increment is an offline Python 3.11+ utility. It generates a fresh run ID and compares separately obtained records for a single approved benign event. It never contacts a device, sends traffic, starts a listener or changes a rule. The operator must establish each record's provenance. A successful result means the supplied evidence agrees about one event. It cannot establish the authenticity of inputs, the absence of other intrusions or NVR account integrity.

## Commissioning checklist for the later pilot

1. Read the current UniFi device and port views. Record gateway and switch, LAN/WAN role, port number, physical patch, active and recent clients, aggregation, native VLAN, permitted tags and any reserved use. Exclude uplinks and operational devices, including cameras, the NVR and RFID. A down link alone cannot establish availability.
2. Review a dedicated test VLAN and zone, an unused access port with tagged networks blocked, isolation from production in both directions and management-plane denial. Keep inbound WAN closed. Define only necessary lab exceptions, capture the original profile and identify the rollback operator and independent management path before approval. If isolation or service continuity fails, disconnect the Pi, restore the saved profile and policies, and confirm recovery.
3. Use a dedicated Ethernet-only Pi with a supported Raspberry Pi OS Lite image, updates and synchronized UTC time. Prefer local console for initial setup. Keep wireless and remote services off unless separately needed. No reused operator credentials or production secrets. Only connect after the port and zone are verified. A DMZ device is behind the gateway. External coverage requires a separately authorized off-site source and independent evidence of the path.
4. Select an approved benign test with a known expected result. Vary the operator, origin and test case across separately logged runs. Record who operated the source, the observed path and proof of independent endpoint health in the restricted log. A gateway dashboard preview is a simulation. Never treat a timeout or missing log line as a block.

## Local workflow

Run from the repository root. Keep evidence outside source control and protect files with local user-only permissions. The plan command starts the observation window immediately. The following commands only handle local files.

```sh
python3 -m unittest discover -s diagnostics -p 'test_independent_validation.py'
umask 077
session_dir="$(mktemp -d)"
python3 diagnostics/independent_validation.py plan ips --seconds 300 --delivery > "$session_dir/plan.json"
# After the window, put independently verified, minimized receipts in receipts.json in that private folder.
python3 diagnostics/independent_validation.py check "$session_dir/plan.json" "$session_dir/receipts.json"
```

Choose one control per run. The window is 1 to 900 seconds. Include --delivery when verifying that a separate recipient actually received the alert. Each input is at most 16 KiB.

| Control | Required gateway record | Required endpoint record |
| --- | --- | --- |
| firewall | firewall_denied | absent_confirmed |
| ids (detect only) | ids_detected | received |
| ips (prevent) | ips_blocked | absent_confirmed |

The plan includes run (UUID4), control, delivery, start and end. Receipts are a JSON array. Supply one record per role with exactly these fields.

- run matches the plan. event is a shared opaque correlation ID (1–64 ASCII letters, digits, underscore or hyphen). Before assigning it, verify the original source and intended destination, direction, window and unique gateway event. If the event cannot be uniquely matched, leave the receipt missing. Keep the source records in the approved evidence store.
- at is UTC to whole seconds in YYYY-MM-DDTHH:MM:SSZ format. Sender comes first. Notification cannot predate the gateway event.
- role and result are sender (sent or error), gateway (table result, allowed or unknown), endpoint (received, absent_confirmed, timeout or unknown), and optionally notification (delivered, failed or unknown).
- For absent_confirmed only, add covered_from equal to plan start and use plan end for at. Require independent proof of continuous healthy endpoint observation for the entire window.
- simulated is a required boolean. Mark any fixture or preview true. Never attach raw payloads, network addresses, names, screenshots, tokens or free text.

Example of a single simulated record, with illustrative identifiers.

```json
{"run":"7c4fcb9f-5e90-4448-8b08-8468cc93e8ab","event":"lab_01","at":"2026-12-23T19:00:01Z","role":"sender","result":"sent","simulated":true}
```

Exit 0 from check means the requested control and any requested delivery were corroborated. Exit 1 covers failure, inconclusive evidence and simulation. Exit 2 rejects malformed or mismatched inputs. Review control_result and delivery_result separately. Missing roles, ambiguous matches and simulations never establish a successful check. The unit tests only exercise code paths. Remove the standalone files to revert this change.
