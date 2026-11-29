# Local Pi diagnostics — initial deployment and observations

Date: 2026-11-29 (America/Phoenix). Project: AIOS-NET-UNIFI.

## Deployment

RFID01 is the primary local diagnostic host. Its read-only UniFi client, network probe, credential-loading launcher, and ICMP header probe are installed under `/opt/javc/unifi-diagnostics`. The launcher is `sudo javc-unifi`.

RFID02 runs the wireless comparison probe under `/home/lonnie/unifi-diagnostics`, using its existing non-root account. This delivery does not install a daemon or recurring schedule.

Both devices are operated through the existing `execute_raspberry_ssh` connection. Source files were verified on the devices by SHA-256. The RFID and lobby services are independent of these on-demand scripts.

## Measured connectivity map

This is a logical connectivity map from live device observations. Physical switch ports and AP uplinks have not yet been read from the controller. The dotted edge below denotes an uplink whose physical route remains unknown.

```mermaid
flowchart TB
  WAN["Internet test address 1.1.1.1"] --- GW["Gateway 192.168.1.1"]
  GW --- LAN["JAVC LAN 192.168.1.0/24"]
  LAN --- CK["JAVC-CloudKey 192.168.1.19"]
  LAN -- "Ethernet, 1 Gbps" --- PI1["RFID01: Ethernet .119 / Wi-Fi .116"]
  LAN -. "AP uplink not yet mapped" .-> AP["Observed AP radio: channel 161"]
  AP -- "Wi-Fi" --- PI1
  AP -- "Wi-Fi" --- PI2["RFID02: Wi-Fi .134"]
```

Both Pis reported SSID **JAVC Operation 6 U6**, BSSID `6e:63:f8:96:46:7a`, channel **161**. The AP's controller device ID and management IP remain unknown; neither is inferred from the BSSID.

The CloudKey reported model `UCKG2`, firmware `6.0.19`, and Network version `11.0.104` through local UniFi discovery. These are fresh discovery responses, distinct from the historical July environment baseline.

## Initial measurements

Each listed probe uses 20 ICMP samples. These are reachability/latency measurements, not throughput tests.

| Path | Average round trip | Observed loss |
|---|---:|---:|
| RFID01 Ethernet → gateway, follow-up | 0.317 ms | 0% |
| RFID01 Ethernet → controller, follow-up | 1.735 ms | 0% |
| RFID01 Ethernet → Internet test address | 10.800 ms | 0% |
| RFID02 Wi-Fi → gateway | 3.456 ms | 0% |
| RFID02 Wi-Fi → controller | 3.124 ms | 0% |
| RFID02 Wi-Fi → Internet test address | 12.253 ms | 0% |
| RFID01 Wi-Fi → gateway, isolated header check | 3.815 ms | 0% |

Initial concurrent RFID01 tests produced substantial loss on its Wi-Fi gateway path, while a later isolated check returned all 20 replies on `wlan0`. Ethernet and Wi-Fi are active on the same subnet, so interface/return-path effects and intermittent conditions must be considered. These results do not establish an AP failure or the cause of any previous user-experienced slowness.

The ICMP probe recorded echo-header metadata and counts only. It did not record packet payloads.

## Duplicate-IP observations

Two bounded ARP-only scans on `192.168.1.0/24` observed **101** and **98** responding addresses. Neither found an IP with multiple competing responders. Common addresses did not change MAC between the windows.

**No duplicate IP has been confirmed by these observations.** They do not cover other VLANs, sleeping devices, or historical/intermittent conflicts. The authenticated controller's client, DHCP, and event information is needed to investigate a previously reported conflict further.

Raw client identity inventories are not committed. The sanitized measurements and execution evidence are in [the evidence JSON](../api-samples/pi-diagnostics-2026-11-29.json).

## Protected controller configuration

The primary host has root-protected configuration at `/etc/javc/unifi-diagnostics/config.json`, an explicit controller certificate trust file, and a local hostname mapping for `unifi.local` to the discovered CloudKey.

TLS certificate and hostname verification succeeded. The CloudKey private certificate needs OpenSSL's compatibility mode for older certificate extensions under Python 3.13. This is enabled only by the explicit private-CA setting; certificate/signature and hostname checks remain required. The observed certificate SHA-256 is:

`81c1e7b4210f6f25ed34de89feb16d4f39687571a1b159d97acc90228dc88e9e`

The API key is not installed yet. No authenticated UniFi site/device read has been claimed.

## Exact remaining credential boundary

Google WIF authentication succeeded through the existing AIOS repository and `aios-github-deployer@aios-320e3.iam.gserviceaccount.com`. The secret `JAVC_AIOS_Unifi` exists in `aios-320e3`.

The originally declared `javc-unifi-diagnostics@aios-320e3.iam.gserviceaccount.com` account did not exist; it was created during this setup. The deployer is denied both direct `secretmanager.versions.access` and `secretmanager.secrets.setIamPolicy` on the secret. No access grant succeeded, and no credential was retrieved.

An existing Secret Manager administrator must apply this single-secret binding:

```sh
gcloud secrets add-iam-policy-binding JAVC_AIOS_Unifi \
  --project=aios-320e3 \
  --member=serviceAccount:javc-unifi-diagnostics@aios-320e3.iam.gserviceaccount.com \
  --role=roles/secretmanager.secretAccessor \
  --condition=None
```

Evidence: [Google Cloud identity/provisioning run](https://github.com/lonniewills-javc/AIOS/actions/runs/46241897412).

An encrypted one-time delivery workflow is prepared in the AIOS branch `work/unifi-pi-credential-delivery-261129`. It verifies the binding, runs under the dedicated UniFi identity, encrypts the existing secret to a private key retained only on RFID01, and returns ciphertext. Plaintext must never be embedded in SSH `commandText`, because those commands are audited. The recipient certificate expires on 2026-12-01 UTC; regenerate the recipient pair and workflow certificate if delivery occurs after that date.

After the actual secret binding is granted, resume delivery and perform the first authenticated read. Whether the existing key is accepted by the local Network API remains to be tested; the secret name alone does not establish its authentication scope.

## On-demand commands

Primary wired and Wi-Fi comparison:

```sh
sudo python3 /opt/javc/unifi-diagnostics/network_probe.py \
  --interface eth0 --interface wlan0 \
  --controller 192.168.1.19 --wan-target 1.1.1.1
```

Primary duplicate-IP check:

```sh
sudo python3 /opt/javc/unifi-diagnostics/network_probe.py \
  --interface eth0 --controller 192.168.1.19 --arp-scan eth0
```

Wireless comparison host:

```sh
python3 /home/lonnie/unifi-diagnostics/network_probe.py \
  --interface wlan0 --controller 192.168.1.19 --wan-target 1.1.1.1
```

Targeted ICMP return-path inspection:

```sh
sudo python3 /opt/javc/unifi-diagnostics/icmp_path_probe.py \
  --interface wlan0 --target 192.168.1.1
```

Controller commands after credential delivery:

```sh
sudo javc-unifi sites
sudo javc-unifi snapshot --site-id SITE_ID
```

## AP inventory and proposed private dashboard

APs can be represented in the existing edge inventory using their actual UniFi controller/device IDs, device type, model, location and capabilities. Their management method is UniFi; Pi-specific Tailscale/SSH fields should apply only to SSH-managed devices. No AP has been registered with invented identifiers.

The requested dashboard is private to Will and the two named colleagues. Exact sign-in accounts must be resolved before granting access. Proposed first-screen content:

- Current health, measurement timestamps, and explicit visibility/data-quality state.
- Observed topology with separately identified unknown physical links.
- Evidence-backed issues: duplicate IP claims, offline devices, packet loss and weak links.
- Device detail and recent diagnostics.
- On-demand tests and bounded targeted packet analysis.

Authenticated AP/switch data is still needed for the full physical map. A switch mirror is needed to inspect selected traffic beyond the Pi's own connection; any controller-based capture facility must be confirmed against the installed device models. A dashboard has not yet been deployed or shared.

## Source corrections verified

Nine focused client tests pass. The client now retains documented radio retry percentages, reads device details for channel/width, and marks missing/unsupported statistics as partial. It does not invent airtime or interference measurements when the installed API does not return them.
