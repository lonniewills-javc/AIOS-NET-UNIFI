# Authenticated UniFi inventory verification

Date: November 29, 2026. Task: `TASK-AIOS-NET-UNIFI-20260714-001`.

## Verified outcome

Authenticated Network site, adopted-device, and connected-client reads succeeded through Ubiquiti's documented Network Connector for the intended existing console. The first fully paginated inventory completed at **2026-11-29T13:25:47.928431Z** (**06:25:47 America/Phoenix**).

| Observed inventory | Count |
| --- | ---: |
| Adopted infrastructure devices | 7 |
| U6+ access points | 6 |
| USW Pro 24 PoE switches | 1 |
| Connected clients | 69 |
| Wireless clients | 43 |
| Wired clients | 26 |
| Resolved upstream-device associations | 69 |

The collection reported `partial: false`; every returned client association resolved against the observed adopted-device inventory. These are controller-reported counts at the recorded observation time. They do not establish continuous monitoring, a complete history of disconnected clients, physical switch ports, or completeness of per-device metrics.

Protected inventory evidence: `RESULT-AR-AIOS-DD09FA9C-756A-4C1A-887B-39D88689359D`.

## Credential boundary resolved

The human administrator applied the exact Secret Accessor binding on the existing `JAVC_AIOS_Unifi` secret for the dedicated `javc-unifi-diagnostics` runtime. The delivery workflow independently verified that binding before execution.

The credential-delivery launcher was corrected to use the Python interpreter bundled with the official Google Cloud CLI image. Synthetic checks and execution with networking disabled passed before actual delivery. [AIOS run 46266854025](https://github.com/lonniewills-javc/AIOS/actions/runs/46266854025), from source `4c5a118fc5bb8aa63904c17d1df883f7f4655db0`, completed encrypted delivery and removed the completed one-time job.

RFID01 installed the key through the guarded local installer with root ownership and mode0600. The secret plaintext remained within the protected delivery/installation path; it is not included in this record. Installation evidence: `RESULT-AR-AIOS-C66E7F6C-39D1-4CCB-BB63-CC6261071123`.

## Explicit connector selection

The installed key's local Network `sites` request returned HTTP401. The documented, explicitly selected Network Connector route for the same intended console subsequently returned authenticated sites successfully. That result is a Network integration read, distinct from Site Manager host discovery.

Protected site-read evidence: `RESULT-AR-AIOS-5C75FC91-CB16-4E15-A5D1-FA6F05321145`.

This source package supports the explicit public-certificate-trust profile while preserving private-CA support for local profiles. It removes inherited private-CA configuration when the public profile omits `caFile`; certificate and hostname verification stay enabled. It does not automatically switch routes after an authentication failure, create credentials, change IAM, or modify the network.

The optional `--inventory-only` command collects the fully paginated device/client overviews and exact upstream associations without per-device detail/statistics calls. Its explicit `collectionScope` distinguishes inventory completeness from metrics completeness. See the [diagnostic README](../../diagnostics/README.md).

## Publication and remaining work

This record preserves the authenticated observation and reviewed source behavior. At this publication milestone, normal launcher/profile deployment remains pending and requires its own source-hash and invocation evidence. The aggregate topology update and AP audit are ongoing.

The private named-client dashboard feed is not implemented by this package. A successful operator inventory read must not be presented as a live dashboard feed or continuous collector. Verified private inventory must reach the existing authenticated presentation boundary through a governed data path before that claim is made.

No named client rows, credential values, raw MAC/IP addresses, or actual cloud console identifier are included in public source or this record. Preserve detailed operational rows in the authorized private operator context and use evidence references and aggregate counts for public source history.
