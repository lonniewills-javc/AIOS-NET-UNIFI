# UniFi diagnostic API client

No UI or controller changes. Python 3.10+, standard library only. Run from a trusted runtime with access to the controller, or use the official cloud connector if supported by the console and account.

## Governed passive telemetry persistence

The configured Cloud Run collector sends typed `NetworkTelemetry` operations to the existing AIOS Command Service through `/v1/object-commands`. It uses its own Google service identity and the fixed owner audience. `run_configured` does not create a Firestore client or fall back to direct datastore access. The legacy in-process store remains only for regression coverage and the original persistence semantics.

The domain owner derives datastore paths, validates the fixed project/controller/site scope, and owns policy initialization, run leases, immutable observations, inventory, aggregates, retention and independent readback. The collector sends closed record kinds and values; it cannot select arbitrary datastore paths. Exact unsigned 64-bit counters remain strings. Missing radio metrics remain missing and do not become zero or imply an RF measurement.

The approved policy remains a passive collection every thirty minutes, with raw observations for ninety days, run records for thirty days, hourly aggregates for thirteen months and daily aggregates for thirty-six months. Manual active tests and packet capture remain separate. A successful run requires the owner to confirm persistence and independently verify the stored observations.

The owner adapter is in `owner/`. Its service caller guard must be deployed and verified before an administrator adds any required invocation bindings. Collector and release identities are restricted to their respective telemetry operations; neither can invoke general human commands by supplying identity headers. The private AIOS release mirror pins this repository's commit and file hashes. Runtime release acceptance additionally requires a real collector response, owner readback, a regular scheduled collection and fresh data in the protected dashboard. Source tests alone do not establish live acceptance.

Run the contracts locally with:

    python -m unittest discover -s diagnostics -p 'test_*.py'
    node --test owner/*.test.mjs

## Configuration

Create a dedicated integration API key in UniFi Network > Integrations, using the least privilege available. Store it in Google Secret Manager or protected runtime configuration; never commit or paste it into chat. The runtime injects UNIFI_API_KEY. Set UNIFI_API_BASE to the HTTPS Network integration v1 base documented by your controller, typically https://<console>/proxy/network/integration/v1. For an approved remote cloud connector, use its documented HTTPS base instead. For a private CA, configure UNIFI_CA_FILE; TLS verification remains enabled.

### Explicit Cloud Connector profile

Ubiquiti documents the remote Network base as `https://api.ui.com/v1/connector/consoles/<console-id>/proxy/network/integration/v1`. Use the exact authorized console's full `id` from the Site Manager host response, including any suffix, rather than its hardware ID. See the official [Network OpenAPI server definitions](https://developer.ui.com/network/v11.0.97/openapi.json) and [Site Manager Connector contract](https://developer.ui.com/site-manager/v1.0.0/openapi.json).

Select that base explicitly in protected runtime configuration only after verifying the intended console identity and successful authenticated Network site/device/client reads using the existing authorized key. A successful cloud host listing alone does not establish Network inventory access. A rejected local request does not trigger a connector fallback. This selection does not create keys, change IAM, or alter controller/network configuration.

The protected `run_unifi.py` launcher accepts omitted or `null` `caFile` for standard public certificate trust and removes any inherited `UNIFI_CA_FILE`. Keep `privateCaCompatibility` false for that profile. An explicit private `caFile` and the existing `privateCaCompatibility` setting remain supported for local controller profiles; private certificate compatibility requires an explicit trust file. Certificate and hostname verification remain enabled in both profiles. Retain any prior local profile securely if needed for an explicit later selection; the launcher makes no automatic route selection.

## First live checks

    python diagnostics/unifi_diagnostics.py sites
    python diagnostics/unifi_diagnostics.py snapshot --site-id <site-id>

Authenticated site/device/client inventory through the explicitly selected, same-console Network Connector was verified on November 29, 2026. The [sanitized verification record](../docs/operations/AUTHENTICATED-INVENTORY-2026-11-29.md) records aggregate counts and protected evidence references. This establishes the observed inventory contract; deployment of the reviewed normal launcher/profile and a private named-client dashboard feed remain separate gates.

By default, output is JSON with an observation timestamp, adopted device inventory, latest per-device allowlisted statistics and aggregate client count. Partial readings are flagged; missing metrics are not zero. This default does not return client identities. Verify endpoint paths and field names against the installed Network version and a protected live response. Never publish live snapshots to this public repository.

## Explicit private client inventory

Work reference: `TASK-AIOS-NET-UNIFI-20260714-001`. The opt-in operation supports the authorized troubleshooting request to identify connected devices and their actual upstream AP or wired device:

    python diagnostics/unifi_diagnostics.py snapshot --site-id <site-id> --include-clients

On the protected RFID01 installation, after the reviewed source has been installed:

    sudo -n javc-unifi snapshot --site-id <site-id> --include-clients

`--include-clients` is only accepted with `snapshot`. It adds private `clients` and `clientInventory` fields; the aggregate-only default retains its existing output shape. The CLI writes JSON to standard output. Run the opt-in command only in an authorized private operator context. Do not send its output to public repositories, CI logs, static web assets, or an unrestricted diagnostic collector. This option does not save a client history, schedule collection, or change network configuration.

### Inventory without per-device metrics

For a device/AP map, request the paginated device and client overviews without additional per-device detail/statistics requests:

    sudo -n javc-unifi snapshot --site-id <site-id> --inventory-only --include-clients

`--inventory-only` is accepted only with `snapshot`. It uses the same pagination, client projection, and exact upstream-device association rules as a normal snapshot, and adds `collectionScope: "inventory-only"` to the result. Device interfaces and statistics are not collected in this mode. A complete inventory (`partial: false`) does not establish metrics completeness; consumers must honor `collectionScope` and display those metrics as not collected. Omitting `--include-clients` still returns only the aggregate client count. Omitting `--inventory-only` preserves the normal per-device diagnostic collection.

Each client retains only `id`, `name`, `type`, optional `connectedAt`, a valid optional `uplinkDeviceId`, and the derived `association`. Missing or blank names display as `Unnamed client`. Unsupported connection types display as `UNKNOWN`. The projection excludes raw MAC/IP fields, access/authorization details, credentials, and unrelated response content. Names and controller IDs are still private operational information; render names as text, not executable HTML.

### Actual AP and wired uplink resolution

The collector joins each client's `uplinkDeviceId` to an adopted device's exact `id` in the same site. A wireless association is labeled `access-point` only when the matched device's `features` includes `accessPoint`. A wired client receives `wired-uplink` when its upstream device is present. The association may include the actual `deviceId`, `deviceName`, and controller-reported `deviceState`; an offline infrastructure state is preserved rather than changed to online.

| Association status | Meaning |
| --- | --- |
| `resolved` | Exact upstream-device match; `kind` distinguishes AP and wired uplink. |
| `not-applicable` | VPN or Teleport connection; no AP relationship is asserted. |
| `not-reported` | The controller omitted the wired/wireless upstream reference. |
| `invalid-uplink` | The upstream reference does not have an accepted identifier shape; it is not exported. |
| `unresolved` | The reference is valid but absent from the returned adopted-device inventory. |
| `unexpected-uplink-type` | A wireless reference matched a device that does not report the AP feature. Its known name may be shown, but it is not labeled an AP. |
| `unsupported-client-type` | The connection type is unrecognized; no relationship is guessed. |

SSID, BSSID, signal strength, nearby APs, and device-name similarity never establish membership.

### Coverage, pagination, and freshness

The output states its coverage as **connected clients reported by this controller**. Each invocation covers one explicitly selected site. It does not establish a complete roster of sleeping, disconnected, forgotten, unmanaged, unadopted, otherwise invisible, or unauthorized-site devices. The `/clients` endpoint includes currently connected physical clients and active VPN connections; an empty connected list is not evidence that every absent device is offline.

`clientInventory.collectionComplete` means every reported page for this site was collected successfully with consistent pagination metadata. `associationsComplete` also requires every collected relationship to be resolved or not applicable. `returnedClientCount` is the number of projected records actually included. A known aggregate count is independent of unresolved AP names: collection can be complete while associations remain partial.

Requests use offset/limit pagination until `totalCount` is reached, including when an intermediate page is shorter than the requested limit. Missing/invalid metadata, changing totals, repeated IDs, inconsistent offsets/counts, premature empty pages, request failures, and the 10,000-record safety limit cause incomplete results. In that case, `connectedClientCount` is `null`, `partial` is true, and opted-in records collected before the failure may remain with `collectionComplete: false`. Failure messages contain a generic description or HTTP status only, never an upstream error body or credential-bearing URL. Failed device enumeration aborts the snapshot instead of returning a falsely complete inventory.

`observedAt` is snapshot completion time. Requests are sequential, not an atomic observation of every device. The snapshot does not refresh itself. Consumers must show its timestamp and partial state and distinguish a last observed association from a current live view. No new offline-client inference or historical tracking is introduced.

### Official schema evidence and privacy boundary

Field mapping is verified against Ubiquiti's [Network 11.0.97 OpenAPI specification](https://developer.ui.com/network/v11.0.97/openapi.json):

- `GET /v1/sites/{siteId}/clients` returns a paginated `Client overview page`; its `Client overview` discriminator includes `WIRELESS`, `WIRED`, `VPN`, and `TELEPORT`.
- `Wireless client overview` and `Wired client overview` include `uplinkDeviceId`; inherited overview fields include `id`, `name`, `type`, and `connectedAt`. No additional per-client detail request is required for this association.
- `GET /v1/sites/{siteId}/devices` returns adopted devices whose feature list can include `accessPoint`, `switching`, or `gateway`.

The recorded local discovery reported Network 11.0.104. The actual site/device/client overview and association contract was subsequently verified through the same-console Network Connector; see the [authenticated inventory record](../docs/operations/AUTHENTICATED-INVENTORY-2026-11-29.md). Per-device metric compatibility and later collection runs still require their own evidence. The official schema, synthetic tests, or a Site Manager `/v1/hosts` cloud-discovery response alone do not verify Network inventory access.

This purpose-limited, private current inventory follows the accepted [read-only ADR](../docs/adr/ADR-AIOS-NET-UNIFI-20260714-0003-read-only-unifi-integration.md) and [retention/privacy ADR](../docs/adr/ADR-AIOS-NET-UNIFI-20260714-0004-retention-privacy-secrets.md). The privacy-safe summary stays the default. No new identity mapping, presence/attendance inference, movement tracking, retention period, or persistent client store is introduced. Adding retained named-client history or expanding readers requires a separate data-handling decision; the existing 90-day radio/AP retention is not a blanket retention rule for named clients.

### Verification

    python -m unittest discover -s diagnostics -p 'test_*.py' -v

Tests use synthetic identifiers and documented response fields. They cover aggregate-default privacy, explicit CLI opt-in, exact AP/wired matches, absent and malformed references, non-AP matches, VPN/unknown types, offline AP state, full pagination, repeated/failed/changing pages, and removal of unrelated private fields. Inventory-only tests verify the reduced request set, complete pagination, retained associations, and explicit scope. Launcher tests cover public/private CA environment handling and secret-free configuration errors. Live acceptance additionally requires authenticated inventory through the explicitly selected API base, reconciliation with the controller's current site/device/client view, and validation of a known wireless client's AP and a known wired client's upstream device.

## Remaining gates

- Deploy the reviewed normal launcher and explicitly selected protected cloud profile, then verify that invocation against the established authenticated inventory result.
- Complete the AP audit, supported metric validation, and coverage reconciliation against the UniFi dashboard; inventory-only completeness does not establish metric completeness.
- Add a narrow authenticated service read interface for dashboard consumption. The existing governed operator read does not by itself implement a dashboard feed.
- Add scheduled Firestore collection under existing governed domain, retention, retry/backoff and historical analysis.
- Connect only verified private inventory to the authenticated operator view. The private named-client dashboard feed is not implemented by this source package, and no live UI claim is made. No network mutation endpoints.


