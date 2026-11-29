# Recurring UniFi observations and history

This source adds a bounded collector to the existing UniFi diagnostic service. It reuses the read-only Network integration client and writes to `domains/aiosNet/projects/AIOS-NET-UNIFI` in the existing `aios-320e3` Firestore database. Source tests establish the implementation contract; a live release still requires a real collection, independent persistence readback, private-ingress checks, and an observed schedule run.

## Runtime and invocation

The existing service keeps `GET /healthz` and `GET /v1/connectivity`. The latter remains a cloud host-discovery check. New `POST /v1/collect` starts one bounded collection through a subprocess with a hard 210-second deadline. Production uses Cloud Run IAM, one concurrent request, one maximum instance, and a request timeout of 240 seconds. The worker's durable lease is 240 seconds, so a terminated or stalled worker cannot continue collecting after a replacement becomes eligible. Each transaction rechecks the current clock and attempt identity.

The request body is `{}` or `{"scheduledAt":"2026-11-29T20:00:00Z"}`. A Scheduler request may supply its original `X-CloudScheduler-ScheduleTime` instead. Retries keep that original schedule time. Requests cannot supply controller URLs, API paths, credentials, commands, device filters, collection policies, or retention settings. The response contains run state, aggregate counts, and persistence verification only. A terminal failed replay keeps failure semantics.

Run IDs are deterministic for the configured collector/controller/site and scheduled interval. The Firestore transaction reserves one attempt and checks the active collector lease before contacting UniFi. Terminal retries read the persisted evidence without collecting again. Observations, inventory changes, hourly/daily contributions, completion, and health are committed atomically. A repeated completion cannot double count aggregates. The independent readback compares the canonical run and SHA-256 of every immutable observation; a missing or changed document remains unverified.

## Existing configuration and identity

The existing dedicated runtime identity is `javc-unifi-diagnostics@aios-320e3.iam.gserviceaccount.com`. Its existing Secret Manager input is `JAVC_AIOS_Unifi`, injected as `UNIFI_API_KEY`. The collector uses that runtime's own Application Default Credentials for Firestore. This package creates no service account, key, impersonation grant, secret, role binding, or browser identity.

Set `UNIFI_CONTROLLER_ID`, `UNIFI_SITE_KEY`, and `UNIFI_COLLECTOR_ID` to stable governed record identifiers. Bind the verified target with protected `UNIFI_API_BASE` plus `UNIFI_SITE_ID`, or with `UNIFI_CONSOLE_ID_SHA256` plus `UNIFI_SITE_ID_SHA256`. The fingerprint form resolves exactly one authorized console and site using the existing key. It never picks the first console, falls back after an authentication error, or prints the discovered identifiers. Both forms retain normal TLS and hostname verification and reject redirects. Explicit private-CA configuration remains supported for an intentionally selected local profile.

The source baseline's normal RFID01 helper uses the existing root-protected configuration at `/etc/javc/unifi-diagnostics/config.json`. The deployment target must match that verified configuration. Credential values and raw controller responses must not enter workflow logs, artifacts, source, or browser assets.

## Policy and retention

The policy is stored at `collectionPolicies/{collectorId}`. Existing policies are authoritative, including a disabled policy. A missing policy is not silently enabled by normal invocation. The reviewed initial release can set `UNIFI_INITIALIZE_POLICY=accepted-20260714` to create the source-controlled `diagnostics/collection-policy.json` only when the record is absent, then read it back. This never overwrites an existing policy.

The initial policy configures a five-minute interval, 90-day raw observations, 13-month hourly aggregates, 36-month daily aggregates, and 30-day collector run records. Each expiring record receives a timestamp derived from that policy. Successful invocations perform bounded cleanup in the configured site's observation/aggregate collections and the governed collection-run collection. A cleanup batch removes at most 128 records per collection, providing headroom over the supported maximum of 64 radio observations per invocation. Expired abandoned runs cannot block terminal-run cleanup; an active lease is preserved. Cleanup failure is reported separately and does not turn a confirmed new observation into a failed measurement.

The runtime is limited to 16 adopted devices and four unambiguous radio bands per device. Its largest atomic collection stays below 350 document writes. It limits controller requests to 64 and retries transient read failures at most once with bounded backoff. The subprocess deadline also bounds slow response bodies and Firestore retries. No controller write API is used.

## What is measured

Mappings follow Ubiquiti's [Network 11.0.97 OpenAPI contract](https://developer.ui.com/network/v11.0.97/openapi.json). The actual Network application version is read at runtime when available.

| Observation | Source and interpretation |
| --- | --- |
| Device state | Exact controller-reported adopted-device state; an absent client is never inferred to be offline. |
| CPU, memory, uptime | Supported latest-device statistics. Missing, invalid, nonfinite, and boolean values remain null. A measured zero remains zero. |
| Uplink throughput | Controller `txRateBps` and `rxRateBps`, preserved as bits per second. These are traffic-rate observations, not speed-test capacity. |
| Radio configuration | Frequency, channel, and channel width. Radio records are joined by frequency only when that identity is unambiguous. |
| Retry percentage | Controller `txRetriesPct`; it is not relabeled as packet loss or proven interference. |
| Client count | Aggregate connected-client count only. No client identity, name, MAC/IP address, association history, or reversible mapping is persisted. |

Unavailable utilization, interference, noise, and per-radio client counts stay null with quality flags. An unidentified physical uplink port does not become a claimed link speed. Raw payloads, credentials, `x_authkey`, `x_vwirekey`, packet content, DNS content, and browsing history are excluded.

Hourly and daily aggregates keep sample counts plus per-metric count, minimum, maximum, sum, and average. Missing measurements are excluded from the metric denominator. Controller state is counted as sampled state, not a measured uptime SLA. Expected sample counts refer to the closed bucket; this package does not invent missing history or percentiles from an incomplete window.

## Release route and acceptance

The existing AIOS WIF deployer has previously created a Cloud Run job using this dedicated runtime and the same secret. The last canonical-repository Cloud Run workflow attempt failed at its WIF step, before deployment. Deployment therefore uses the established AIOS execution route with a pinned canonical collector source bundle. A bundle identity file must record the canonical repository commit and the SHA-256 of each deployed file. No WIF or IAM change is needed merely to attempt the functional release.

The first invocation must use the existing runtime's actual credentials to create or read the reviewed policy, collect the configured site, commit data, and independently read back the run and immutable observations. Require a successful or partial persisted outcome, the expected seven adopted devices, and nonzero radio observations. HTTP200, a health check, host discovery, or a failed replay is insufficient. Repeating the same scheduled request must read the same run without new collection. Verify anonymous collection access is denied and preserve the existing private IAM policy and prior serving revision.

Only after that functional acceptance should the authorized five-minute schedule be connected using existing runtime permissions. If Firestore, invocation, or scheduling is denied, retain the concrete error and stop that step without adding credentials or granting permissions. Reconcile the actual service revision, source identity, policy, persisted evidence, and scheduled run before describing continuous collection as live.

Dashboard reads continue through the existing parent Security authorization. This source provides no new browser reader and no intrusion sensor, security-alert delivery, automatic containment, or resident-presence inference. Those require their own verified source and existing governed integration path.

## Local verification

Run `python -m unittest discover -s diagnostics -p 'test_*.py' -v` and `python -m py_compile diagnostics/*.py`. Tests cover privacy, malformed metrics, source identity, partial/offline observations, radio ambiguity, policy initialization, same-slot replay, overlapping leases, expired-attempt fencing, atomicity, readback tampering, aggregation, cleanup capacity/starvation, hard deadlines, and failed replay semantics. They use synthetic controller data and an in-memory Firestore transaction adapter; deployment acceptance supplies the actual SDK/IAM/persistence evidence.
