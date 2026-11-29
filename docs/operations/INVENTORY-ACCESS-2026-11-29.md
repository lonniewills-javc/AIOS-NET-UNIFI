# Protected UniFi inventory access and AP associations

Date: November 29, 2026. Task: `TASK-AIOS-NET-UNIFI-20260714-001`.

The user authorized resolving the inventory-access issue and clarified that the view must identify network devices and the AP serving each wireless client. The local RFID01 reader is the existing path to the LAN-resident CloudKey. Cloud account host discovery is a separate capability and does not establish LAN inventory access.

## Implemented collector behavior

The explicit private command is:

```sh
sudo -n javc-unifi snapshot --site-id ACTUAL_RETURNED_SITE_ID --include-clients
```

It retains only the documented client identifier, display name, connection category, optional connection timestamp, and upstream device reference. Relationships use exact controller device IDs; wireless AP labels require the matched device's `accessPoint` feature. Wired, VPN/Teleport, unresolved and unsupported relationships remain distinct. Pagination failures cannot turn a subtotal into a complete count. The ordinary snapshot remains aggregate-only.

The 22 collector tests use synthetic data. Seven additional tests validate the prepared ciphertext installer without reading or writing protected device paths. Official field mapping, partial/freshness semantics and privacy boundaries are described in [the diagnostic README](../../diagnostics/README.md). None of these tests establishes live controller access.

## Verified access evidence

- RFID01's existing governed SSH path works. The `sites` operation failed with the protected-configuration guard because the key is not installed: `RESULT-AR-AIOS-699D2804-E25E-429F-B1C5-631DB00297F5`.
- A metadata-only check found root-owned mode0700 configuration directory, mode0600 configuration/recipient files, the explicit controller trust file, and absent `/etc/javc/unifi-diagnostics/api-key`: `RESULT-AR-AIOS-72C79CD3-AEF2-4D5A-98A2-BC1694E7ED66`.
- The installed reader's original source hash was independently measured as `055c27427d1783a560a4f2196e97fd7ec5ba70a90201a08f3c8fea7930e06982`: `RESULT-AR-AIOS-32AD96E4-ED3E-4C0F-A517-F869FFD9DF89`. Installation of changed source must pin that prior hash and record the resulting hash and source commit.
- [Read-only preflight 46261121307](https://github.com/lonniewills-javc/AIOS/actions/runs/46261121307) returned the secret policy with no direct bindings. The existing deployer's permission report included `secretmanager.secrets.getIamPolicy` but omitted `secretmanager.secrets.setIamPolicy` and `secretmanager.versions.access`. Prior actual secret read/policy writes were denied; neither denied operation was retried.
- The runtime permission was corrected through existing, verified policy-write authority in [AIOS PR385](https://github.com/lonniewills-javc/AIOS/pull/385), [run46261540395](https://github.com/lonniewills-javc/AIOS/actions/runs/46261540395). Only `roles/iam.serviceAccountUser` for the existing AIOS deployer on the dedicated UniFi runtime was added. Full policy readback and the subsequent `actAs` check passed. This did not grant Secret Manager access.

## Remaining resource administrator action

An existing Secret Manager administrator must apply this single-secret binding:

```sh
gcloud secrets add-iam-policy-binding JAVC_AIOS_Unifi \
  --project=aios-320e3 \
  --member=serviceAccount:javc-unifi-diagnostics@aios-320e3.iam.gserviceaccount.com \
  --role=roles/secretmanager.secretAccessor \
  --condition=None
```

This is a technical permission boundary, not a request to repeat the user's authorization. Do not broaden the deployer's roles, impersonate an unrelated privileged runtime, or print the credential to work around it.

## Protected delivery and live acceptance

The existing encrypted delivery workflow remains in AIOS branch `work/unifi-pi-credential-delivery-261129`. It checks the explicit secret binding, executes under the dedicated UniFi runtime, and returns only ciphertext encrypted to RFID01's retained private key. Its previous failed run is [46242785919](https://github.com/lonniewills-javc/AIOS/actions/runs/46242785919).

The prepared [local installer](../../diagnostics/install_delivered_credential_261129.py) takes only stdin JSON fields `ciphertextBase64` and `expectedciphertextSHA256`. It pins the protected configuration and public certificates, normalizes the decrypted text/JSON key within the Pi, and atomically creates the root-owned mode0600 key file. It refuses any existing destination. No credential plaintext belongs in audited SSH command text, source, chat, or logs.

The recipient certificate expires **December 1, 2026 at 08:09:06 UTC**. If the continuation occurs after expiry, renew the recipient pair through the governed device path and update both the public delivery certificate and installer pin; never export the private key. The observed recipient fingerprint is `0dc24614d89971a9454997d6998c32d50673e18a752244e87357fa80a201df13`.

After successful protected installation, run `sudo -n javc-unifi sites`, select an actual returned site ID, and run the private inventory command above. Verify complete enumeration and the actual AP of a known wireless client, plus a wired client's upstream device. The stored key's acceptance by the local Network API remains untested. An installed key or a successful cloud `/v1/hosts` response alone is insufficient.

This scope does not promise sleeping/disconnected/unobserved devices, other inaccessible sites, retained client movement history, continuous telemetry, or live dashboard refresh. The published dashboard remains the saved assessment until verified inventory is integrated through its protected backend.

## Deployment trigger separation

The cloud host-discovery deployment is now manual-only. Its existing WIF and secret gates remain unchanged. Local reader changes no longer automatically retry a previously denied, unrelated cloud deployment. Independent diagnostics CI still runs on every pull request and main push. RFID01 installation continues through the established governed SSH path with pinned source and verified file hashes.
