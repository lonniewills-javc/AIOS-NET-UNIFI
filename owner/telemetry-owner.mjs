/** Bounded UniFi telemetry persistence inside the existing governed owner.
 *
 * This module is not an HTTP server or a generic database adapter. The serving
 * owner must supply its existing database and verified authority decision. No
 * caller-provided document path, IAM grant, credential, or identity is accepted.
 */
import {createHash} from 'node:crypto';

export const TELEMETRY_SCOPE = Object.freeze({schemaVersion: 1, projectId: 'AIOS-NET-UNIFI',
  controllerId: 'controller-main', siteId: 'javc-main', collectorId: 'javc-unifi-diagnostics'});
export const ACCEPTED_POLICY = Object.freeze({enabled: true, intervalSeconds: 1800,
  rawRetentionDays: 90, hourlyRetentionMonths: 13, dailyRetentionMonths: 36, runRetentionDays: 30});
export const TELEMETRY_OPERATIONS = Object.freeze(['ensure-policy', 'read-policy', 'acquire',
  'finish', 'verify', 'cleanup', 'schedule-receipt']);
export const TELEMETRY_DOMAIN = 'domains/aiosNet/projects/AIOS-NET-UNIFI';
export const TELEMETRY_SOURCE_PINS = Object.freeze({
  sourceSiteSha256: '6aa98197a4a05751fe0b0981cc721df06711b8d22e49ce057819ba2e55a3a86d',
  switchDeviceId: 'e01887fd-5783-3d53-bf2f-0c7edcecfdc1',
});
const SITE = `${TELEMETRY_DOMAIN}/sites/${TELEMETRY_SCOPE.siteId}`;
const POLICY = `${TELEMETRY_DOMAIN}/collectionPolicies/${TELEMETRY_SCOPE.collectorId}`;
const HEALTH = `${TELEMETRY_DOMAIN}/collectorHealth/${TELEMETRY_SCOPE.collectorId}`;
const SCHEDULE = `${TELEMETRY_DOMAIN}/collectionSchedules/${TELEMETRY_SCOPE.collectorId}`;
const MAX_DEVICES = 16, MAX_RADIOS = 4, MAX_PORTS = 26, LEASE_MS = 240_000;
const MAX_RECORDS = MAX_DEVICES * (2 + MAX_RADIOS * 2 + 1) + MAX_PORTS + 2;
const RUN = /^UNIFI-[a-f0-9]{32}$/;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const REFERENCE = /^[A-Za-z0-9_-]{1,128}$/;
const STATES = new Set(['ONLINE', 'OFFLINE', 'PENDING_ADOPTION', 'UPDATING', 'GETTING_READY',
  'ADOPTING', 'DELETING', 'CONNECTION_INTERRUPTED', 'ISOLATED', 'U5G_INCORRECT_TOPOLOGY', 'UNKNOWN']);
const BANDS = new Set([0.9, 2.4, 5, 6, 60]);
const COUNTERS = ['rxBytes', 'txBytes', 'rxErrors', 'txErrors', 'rxDropped', 'txDropped'];
const PACKET_COUNTERS = ['rxPackets', 'txPackets', 'rxBroadcastPackets', 'txBroadcastPackets',
  'rxMulticastPackets', 'txMulticastPackets'];
const PORT_ERRORS = new Set(['SWITCH_IDENTITY_UNVERIFIED', 'SWITCH_OFFLINE', 'SWITCH_PORT_REQUEST_FAILED',
  'SWITCH_PORT_RESPONSE_INVALID', 'SWITCH_PORT_COUNTERS_UNAVAILABLE']);
const FLAGS = new Set(['STATISTICS_UNAVAILABLE', 'DETAILS_UNAVAILABLE', 'STATE_UNAVAILABLE',
  'UPLINK_INTERFACE_NOT_IDENTIFIED', 'RADIO_IDENTITY_AMBIGUOUS', 'RADIO_SCHEMA_UNAVAILABLE',
  'RADIO_FREQUENCY_UNAVAILABLE', 'UTILIZATION_NOT_AVAILABLE', 'INTERFERENCE_NOT_AVAILABLE',
  'NOISE_NOT_AVAILABLE', 'CLIENT_COUNT_NOT_COLLECTED', 'RETRY_RATE_NOT_REPORTED',
  'PORT_COUNTERS_UNAVAILABLE', 'SWITCH_UPTIME_UNAVAILABLE', 'PORT_LINK_STATE_UNAVAILABLE',
  'PORT_PACKET_COUNTERS_UNAVAILABLE', 'PORT_COUNTER_TIME_UNAVAILABLE', 'PORT_COUNTERS_STALE']);
const COMMON = ['projectId', 'domain', 'controllerId', 'siteId', 'sourceSystem', 'sourceVersion',
  'sourceSchema', 'schemaVersion', 'collectorVersion', 'collectorSourceCommit', 'collectorId',
  'runId', 'observedAt', 'sourceObservedAt', 'ingestedAt', 'createdAt', 'updatedAt'];
const DEVICE = ['deviceId', 'sourceDeviceId', 'name', 'model', 'firmwareVersion', 'deviceType',
  'status', 'adopted', 'lastSeenAt', 'capabilities'];
const RADIO = ['radioId', 'apId', 'deviceId', 'band', 'channel', 'channelWidthMhz', 'lastConfigObservedAt'];
const COUNT_FIELDS = ['deviceCount', 'radioObservationCount', 'connectedClientCount', 'statisticsUnavailableCount',
  'onlineDeviceCount', 'offlineDeviceCount', 'unknownDeviceCount', 'maxCpuUtilizationPct', 'missingCpuCount',
  'maxRadioRetryRatePct', 'missingRadioRetryRateCount', 'portObservationCount', 'portCountersState', 'portCountersFailureCode'];
const FIELDS = {
  device: DEVICE, accessPoint: [...DEVICE, 'apId', 'radioIds'], radio: RADIO,
  deviceObservation: ['observationId', 'deviceId', 'apId', 'status', 'uptimeSeconds', 'cpuUtilizationPct',
    'memoryUtilizationPct', 'txThroughputBps', 'rxThroughputBps', 'uplinkSpeedMbps', 'uplinkStatus',
    'qualityFlags', 'sampleIntervalSeconds', 'expiresAt'],
  radioObservation: [...RADIO, 'observationId', 'retryRatePct', 'channelUtilizationPct',
    'interferenceUtilizationPct', 'noiseFloorDbm', 'clientCount', 'metricSemantics', 'qualityFlags',
    'sampleIntervalSeconds', 'expiresAt'],
  portObservation: ['observationId', 'deviceId', 'portIdx', 'counterUnit', 'packetCounterUnit', 'counterObservedAt', 'directionBasis',
    'switchUptimeSeconds', 'up', 'enabled', 'fullDuplex', 'linkSpeedMbps', ...COUNTERS, ...PACKET_COUNTERS,
    'qualityFlags', 'sampleIntervalSeconds', 'expiresAt'],
  site: ['sourceSiteId', 'status', 'lastInventorySyncAt'],
  report: ['reportId', 'partial', ...COUNT_FIELDS, 'coverage', 'intrusionMonitoring'],
};

export class TelemetryOwnerError extends Error {
  constructor(code) { super(code); this.name = 'TelemetryOwnerError'; this.code = code; }
}
function check(ok, code = 'TELEMETRY_REQUEST_INVALID') { if (!ok) throw new TelemetryOwnerError(code); }
function plain(value) { return !!value && typeof value === 'object' && !Array.isArray(value) &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null); }
function exactKeys(value, permitted, required = []) {
  check(plain(value) && Object.keys(value).every(k => permitted.includes(k)) && required.every(k => Object.hasOwn(value, k)));
}
function date(value) {
  if (value instanceof Date) { check(Number.isFinite(value.getTime()), 'INVALID_TIMESTAMP'); return new Date(value); }
  if (value && typeof value.toDate === 'function') return date(value.toDate());
  check(typeof value === 'string' && value.length <= 64, 'INVALID_TIMESTAMP');
  const parts = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(value);
  check(parts && Number(parts[2]) >= 1 && Number(parts[2]) <= 12 && Number(parts[3]) >= 1 &&
    Number(parts[3]) <= new Date(Date.UTC(Number(parts[1]), Number(parts[2]), 0)).getUTCDate() &&
    Number(parts[4]) <= 23 && Number(parts[5]) <= 59 && Number(parts[6]) <= 59 &&
    (parts[7] === undefined || Number(parts[7]) <= 23 && Number(parts[8]) <= 59), 'INVALID_TIMESTAMP');
  const result = new Date(value); check(Number.isFinite(result.getTime()), 'INVALID_TIMESTAMP'); return result;
}
function reference(value) { check(typeof value === 'string' && REFERENCE.test(value), 'INVALID_REFERENCE'); return value; }
function number(value, min = 0, max = 1e15) {
  check(value === null || typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max);
  return value;
}
function nullableText(value, maximum = 128) { check(value === null || typeof value === 'string' && value.length <= maximum); return value; }
function flags(value) { check(Array.isArray(value) && value.length <= 20 && value.every(x => FLAGS.has(x))); return [...value]; }
function uint64(value) {
  check(value === null || typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n);
  return value;
}
function snapshot(doc) { return doc.exists ? doc.data() : null; }
function addDays(value, days) { return new Date(value.getTime() + days * 86_400_000); }
function addMonths(value, months) {
  const result = new Date(value), day = result.getUTCDate(); result.setUTCDate(1); result.setUTCMonth(result.getUTCMonth() + months);
  const end = new Date(Date.UTC(result.getUTCFullYear(), result.getUTCMonth() + 1, 0)).getUTCDate();
  result.setUTCDate(Math.min(day, end)); return result;
}
function stable(value) {
  if (value instanceof Date || value && typeof value.toDate === 'function') return date(value).toISOString();
  if (Array.isArray(value)) return value.map(stable);
  if (plain(value)) return Object.fromEntries(Object.keys(value).sort().map(k => [k, stable(value[k])]));
  check(value === null || ['string', 'boolean'].includes(typeof value) || typeof value === 'number' && Number.isFinite(value));
  return value;
}
function digest(value) { return createHash('sha256').update(JSON.stringify(stable(value))).digest('hex'); }
function same(a, b) { return digest(a) === digest(b); }
function wire(value) { return JSON.parse(JSON.stringify(stable(value))); }
function policyRecord(record) {
  check(record?.enabled === true, 'COLLECTION_DISABLED');
  const ranges = {intervalSeconds: [1800, 1800], rawRetentionDays: [1, 365],
    hourlyRetentionMonths: [1, 36], dailyRetentionMonths: [1, 60], runRetentionDays: [1, 90]};
  for (const [key, [low, high]] of Object.entries(ranges))
    check(Number.isInteger(record[key]) && record[key] >= low && record[key] <= high, 'INVALID_COLLECTION_POLICY');
  check(record.policyId === TELEMETRY_SCOPE.collectorId, 'POLICY_SCOPE_MISMATCH');
  return Object.fromEntries(Object.keys(ACCEPTED_POLICY).map(key => [key, record[key]]));
}
export function telemetryRunId(scheduledAt) {
  const slot = Math.floor(date(scheduledAt).getTime() / 1000 / 1800);
  return 'UNIFI-' + createHash('sha256').update(`${TELEMETRY_SCOPE.collectorId}:${TELEMETRY_SCOPE.controllerId}:${TELEMETRY_SCOPE.siteId}:${slot}`).digest('hex').slice(0, 32);
}
function protectionSettings(value, observedAt, now) {
  const fields = {intrusion:['enabledCategoryCount','networkCount'], filtering:['familyNetworkCount','advertisementNetworkCount']};
  exactKeys(value, Object.keys(fields));
  check(Object.keys(value).length > 0, 'EMPTY_PROTECTION_SETTINGS');
  const result = {};
  for (const [section, counts] of Object.entries(fields)) {
    if (!Object.hasOwn(value, section)) continue;
    const row = value[section];
    const keys = ['observedAt', ...counts, ...(section === 'intrusion' ? ['mode'] : [])];
    exactKeys(row, keys, keys);
    const time = date(row.observedAt);
    check(time <= new Date(now.getTime() + 5000) && now - time <= LEASE_MS &&
      Math.abs(observedAt - time) <= LEASE_MS, 'SOURCE_TIME_OUT_OF_RANGE');
    const projected = {observedAt:time};
    for (const key of counts) {
      check(Number.isInteger(row[key]) && row[key] >= 0 && row[key] <= 256, 'INVALID_PROTECTION_COUNT');
      projected[key] = row[key];
    }
    if (section === 'intrusion') {
      check(['ids','ips','disabled'].includes(row.mode), 'INVALID_PROTECTION_MODE');
      projected.mode = row.mode;
    }
    result[section] = projected;
  }
  return result;
}
function runReference(db, runId) { check(typeof runId === 'string' && RUN.test(runId), 'INVALID_RUN_ID'); return db.doc(`${TELEMETRY_DOMAIN}/collectionRuns/${runId}`); }

function normalizedBundle(request, policy, now, collectorSourceCommit, sourcePins) {
  check(typeof request.partial === 'boolean');
  const observedAt = date(request.observedAt);
  check(Math.abs(now - observedAt) <= LEASE_MS, 'SOURCE_TIME_OUT_OF_RANGE');
  check(Array.isArray(request.records) && request.records.length >= 2 && request.records.length <= MAX_RECORDS);
  exactKeys(request.counts, COUNT_FIELDS, COUNT_FIELDS);
  const base = {projectId: TELEMETRY_SCOPE.projectId, domain: 'aiosNet', controllerId: TELEMETRY_SCOPE.controllerId,
    siteId: TELEMETRY_SCOPE.siteId, sourceSystem: 'UNIFI_NETWORK', schemaVersion: 1, collectorVersion: '0.1.0',
    collectorSourceCommit, collectorId: TELEMETRY_SCOPE.collectorId, runId: request.runId, observedAt,
    ingestedAt: now, createdAt: now, updatedAt: now};
  const immutable = [], inventory = [], seen = new Set(), groups = Object.fromEntries(Object.keys(FIELDS).map(k => [k, []]));
  for (const entry of request.records) {
    exactKeys(entry, ['kind', 'data'], ['kind', 'data']);
    check(Object.hasOwn(FIELDS, entry.kind)); const input = entry.data;
    const permitted = [...COMMON, ...FIELDS[entry.kind]];
    if (entry.kind === 'deviceObservation' && plain(input)) {
      for (const name of ['reportedUplink', 'protectionSettings']) if (Object.hasOwn(input, name)) permitted.push(name);
    }
    const optionalPortFields = ['packetCounterUnit', 'counterObservedAt', ...PACKET_COUNTERS];
    exactKeys(input, permitted, entry.kind === 'portObservation' ? permitted.filter(key => !optionalPortFields.includes(key)) : permitted);
    for (const key of ['projectId', 'controllerId', 'siteId', 'collectorId', 'schemaVersion']) check(input[key] === TELEMETRY_SCOPE[key], 'TELEMETRY_SCOPE_MISMATCH');
    check(input.domain === 'aiosNet' && input.sourceSystem === 'UNIFI_NETWORK' && input.runId === request.runId &&
      input.collectorVersion === '0.1.0' && input.collectorSourceCommit === collectorSourceCommit, 'TELEMETRY_SOURCE_MISMATCH');
    check(date(input.observedAt).getTime() === observedAt.getTime(), 'TELEMETRY_SAMPLE_MISMATCH');
    for (const key of ['ingestedAt', 'createdAt', 'updatedAt']) date(input[key]); // Parsed, never trusted as owner times.
    const sourceVersion = nullableText(input.sourceVersion, 64);
    const sourceSchema = entry.kind === 'portObservation' ? 'UNIFI_NETWORK_LEGACY_STAT_DEVICE_V1' : 'UNIFI_NETWORK_INTEGRATION_V1_11.0.97';
    check(input.sourceSchema === sourceSchema, 'TELEMETRY_SOURCE_MISMATCH');
    const sourceObservedAt = input.sourceObservedAt === null ? null : date(input.sourceObservedAt);
    check(sourceObservedAt === null || sourceObservedAt <= new Date(now.getTime() + 5000), 'SOURCE_TIME_OUT_OF_RANGE');
    const record = {...base, sourceVersion, sourceSchema, sourceObservedAt};
    let path;
    if (['device', 'accessPoint'].includes(entry.kind)) {
      const deviceId = reference(input.deviceId); check(input.sourceDeviceId === deviceId);
      check(['access-point', 'switch', 'gateway', 'other'].includes(input.deviceType) && STATES.has(input.status) && input.adopted === true);
      check(Array.isArray(input.capabilities) && input.capabilities.length <= 3 && input.capabilities.every(x => ['accessPoint', 'switching', 'gateway'].includes(x)));
      Object.assign(record, {deviceId, sourceDeviceId: deviceId, name: nullableText(input.name), model: nullableText(input.model),
        firmwareVersion: nullableText(input.firmwareVersion), deviceType: input.deviceType, status: input.status, adopted: true,
        lastSeenAt: observedAt, capabilities: [...input.capabilities]});
      path = `${SITE}/devices/${deviceId}`;
      if (entry.kind === 'accessPoint') {
        check(input.apId === deviceId && input.deviceType === 'access-point' && Array.isArray(input.radioIds) && input.radioIds.length <= MAX_RADIOS);
        input.radioIds.forEach(reference); Object.assign(record, {apId: deviceId, radioIds: [...input.radioIds]});
        path = `${SITE}/accessPoints/${deviceId}`;
      }
    } else if (['radio', 'radioObservation'].includes(entry.kind)) {
      const deviceId = reference(input.deviceId), radioId = reference(input.radioId);
      check(input.apId === deviceId && BANDS.has(input.band));
      // Both 5 and 5.0 are equivalent band labels produced by the Python adapter.
      const expected = `${deviceId}-band-${String(input.band).replace('.', '_')}`;
      check(radioId === expected || Number.isInteger(input.band) && radioId === expected + '_0', 'RADIO_IDENTITY_MISMATCH');
      Object.assign(record, {radioId, apId: deviceId, deviceId, band: input.band,
        channel: number(input.channel, 1, 250), channelWidthMhz: number(input.channelWidthMhz, 1, 320), lastConfigObservedAt: observedAt});
      path = `${SITE}/accessPoints/${deviceId}/radios/${radioId}`;
      if (entry.kind === 'radioObservation') {
        check(input.observationId === `${radioId}_${request.runId}`);
        for (const key of ['channelUtilizationPct', 'interferenceUtilizationPct', 'noiseFloorDbm', 'clientCount']) check(input[key] === null);
        check(same(input.metricSemantics, {retryRatePct: 'controller txRetriesPct', interferenceUtilizationPct: 'not available from this adapter'}));
        Object.assign(record, {observationId: input.observationId, retryRatePct: number(input.retryRatePct, 0, 100),
          channelUtilizationPct: null, interferenceUtilizationPct: null, noiseFloorDbm: null, clientCount: null,
          metricSemantics: input.metricSemantics});
        path = `${SITE}/radioObservations/${input.observationId}`;
      }
    } else if (entry.kind === 'deviceObservation') {
      const deviceId = reference(input.deviceId); check(input.observationId === `${deviceId}_${request.runId}`);
      check(input.apId === null || input.apId === deviceId); check(STATES.has(input.status));
      check(input.uplinkSpeedMbps === null && input.uplinkStatus === null);
      Object.assign(record, {observationId: input.observationId, deviceId, apId: input.apId, status: input.status,
        uptimeSeconds: number(input.uptimeSeconds), cpuUtilizationPct: number(input.cpuUtilizationPct, 0, 100),
        memoryUtilizationPct: number(input.memoryUtilizationPct, 0, 100), txThroughputBps: number(input.txThroughputBps),
        rxThroughputBps: number(input.rxThroughputBps), uplinkSpeedMbps: null, uplinkStatus: null});
      if (Object.hasOwn(input, 'reportedUplink')) {
        const link = input.reportedUplink;
        exactKeys(link, ['deviceId', 'childPort', 'parentPort', 'portObservedAt'], ['deviceId']);
        const parentId = reference(link.deviceId);
        check(parentId !== deviceId && input.status === 'ONLINE', 'UNBOUND_TELEMETRY_UPLINK');
        const projected = {deviceId: parentId};
        for (const key of ['childPort', 'parentPort']) if (Object.hasOwn(link, key)) {
          check(Number.isInteger(link[key]) && link[key] >= 1 && link[key] <= 256, 'INVALID_UPLINK_PORT');
          projected[key] = link[key];
        }
        check(Object.hasOwn(link, 'portObservedAt') === (Object.hasOwn(link, 'childPort') || Object.hasOwn(link, 'parentPort')), 'INVALID_UPLINK_PORT');
        if (Object.hasOwn(link, 'portObservedAt')) {
          const time = date(link.portObservedAt);
          check(observedAt - time >= -5000 && observedAt - time <= LEASE_MS, 'SOURCE_TIME_OUT_OF_RANGE');
          projected.portObservedAt = time;
        }
        record.reportedUplink = projected;
      }
      if (Object.hasOwn(input, 'protectionSettings')) record.protectionSettings = protectionSettings(input.protectionSettings, observedAt, now);
      path = `${SITE}/observations/${input.observationId}`;
    } else if (entry.kind === 'portObservation') {
      const deviceId = reference(input.deviceId); check(Number.isInteger(input.portIdx) && input.portIdx >= 1 && input.portIdx <= MAX_PORTS);
      check(deviceId === sourcePins.switchDeviceId, 'SWITCH_IDENTITY_UNVERIFIED');
      check(input.observationId === `${deviceId}-port-${input.portIdx}_${request.runId}` && input.counterUnit === 'bytes' && input.directionBasis === 'switch-port');
      check(sourceObservedAt && Math.abs(now - sourceObservedAt) <= LEASE_MS && sourceObservedAt <= new Date(observedAt.getTime() + 5000), 'SOURCE_TIME_OUT_OF_RANGE');
      Object.assign(record, {observationId: input.observationId, deviceId, portIdx: input.portIdx, counterUnit: 'bytes',
        directionBasis: 'switch-port', switchUptimeSeconds: number(input.switchUptimeSeconds), linkSpeedMbps: number(input.linkSpeedMbps, 1, 10000)});
      for (const key of ['up', 'enabled', 'fullDuplex']) { check(input[key] === null || typeof input[key] === 'boolean'); record[key] = input[key]; }
      check(input.up === true || input.linkSpeedMbps === null);
      for (const key of COUNTERS) record[key] = uint64(input[key]);
      // Older collectors remain readable during the controlled source rollout.
      // An omitted packet family is unknown, never an observed zero.
      const packetFamilyPresent = PACKET_COUNTERS.some(key => Object.hasOwn(input, key));
      check(!packetFamilyPresent || input.packetCounterUnit === 'packets');
      check(input.packetCounterUnit === undefined || input.packetCounterUnit === 'packets');
      if (packetFamilyPresent || input.packetCounterUnit !== undefined || input.counterObservedAt !== undefined) {
        record.packetCounterUnit = input.packetCounterUnit ?? null;
        for (const key of PACKET_COUNTERS) record[key] = uint64(input[key] === undefined ? null : input[key]);
        record.counterObservedAt = input.counterObservedAt === undefined || input.counterObservedAt === null ? null : date(input.counterObservedAt);
        check(record.counterObservedAt === null || record.counterObservedAt <= new Date(sourceObservedAt.getTime() + 5000), 'SOURCE_TIME_OUT_OF_RANGE');
        if (record.packetCounterUnit === 'packets') {
          const packetFlags = flags(input.qualityFlags);
          if (PACKET_COUNTERS.some(key => record[key] === null))
            check(request.counts.portCountersState === 'partial' && packetFlags.includes('PORT_PACKET_COUNTERS_UNAVAILABLE'));
          if (record.counterObservedAt === null)
            check(request.counts.portCountersState === 'partial' && packetFlags.includes('PORT_COUNTER_TIME_UNAVAILABLE'));
          else if (sourceObservedAt.getTime() - record.counterObservedAt.getTime() > LEASE_MS)
            check(request.counts.portCountersState === 'partial' && packetFlags.includes('PORT_COUNTERS_STALE'));
        }
      }
      path = `${SITE}/portObservations/${input.observationId}`;
    } else if (entry.kind === 'site') {
      check(createHash('sha256').update(reference(input.sourceSiteId)).digest('hex') === sourcePins.sourceSiteSha256, 'SOURCE_SITE_MISMATCH');
      Object.assign(record, {sourceSiteId: reference(input.sourceSiteId), status: request.partial ? 'partial' : 'observed', lastInventorySyncAt: observedAt});
      check(input.status === record.status); path = SITE;
    } else if (entry.kind === 'report') {
      check(input.reportId === `${TELEMETRY_SCOPE.collectorId}-latest` && input.partial === request.partial &&
        input.coverage === 'controller-reported adopted infrastructure and aggregate connected-client count' &&
        ['not provided by this collector','site configuration only; intrusion events not collected'].includes(input.intrusionMonitoring));
      Object.assign(record, {reportId: input.reportId, partial: request.partial, coverage: input.coverage,
        intrusionMonitoring: input.intrusionMonitoring});
      path = `${TELEMETRY_DOMAIN}/reports/${input.reportId}`;
    }
    if (entry.kind.endsWith('Observation')) {
      check(input.sampleIntervalSeconds === policy.intervalSeconds, 'TELEMETRY_CADENCE_MISMATCH');
      Object.assign(record, {qualityFlags: flags(input.qualityFlags), sampleIntervalSeconds: policy.intervalSeconds,
        expiresAt: addDays(observedAt, policy.rawRetentionDays)});
      immutable.push({path, data: record});
    } else inventory.push({path, data: record});
    check(!seen.has(path), 'DUPLICATE_TELEMETRY_RECORD'); seen.add(path); groups[entry.kind].push(record);
  }
  check(groups.device.length <= MAX_DEVICES && groups.deviceObservation.length === groups.device.length &&
    groups.site.length === 1 && groups.report.length === 1 && groups.portObservation.length <= MAX_PORTS, 'INVALID_DEVICE_INVENTORY');
  const devices = new Map(groups.device.map(r => [r.deviceId, r]));
  for (const record of [...groups.deviceObservation, ...groups.accessPoint, ...groups.radio, ...groups.radioObservation, ...groups.portObservation])
    check(devices.has(record.deviceId), 'UNBOUND_TELEMETRY_DEVICE');
  const settingsRows = groups.deviceObservation.filter(record => record.protectionSettings);
  if (settingsRows.length) {
    const gateways = groups.device.filter(device => device.model === 'UXG Fiber');
    check(settingsRows.length === 1 && gateways.length === 1 && gateways[0].deviceId === settingsRows[0].deviceId &&
      gateways[0].status === 'ONLINE', 'UNBOUND_GATEWAY_SETTINGS');
  }
  check(groups.report[0].intrusionMonitoring === (settingsRows.length ? 'site configuration only; intrusion events not collected' :
    'not provided by this collector'), 'PROTECTION_COVERAGE_MISMATCH');
  for (const record of groups.deviceObservation) {
    const device = devices.get(record.deviceId);
    if (record.reportedUplink) check(devices.get(record.reportedUplink.deviceId)?.status === 'ONLINE', 'UNBOUND_TELEMETRY_UPLINK');
    check(record.status === device.status && (record.apId !== null) === (device.deviceType === 'access-point'));
  }
  const accessPoints = new Map(groups.accessPoint.map(r => [r.apId, r]));
  check(accessPoints.size === groups.device.filter(r => r.deviceType === 'access-point').length);
  for (const radio of groups.radio) check(accessPoints.has(radio.apId) && accessPoints.get(radio.apId).radioIds.includes(radio.radioId));
  check(groups.radio.length === groups.radioObservation.length && groups.radio.length <= MAX_DEVICES * MAX_RADIOS);
  const radios = new Map(groups.radio.map(r => [r.radioId, r]));
  for (const observation of groups.radioObservation) check(radios.has(observation.radioId) &&
    ['band', 'channel', 'channelWidthMhz', 'apId'].every(k => observation[k] === radios.get(observation.radioId)[k]));
  for (const ap of groups.accessPoint) check(ap.radioIds.length === groups.radio.filter(r => r.apId === ap.apId).length);
  for (const port of groups.portObservation) check(devices.get(port.deviceId).deviceType === 'switch' &&
    devices.get(port.deviceId).model === 'USW Pro 24 PoE' && devices.get(port.deviceId).status === 'ONLINE');
  check(new Set(groups.portObservation.map(r => r.deviceId)).size <= 1);
  const cpu = groups.deviceObservation.map(r => r.cpuUtilizationPct).filter(x => x !== null);
  const retry = groups.radioObservation.map(r => r.retryRatePct).filter(x => x !== null);
  const counts = {deviceCount: groups.device.length, radioObservationCount: groups.radioObservation.length,
    connectedClientCount: number(request.counts.connectedClientCount, 0, 10000),
    statisticsUnavailableCount: groups.deviceObservation.filter(r => r.qualityFlags.includes('STATISTICS_UNAVAILABLE')).length,
    onlineDeviceCount: groups.deviceObservation.filter(r => r.status === 'ONLINE').length,
    offlineDeviceCount: groups.deviceObservation.filter(r => r.status === 'OFFLINE').length,
    unknownDeviceCount: groups.deviceObservation.filter(r => !['ONLINE', 'OFFLINE'].includes(r.status)).length,
    maxCpuUtilizationPct: cpu.length ? Math.max(...cpu) : null, missingCpuCount: groups.device.length - cpu.length,
    maxRadioRetryRatePct: retry.length ? Math.max(...retry) : null, missingRadioRetryRateCount: groups.radioObservation.length - retry.length,
    portObservationCount: groups.portObservation.length, portCountersState: request.counts.portCountersState,
    portCountersFailureCode: request.counts.portCountersFailureCode};
  check(['not-collected', 'unavailable', 'partial', 'succeeded'].includes(counts.portCountersState));
  check(counts.portCountersFailureCode === null || PORT_ERRORS.has(counts.portCountersFailureCode));
  if (counts.portCountersState === 'succeeded') check(groups.portObservation.length === MAX_PORTS && counts.portCountersFailureCode === null);
  if (['unavailable', 'not-collected'].includes(counts.portCountersState)) check(groups.portObservation.length === 0);
  check(same(counts, request.counts), 'TELEMETRY_COUNTS_MISMATCH');
  const reportInput = request.records.find(r => r.kind === 'report').data;
  check(COUNT_FIELDS.every(k => reportInput[k] === counts[k]), 'TELEMETRY_COUNTS_MISMATCH');
  check(request.partial || counts.statisticsUnavailableCount === 0);
  Object.assign(groups.report[0], counts);
  return {immutable, inventory, counts, partial: request.partial, observedAt};
}

function aggregateContributions(bundle, policy) {
  const output = [];
  for (const {data: observation} of bundle.immutable) {
    if (Object.hasOwn(observation, 'portIdx')) continue;
    const radio = Object.hasOwn(observation, 'radioId'), identity = radio ? observation.radioId : observation.deviceId;
    for (const [period, collection, months] of [['hour', 'hourlyAggregates', policy.hourlyRetentionMonths], ['day', 'dailyAggregates', policy.dailyRetentionMonths]]) {
      const start = new Date(observation.observedAt); start.setUTCMinutes(0, 0, 0); if (period === 'day') start.setUTCHours(0);
      const span = period === 'day' ? 86400 : 3600;
      const id = `${radio ? 'radio' : 'device'}_${identity}_${start.toISOString().slice(0, 13).replaceAll('-', '').replaceAll(':', '')}`;
      const record = Object.fromEntries(['projectId', 'domain', 'siteId', 'controllerId', 'sourceSystem', 'schemaVersion', 'collectorVersion', 'deviceId'].map(k => [k, observation[k]]));
      Object.assign(record, {aggregateId: id, bucketStart: start, bucketEnd: new Date(start.getTime() + span * 1000), period,
        expectedSampleCountWhenClosed: span / policy.intervalSeconds, expiresAt: addMonths(start, months), updatedAt: observation.ingestedAt,
        values: Object.fromEntries((radio ? ['retryRatePct'] : ['cpuUtilizationPct', 'memoryUtilizationPct', 'txThroughputBps', 'rxThroughputBps']).map(k => [k, observation[k]])),
        observedState: observation.status ?? null, radioId: observation.radioId ?? null});
      output.push({path: `${SITE}/${collection}/${id}`, data: record});
    }
  }
  return output;
}
function mergeAggregate(existing, contribution) {
  const {values, observedState, ...result} = contribution;
  result.sampleCount = (existing?.sampleCount ?? 0) + 1; result.metrics = {};
  for (const [key, value] of Object.entries(values)) {
    const prior = existing?.metrics?.[key];
    if (value === null) { result.metrics[key] = prior ?? {count: 0, minimum: null, maximum: null, sum: 0, average: null}; continue; }
    const count = (prior?.count ?? 0) + 1, sum = (prior?.sum ?? 0) + value;
    result.metrics[key] = {count, minimum: prior?.count ? Math.min(prior.minimum, value) : value,
      maximum: prior?.count ? Math.max(prior.maximum, value) : value, sum, average: sum / count};
  }
  result.stateSampleCounts = {...existing?.stateSampleCounts};
  if (observedState) result.stateSampleCounts[observedState] = (result.stateSampleCounts[observedState] ?? 0) + 1;
  result.availabilitySemantics = 'sampled controller state; not a measured uptime SLA'; return result;
}

/** authorize must use the serving owner's verified caller and existing authority.
 * It returns {allowed:true, role:'collector'|'release'} or fails. It must never
 * infer authority from an HTTP body, asserted email, or this module's scope.
 */
export function createUniFiTelemetryOwner({db, authorize, clock = () => new Date(), collectorSourceCommit,
  previousCollectorSourceCommit = null, sourcePins = TELEMETRY_SOURCE_PINS}) {
  check(db && typeof db.doc === 'function' && typeof db.runTransaction === 'function' && typeof authorize === 'function', 'OWNER_DEPENDENCIES_REQUIRED');
  check(typeof collectorSourceCommit === 'string' && COMMIT.test(collectorSourceCommit), 'COLLECTOR_SOURCE_REQUIRED');
  check(previousCollectorSourceCommit === null || typeof previousCollectorSourceCommit === 'string' &&
    COMMIT.test(previousCollectorSourceCommit) && previousCollectorSourceCommit !== collectorSourceCommit, 'PREVIOUS_COLLECTOR_SOURCE_INVALID');
  const acceptedSourceCommits = new Set([collectorSourceCommit, previousCollectorSourceCommit].filter(Boolean));
  const sourceCommit = value => { check(typeof value === 'string' && acceptedSourceCommits.has(value), 'TELEMETRY_SOURCE_MISMATCH'); return value; };
  check(plain(sourcePins) && /^[a-f0-9]{64}$/.test(sourcePins.sourceSiteSha256) &&
    typeof sourcePins.switchDeviceId === 'string' && REFERENCE.test(sourcePins.switchDeviceId), 'SOURCE_PINS_REQUIRED');
  const transaction = fn => db.runTransaction(fn, {maxAttempts: 3});
  async function readPolicy() { return policyRecord(snapshot(await db.doc(POLICY).get())); }
  async function verify(runId) {
    const run = snapshot(await runReference(db, runId).get());
    check(run && ['succeeded', 'partial', 'failed'].includes(run.status), 'PERSISTENCE_NOT_VERIFIED');
    check(run.collectorId === TELEMETRY_SCOPE.collectorId && run.runId === runId && run.proofVersion === 'TELEMETRY_OWNER_V1', 'PERSISTENCE_NOT_VERIFIED');
    check(Array.isArray(run.observationProofs) && run.observationProofs.length <= MAX_DEVICES * (MAX_RADIOS + 1) + MAX_PORTS, 'PERSISTENCE_NOT_VERIFIED');
    let verifiedSource = typeof run.sourceCommit === 'string' && COMMIT.test(run.sourceCommit) ? run.sourceCommit : null;
    const dashboardCoverage = {managedUplinks:0, sourceTimedPorts:0, intrusionSettings:0, filterSettings:0};
    const packetCounterCoverage = {portObservations: 0, packetUnitObservations: 0,
      timestampedObservations: 0, freshTimestampObservations: 0,
      fields: Object.fromEntries(PACKET_COUNTERS.map(key => [key, 0]))};
    for (const proof of run.observationProofs) {
      check(plain(proof) && Object.keys(proof).length === 2 && typeof proof.path === 'string' &&
        [`${SITE}/observations`, `${SITE}/radioObservations`, `${SITE}/portObservations`].includes(proof.path.slice(0, proof.path.lastIndexOf('/'))) &&
        proof.path.endsWith('_' + runId) && /^[a-f0-9]{64}$/.test(proof.sha256), 'PERSISTENCE_NOT_VERIFIED');
      const record = snapshot(await db.doc(proof.path).get());
      check(record && record.runId === runId && digest(record) === proof.sha256, 'PERSISTENCE_NOT_VERIFIED');
      check(typeof record.collectorSourceCommit === 'string' && COMMIT.test(record.collectorSourceCommit), 'PERSISTENCE_NOT_VERIFIED');
      if (verifiedSource === null) verifiedSource = record.collectorSourceCommit;
      check(record.collectorSourceCommit === verifiedSource, 'PERSISTENCE_NOT_VERIFIED');
      if (proof.path.startsWith(`${SITE}/observations/`)) {
        if (record.reportedUplink) {
          dashboardCoverage.managedUplinks++;
          if (record.reportedUplink.portObservedAt) dashboardCoverage.sourceTimedPorts++;
        }
        if (record.protectionSettings?.intrusion) dashboardCoverage.intrusionSettings++;
        if (record.protectionSettings?.filtering) dashboardCoverage.filterSettings++;
      }
      if (proof.path.startsWith(`${SITE}/portObservations/`)) {
        packetCounterCoverage.portObservations++;
        if (record.packetCounterUnit === 'packets') {
          packetCounterCoverage.packetUnitObservations++;
          for (const key of PACKET_COUNTERS)
            if (uint64(record[key] ?? null) !== null) packetCounterCoverage.fields[key]++;
        }
        if (record.counterObservedAt !== undefined && record.counterObservedAt !== null) {
          const age = date(record.sourceObservedAt) - date(record.counterObservedAt);
          packetCounterCoverage.timestampedObservations++;
          if (age >= -5000 && age <= LEASE_MS) packetCounterCoverage.freshTimestampObservations++;
        }
      }
    }
    return {verified: true, observationsVerified: run.observationProofs.length, status: run.status,
      completedAt: date(run.completedAt), sourceCommit: verifiedSource, packetCounterCoverage,
      ...(Object.values(dashboardCoverage).some(count => count > 0) ? {dashboardCoverage} : {})};
  }
  async function ensurePolicy() {
    const created = await transaction(async tx => {
      const ref = db.doc(POLICY), previous = await tx.get(ref);
      if (previous.exists) return false;
      tx.create(ref, {...ACCEPTED_POLICY, policyId: TELEMETRY_SCOPE.collectorId, schemaVersion: 1,
        sourcePolicy: 'ADR-AIOS-NET-UNIFI-20260714-0004', cadencePolicy: 'ADR-AIOS-NET-UNIFI-261130-001', createdAt: date(clock())});
      return true;
    });
    return {created, policy: await readPolicy()};
  }
  async function acquire(request, policy) {
    const scheduled = date(request.scheduledAt), now = date(clock());
    check(Math.abs(now - scheduled) <= policy.intervalSeconds * 2000, 'SCHEDULE_TIME_OUT_OF_RANGE');
    check(request.runId === telemetryRunId(scheduled), 'RUN_SLOT_MISMATCH');
    check(UUID.test(request.attemptId), 'INVALID_ATTEMPT_ID');
    const selectedSource = sourceCommit(request.collectorSourceCommit === undefined ? previousCollectorSourceCommit ?? collectorSourceCommit : request.collectorSourceCommit);
    const runRef = runReference(db, request.runId), healthRef = db.doc(HEALTH);
    return transaction(async tx => {
      const [run, health] = (await Promise.all([tx.get(runRef), tx.get(healthRef)])).map(snapshot);
      const current = date(clock());
      if (run && ['succeeded', 'partial', 'failed'].includes(run.status)) return {state: 'replayed', run};
      if (health?.leaseExpiresAt && date(health.leaseExpiresAt) > current) return {state: 'busy'};
      const leaseExpiresAt = new Date(current.getTime() + LEASE_MS);
      tx.set(runRef, {runId: request.runId, collectorId: TELEMETRY_SCOPE.collectorId, attemptId: request.attemptId,
        scheduledAt: scheduled, startedAt: current, status: 'running', leaseExpiresAt, sourceCommit: selectedSource,
        requestedEndpointGroups: ['inventory', 'device-statistics', 'radio-statistics', 'aggregate-client-count', 'core-switch-port-counters'],
        expiresAt: addDays(current, policy.runRetentionDays)});
      tx.set(healthRef, {collectorId: TELEMETRY_SCOPE.collectorId, status: 'collecting', version: '0.1.0',
        sourceCommit: selectedSource, intervalSeconds: policy.intervalSeconds, lastHeartbeatAt: current,
        attemptId: request.attemptId, runId: request.runId, leaseExpiresAt}, {merge: true});
      return {state: 'acquired'};
    });
  }
  async function finish(request, policy) {
    check(UUID.test(request.attemptId), 'INVALID_ATTEMPT_ID');
    const failure = request.failure ?? null;
    check(failure === null || failure === 'CONTROLLER_COLLECTION_FAILED', 'INVALID_FAILURE_CODE');
    check(failure === null ? !Object.hasOwn(request, 'failure') : !['records', 'counts', 'partial', 'observedAt'].some(k => Object.hasOwn(request, k)));
    const selectedSource = failure ? null : sourceCommit(request.records?.[0]?.data?.collectorSourceCommit);
    const bundle = failure ? null : normalizedBundle(request, policy, date(clock()), selectedSource, sourcePins);
    const semanticRecord = ({path, data}) => ({path, data: Object.fromEntries(Object.entries(data)
      .filter(([key]) => !['ingestedAt', 'createdAt', 'updatedAt', 'expiresAt'].includes(key)))});
    const finishPayloadSha256 = digest({runId: request.runId, attemptId: request.attemptId, failure,
      bundle: bundle ? {...bundle, immutable: bundle.immutable.map(semanticRecord), inventory: bundle.inventory.map(semanticRecord)} : null});
    const contributions = bundle ? aggregateContributions(bundle, policy) : [];
    const runRef = runReference(db, request.runId), healthRef = db.doc(HEALTH);
    return transaction(async tx => {
      const [run, health] = (await Promise.all([tx.get(runRef), tx.get(healthRef)])).map(snapshot), now = date(clock());
      if (run && ['succeeded', 'partial', 'failed'].includes(run.status)) {
        check(run.finishPayloadSha256 === finishPayloadSha256, 'COLLECTION_REPLAY_CONFLICT');
        return {state: 'replayed', run};
      }
      check(run?.collectorId === TELEMETRY_SCOPE.collectorId && run.runId === request.runId &&
        run.status === 'running' && run.attemptId === request.attemptId && health?.attemptId === request.attemptId &&
        health?.runId === request.runId && date(health.leaseExpiresAt) > now && date(run.leaseExpiresAt) > now, 'COLLECTION_LEASE_LOST');
      const leaseSource = sourceCommit(run.sourceCommit ?? health.sourceCommit);
      check(failure || selectedSource === leaseSource, 'TELEMETRY_SOURCE_LEASE_MISMATCH');
      const inventory = bundle?.inventory ?? [];
      const previous = new Map(await Promise.all([...inventory, ...contributions].map(async ({path}) => [path, snapshot(await tx.get(db.doc(path)))])));
      let count = 0;
      for (const {path, data} of bundle?.immutable ?? []) { tx.create(db.doc(path), data); count++; }
      for (const {path, data} of inventory) {
        if (!previous.get(path) || date(previous.get(path).observedAt) <= data.observedAt) { tx.set(db.doc(path), data); count++; }
      }
      for (const {path, data} of contributions) { tx.set(db.doc(path), mergeAggregate(previous.get(path), data)); count++; }
      const status = failure ? 'failed' : bundle.partial ? 'partial' : 'succeeded';
      const completion = {status, completedAt: now, observedAt: bundle?.observedAt ?? null, documentsWritten: count, sourceCommit: leaseSource,
        errors: failure ? [failure] : [], counts: bundle?.counts ?? {}, proofVersion: 'TELEMETRY_OWNER_V1', finishPayloadSha256,
        observationProofs: (bundle?.immutable ?? []).map(({path, data}) => ({path, sha256: digest(data)}))};
      tx.set(runRef, {...completion, leaseExpiresAt: now}, {merge: true});
      tx.set(healthRef, {status, sourceCommit: leaseSource, lastHeartbeatAt: now, leaseExpiresAt: now,
        lastSuccessfulRunAt: failure ? health.lastSuccessfulRunAt ?? null : now,
        lastSuccessfulRunId: failure ? health.lastSuccessfulRunId ?? null : request.runId,
        consecutiveFailures: failure ? (health.consecutiveFailures ?? 0) + 1 : 0, lastErrorCode: failure}, {merge: true});
      return {state: status, run: {...run, ...completion}};
    });
  }
  async function cleanup() {
    const now = date(clock()); let removed = 0;
    const paths = ['observations', 'radioObservations', 'portObservations', 'hourlyAggregates', 'dailyAggregates'].map(k => `${SITE}/${k}`);
    paths.push(`${TELEMETRY_DOMAIN}/collectionRuns`);
    for (const path of paths) {
      const docs = await db.collection(path).where('expiresAt', '<=', now).limit(128).get();
      const batch = db.batch(); let count = 0;
      for (const doc of docs.docs) {
        const data = doc.data();
        if (doc.ref.path.slice(0, doc.ref.path.lastIndexOf('/')) !== path || date(data.expiresAt) > now ||
          data.status === 'running' && date(data.leaseExpiresAt ?? data.expiresAt) > now) continue;
        batch.delete(doc.ref); count++;
      }
      if (count) { await batch.commit(); removed += count; }
    }
    return {expiredDocumentsRemoved: removed};
  }
  async function scheduleReceipt(request) {
    const input = request.receipt, now = date(clock());
    const allowed = ['schemaVersion', 'collectorId', 'scheduleId', 'state', 'enabled', 'intervalSeconds', 'cron', 'timeZone',
      'verifiedAt', 'sourceCommit', 'deploymentSourceCommit', 'verification', 'lastVerifiedScheduledRunId', 'lastVerifiedScheduledAt', 'nextScheduledAt'];
    exactKeys(input, allowed, allowed.slice(0, 12));
    check(input.schemaVersion === 1 && input.collectorId === TELEMETRY_SCOPE.collectorId && input.scheduleId === 'javc-unifi-telemetry' &&
      ['ENABLED', 'PAUSED'].includes(input.state) && input.enabled === (input.state === 'ENABLED') && input.intervalSeconds === 1800 &&
      input.cron === '*/30 * * * *' && input.timeZone === 'UTC' && acceptedSourceCommits.has(input.sourceCommit) && COMMIT.test(input.deploymentSourceCommit), 'SCHEDULE_RECEIPT_SCOPE_INVALID');
    check(Math.abs(now - date(input.verifiedAt)) <= 120_000, 'SCHEDULE_RECEIPT_PROOF_NOT_RECENT');
    const receipt = {...input, verifiedAt: now};
    if (input.nextScheduledAt !== undefined) receipt.nextScheduledAt = date(input.nextScheduledAt);
    if (input.enabled) {
      check(input.verification === 'recurring-observed' && RUN.test(input.lastVerifiedScheduledRunId), 'SCHEDULE_RECEIPT_PERSISTENCE_PROOF_REQUIRED');
      const completed = date(input.lastVerifiedScheduledAt);
      check(completed <= now && now - completed <= 600_000, 'SCHEDULE_RECEIPT_PROOF_NOT_RECENT');
      const proof = await verify(input.lastVerifiedScheduledRunId);
      check(['succeeded', 'partial'].includes(proof.status) && proof.sourceCommit === input.sourceCommit, 'SCHEDULE_RECEIPT_PERSISTENCE_PROOF_REQUIRED');
      const run = snapshot(await runReference(db, input.lastVerifiedScheduledRunId).get());
      check(date(run.completedAt).getTime() === completed.getTime(), 'SCHEDULE_RECEIPT_PERSISTENCE_PROOF_REQUIRED');
      receipt.lastVerifiedScheduledAt = completed;
    } else {
      check(input.verification === 'paused-confirmed' && input.lastVerifiedScheduledRunId === undefined && input.lastVerifiedScheduledAt === undefined);
    }
    await transaction(async tx => {
      const ref = db.doc(SCHEDULE), prior = snapshot(await tx.get(ref));
      check(!prior || prior.collectorId === TELEMETRY_SCOPE.collectorId && prior.scheduleId === 'javc-unifi-telemetry', 'SCHEDULE_RECEIPT_OWNERSHIP_MISMATCH');
      tx.set(ref, receipt);
    });
    check(same(snapshot(await db.doc(SCHEDULE).get()), receipt), 'SCHEDULE_RECEIPT_READBACK_MISMATCH');
    return {verified: true, document: SCHEDULE, ...receipt};
  }
  return async function telemetryOwner(request, callerContext) {
    check(plain(request) && TELEMETRY_OPERATIONS.includes(request.operation));
    const operationFields = {acquire: ['runId', 'attemptId', 'scheduledAt', 'collectorSourceCommit'], finish: ['runId', 'attemptId', 'observedAt', 'records', 'counts', 'partial', 'failure'],
      verify: ['runId'], 'schedule-receipt': ['receipt']}[request.operation] ?? [];
    exactKeys(request, [...Object.keys(TELEMETRY_SCOPE), 'operation', ...operationFields], [...Object.keys(TELEMETRY_SCOPE), 'operation']);
    for (const [key, value] of Object.entries(TELEMETRY_SCOPE)) check(request[key] === value, 'TELEMETRY_SCOPE_MISMATCH');
    const authority = await authorize(callerContext, {operation: request.operation, ...TELEMETRY_SCOPE});
    check(authority?.allowed === true && ['collector', 'release'].includes(authority.role), 'TELEMETRY_AUTHORITY_DENIED');
    check(request.operation !== 'schedule-receipt' || authority.role === 'release', 'TELEMETRY_AUTHORITY_DENIED');
    check(!['acquire', 'finish', 'cleanup'].includes(request.operation) || authority.role === 'collector', 'TELEMETRY_AUTHORITY_DENIED');
    let result;
    if (request.operation === 'ensure-policy') result = await ensurePolicy();
    else if (request.operation === 'read-policy') result = {policy: await readPolicy()};
    else if (request.operation === 'verify') result = await verify(request.runId);
    else {
      const policy = await readPolicy();
      if (request.operation === 'acquire') result = await acquire(request, policy);
      if (request.operation === 'finish') result = await finish(request, policy);
      if (request.operation === 'cleanup') result = await cleanup();
      if (request.operation === 'schedule-receipt') result = await scheduleReceipt(request);
    }
    return wire(result);
  };
}

