import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {createUniFiTelemetryOwner, TELEMETRY_SCOPE as SCOPE, TELEMETRY_DOMAIN as DOMAIN,
  telemetryRunId, ACCEPTED_POLICY} from './telemetry-owner.mjs';

const SOURCE = 'a'.repeat(40), NOW = new Date('2026-11-30T15:00:00.123Z');
const ATTEMPT = '00000000-0000-4000-8000-000000000001';
const OTHER = '00000000-0000-4000-8000-000000000002';
const POLICY = `${DOMAIN}/collectionPolicies/${SCOPE.collectorId}`;
const HEALTH = `${DOMAIN}/collectorHealth/${SCOPE.collectorId}`;
const copy = value => value === undefined ? undefined : structuredClone(value);
class Database {
  constructor() { this.data = new Map(); this.tail = Promise.resolve(); this.commits = []; }
  doc(path) {
    assert.equal(path.split('/').length % 2, 0, 'only document paths');
    return {path, get: async () => this.snapshot(path)};
  }
  snapshot(path) { const value = copy(this.data.get(path)); return {exists: value !== undefined, ref: this.doc(path), data: () => copy(value)}; }
  async runTransaction(fn) {
    const prior = this.tail; let release; this.tail = new Promise(resolve => {release = resolve;}); await prior;
    const writes = [];
    const tx = {get: async ref => {assert.equal(writes.length, 0, 'all reads precede writes'); return this.snapshot(ref.path);},
      set: (ref, data, options) => writes.push({op: 'set', path: ref.path, data: copy(data), options}),
      create: (ref, data) => writes.push({op: 'create', path: ref.path, data: copy(data)})};
    try {
      const result = await fn(tx); assert.ok(writes.length <= 500);
      const next = new Map(this.data);
      for (const write of writes) {
        if (write.op === 'create') assert.ok(!next.has(write.path), 'immutable observation never overwritten');
        next.set(write.path, write.options?.merge ? {...next.get(write.path), ...write.data} : write.data);
      }
      this.data = next; this.commits.push(writes); return result;
    } finally { release(); }
  }
  collection(path) {
    let expiry, maximum;
    const query = {where: (key, op, value) => {assert.equal(key, 'expiresAt'); assert.equal(op, '<='); expiry = value; return query;},
      limit: value => {assert.equal(value, 128); maximum = value; return query;},
      get: async () => ({docs: [...this.data].filter(([p, v]) => p.slice(0, p.lastIndexOf('/')) === path &&
        v.expiresAt instanceof Date && v.expiresAt <= expiry).slice(0, maximum).map(([p]) => this.snapshot(p))})};
    return query;
  }
  batch() { const deletions = []; return {delete: ref => deletions.push(ref.path), commit: async () => {for (const path of deletions) this.data.delete(path);}}; }
}
function setup(options = {}) {
  const db = new Database(); let time = new Date(NOW);
  const owner = createUniFiTelemetryOwner({db, collectorSourceCommit: SOURCE, ...options, clock: () => new Date(time),
    sourcePins: {sourceSiteSha256: createHash('sha256').update('source-site-test').digest('hex'), switchDeviceId: '00000000-0000-4000-8000-000000000002'},
    authorize: async context => context?.verified === true ? {allowed: true, role: context.role} : {allowed: false}});
  const request = (operation, fields = {}, role = 'collector') => owner({...SCOPE, operation, ...fields}, {verified: true, role});
  return {db, owner, request, move: seconds => {time = new Date(time.getTime() + seconds * 1000);}, clock: () => new Date(time)};
}
function packetCoverage(count, measured = count) {
  return {portObservations: count, packetUnitObservations: measured, timestampedObservations: measured,
    freshTimestampObservations: measured, fields: Object.fromEntries(['rxPackets', 'txPackets', 'rxBroadcastPackets',
      'txBroadcastPackets', 'rxMulticastPackets', 'txMulticastPackets'].map(key => [key, measured]))};
}
const acquire = (s, attemptId = ATTEMPT) => s.request('acquire', {runId: telemetryRunId(s.clock()), attemptId, scheduledAt: s.clock().toISOString()});

// Exercise the actual Python collector's normalizer across the wire, including
// the privacy filtering, 64-bit counters, radio identifiers and all field names.
function bundle(now = NOW, withLink = false, withSettings = false) {
  const diagnostics = process.env.TELEMETRY_DIAGNOSTICS_DIR || fileURLToPath(new URL('../diagnostics', import.meta.url));
  const python = String.raw`
import json, os, sys
from datetime import datetime, timezone
sys.path.insert(0, sys.argv[1])
from unittest.mock import patch
import test_telemetry_collector as fixture
from telemetry_collector import Config, Policy, normalize_snapshot
now=datetime.fromisoformat(sys.argv[2].replace('Z','+00:00'))
source=fixture.switch_snapshot()
if sys.argv[5] == 'true':
    source['devices'][0]['reportedUplink']={'deviceId':fixture.SWITCH_DEVICE_ID, 'childPort':1, 'parentPort':19,
        'portObservedAt':now.isoformat(), 'rawField':'never projected'}
if sys.argv[6] == 'true':
    source['devices'].append({'id':'managed-gateway','model':'UXG Fiber','state':'ONLINE','features':['gateway'],
        'interfaces':{'ports':[]},'statistics':{'uptimeSec':30}})
    source['protectionSettings']={'intrusion':{'mode':'ids','networkCount':4,'enabledCategoryCount':34,'observedAt':now.isoformat()},
        'filtering':{'familyNetworkCount':4,'advertisementNetworkCount':3,'observedAt':now.isoformat()}}
source['siteId']='source-site-test'
source['observedAt']=now.isoformat()
source['switchPortCounters']['observedAt']=now.isoformat()
source['switchPortCounters']['counterObservedAt']=now.isoformat()
for device in source['devices']:
    device['statistics']['lastHeartbeatAt']=now.isoformat()
config=Config('controller-main','javc-main','source-site-test','javc-unifi-diagnostics')
policy=Policy.from_record({'enabled':True,'intervalSeconds':1800,'rawRetentionDays':90,'hourlyRetentionMonths':13,'dailyRetentionMonths':36,'runRetentionDays':30})
with patch.dict(os.environ, {'COLLECTOR_SOURCE_COMMIT':sys.argv[4], 'UNIFI_SWITCH_DEVICE_ID':fixture.SWITCH_DEVICE_ID, 'UNIFI_SWITCH_MAC_SHA256':'a'*64}):
    value=normalize_snapshot(source,config,policy,run_id=sys.argv[3],source_version='11.0.104',now=now)
records=[]
for group in ['immutable','inventory']:
    for path,data in value[group]:
        if '/portObservations/' in path: kind='portObservation'
        elif '/radioObservations/' in path: kind='radioObservation'
        elif '/observations/' in path: kind='deviceObservation'
        elif '/radios/' in path: kind='radio'
        elif '/accessPoints/' in path: kind='accessPoint'
        elif '/devices/' in path: kind='device'
        elif '/reports/' in path: kind='report'
        else: kind='site'
        records.append({'kind':kind,'data':data})
print(json.dumps({'runId':sys.argv[3],'attemptId':'00000000-0000-4000-8000-000000000001','observedAt':value['observedAt'],'partial':value['partial'],'counts':value['counts'],'records':records},default=lambda v:v.isoformat()))
`;
  const result = spawnSync('python3', ['-c', python, diagnostics, now.toISOString(), telemetryRunId(now), SOURCE, String(withLink), String(withSettings)], {encoding: 'utf8'});
  assert.equal(result.status, 0, result.stderr); return JSON.parse(result.stdout);
}

test('owner requires established authority dependency and rejects asserted identity/path/scope', async () => {
  assert.throws(() => createUniFiTelemetryOwner({db: new Database(), collectorSourceCommit: SOURCE}), /OWNER_DEPENDENCIES_REQUIRED/);
  const s = setup();
  await assert.rejects(s.owner({...SCOPE, operation: 'ensure-policy'}, {verified: false}), /TELEMETRY_AUTHORITY_DENIED/);
  for (const change of [{projectId: 'OTHER'}, {siteId: '../other'}, {documentPath: 'platform/core/permissions/root'}, {actorId: 'sponsor'}])
    await assert.rejects(s.request('ensure-policy', change));
  assert.equal(s.db.data.size, 0);
});

test('policy is exact, idempotent and never re-enables an existing disabled policy', async () => {
  const s = setup();
  assert.deepEqual(await s.request('ensure-policy'), {created: true, policy: ACCEPTED_POLICY});
  assert.equal((await s.request('ensure-policy')).created, false);
  assert.deepEqual((await s.request('read-policy')).policy, ACCEPTED_POLICY);
  s.db.data.get(POLICY).enabled = false;
  await assert.rejects(s.request('ensure-policy'), /COLLECTION_DISABLED/);
  assert.equal(s.db.data.get(POLICY).enabled, false);
});

test('run slot is derived and simultaneous acquisition produces one live lease', async () => {
  const s = setup(); await s.request('ensure-policy');
  await assert.rejects(s.request('acquire', {runId: 'UNIFI-' + '0'.repeat(32), attemptId: ATTEMPT, scheduledAt: NOW.toISOString()}), /RUN_SLOT_MISMATCH/);
  const results = await Promise.all([acquire(s), acquire(s, OTHER)]);
  assert.deepEqual(results.map(x => x.state), ['acquired', 'busy']);
  await assert.rejects(s.request('acquire', {runId: telemetryRunId(NOW), attemptId: ATTEMPT, scheduledAt: '2020-01-01T00:00:00Z'}), /SCHEDULE_TIME_OUT_OF_RANGE/);
});

test('real normalized bundle persists exact uint64 counters, owner times, aggregates and verifies immutable readback', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s);
  const payload = bundle(); s.move(1);
  const result = await s.request('finish', payload);
  assert.equal(result.state, 'succeeded'); assert.equal(result.run.counts.portObservationCount, 26);
  assert.deepEqual(await s.request('verify', {runId: payload.runId}), {verified: true, observationsVerified: 30, status: 'succeeded', completedAt: s.clock().toISOString(), sourceCommit: SOURCE, packetCounterCoverage: packetCoverage(26)});
  const port = [...s.db.data].find(([p]) => p.includes('/portObservations/'))[1];
  assert.equal(port.rxBytes, '18446744073709551615'); assert.equal(port.txBytes, '0');
  assert.equal(port.rxPackets, '9007199254740993'); assert.equal(port.rxBroadcastPackets, '0');
  assert.equal(port.txBroadcastPackets, '10'); assert.equal(port.rxMulticastPackets, '20');
  assert.equal(port.txMulticastPackets, '30'); assert.equal(port.packetCounterUnit, 'packets');
  assert.equal(port.counterObservedAt.getTime(), NOW.getTime());
  assert.equal(port.ingestedAt.getTime(), s.clock().getTime());
  const aggregates = [...s.db.data].filter(([p]) => p.includes('Aggregates/'));
  assert.equal(aggregates.length, 8); assert.ok(aggregates.every(([, r]) => r.sampleCount === 1));
  assert.ok(aggregates.every(([p]) => !p.includes('port')));
  assert.ok(!JSON.stringify([...s.db.data]).includes('Private Person'));
  const replay = await acquire(s); assert.equal(replay.state, 'replayed');
  assert.equal((await s.request('finish', payload)).state, 'replayed');
  const changed = copy(payload); changed.records[0].data.sourceVersion = '11.0.105';
  await assert.rejects(s.request('finish', changed), /COLLECTION_REPLAY_CONFLICT/);
  assert.ok(aggregates.every(([p]) => s.db.data.get(p).sampleCount === 1));
});

test('second cadence increments aggregates once and an old attempt cannot finish new lease', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s); await s.request('finish', bundle());
  s.move(1800); await acquire(s);
  const payload = bundle(s.clock()); payload.attemptId = OTHER;
  await assert.rejects(s.request('finish', payload), /COLLECTION_LEASE_LOST/);
  payload.attemptId = ATTEMPT; await s.request('finish', payload);
  const hourly = [...s.db.data].filter(([p]) => p.includes('/hourlyAggregates/'));
  assert.equal(hourly.length, 4); assert.ok(hourly.every(([, r]) => r.sampleCount === 2));
});

test('legacy port records remain accepted with new packet counters explicitly unknown', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s);
  const payload = bundle();
  for (const {kind, data} of payload.records) if (kind === 'portObservation') {
    for (const key of ['rxPackets', 'txPackets', 'rxBroadcastPackets', 'txBroadcastPackets',
      'rxMulticastPackets', 'txMulticastPackets', 'packetCounterUnit', 'counterObservedAt']) delete data[key];
  }
  await s.request('finish', payload);
  const port = [...s.db.data].find(([p]) => p.includes('/portObservations/'))[1];
  assert.equal(port.rxBytes, '18446744073709551615');
  for (const key of ['rxPackets', 'txPackets', 'rxBroadcastPackets', 'txBroadcastPackets',
    'rxMulticastPackets', 'txMulticastPackets', 'packetCounterUnit', 'counterObservedAt']) assert.equal(Object.hasOwn(port, key), false);
  const proof = await s.request('verify', {runId: payload.runId});
  assert.equal(proof.verified, true);
  assert.deepEqual(proof.packetCounterCoverage, packetCoverage(26, 0));
});

test('closed two-source rollout binds each lease, stored record and receipt to the actual collector source', async () => {
  const next = 'b'.repeat(40), s = setup({collectorSourceCommit: next, previousCollectorSourceCommit: SOURCE});
  await s.request('ensure-policy');
  for (const pin of ['c'.repeat(40), null, 'main']) await assert.rejects(s.request('acquire', {
    runId: telemetryRunId(s.clock()), attemptId: ATTEMPT, scheduledAt: s.clock().toISOString(), collectorSourceCommit: pin}), /TELEMETRY_SOURCE_MISMATCH/);
  await acquire(s); const old = bundle(); await s.request('finish', old);
  assert.equal((await s.request('verify', {runId: old.runId})).sourceCommit, SOURCE);
  await assert.rejects(s.request('schedule-receipt', {receipt: {schemaVersion:1,collectorId:SCOPE.collectorId,
    scheduleId:'javc-unifi-telemetry',state:'ENABLED',enabled:true,intervalSeconds:1800,cron:'*/30 * * * *',timeZone:'UTC',
    verifiedAt:s.clock().toISOString(),sourceCommit:next,deploymentSourceCommit:'d'.repeat(40),verification:'recurring-observed',
    lastVerifiedScheduledRunId:old.runId,lastVerifiedScheduledAt:s.clock().toISOString()}}, 'release'), /SCHEDULE_RECEIPT_PERSISTENCE_PROOF_REQUIRED/);
  s.move(1800);
  await s.request('acquire', {runId:telemetryRunId(s.clock()),attemptId:ATTEMPT,scheduledAt:s.clock().toISOString(),collectorSourceCommit:next});
  const current = bundle(s.clock());
  await assert.rejects(s.request('finish', current), /TELEMETRY_SOURCE_LEASE_MISMATCH/);
  for (const entry of current.records) entry.data.collectorSourceCommit = next;
  await s.request('finish', current);
  assert.equal((await s.request('verify', {runId:current.runId})).sourceCommit, next);
  assert.equal(s.db.data.get(HEALTH).sourceCommit, next);
  for (const previousCollectorSourceCommit of [next, 'main', [], 'A'.repeat(40)])
    assert.throws(()=>setup({collectorSourceCommit:next,previousCollectorSourceCommit}), /PREVIOUS_COLLECTOR_SOURCE_INVALID/);
});

test('partial packet coverage persists valid bytes and real zero without inventing missing counts', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s);
  const payload = bundle(), row = payload.records.find(r => r.kind === 'portObservation').data;
  row.txMulticastPackets = null; row.qualityFlags.push('PORT_COUNTERS_UNAVAILABLE', 'PORT_PACKET_COUNTERS_UNAVAILABLE');
  payload.counts.portCountersState = 'partial'; payload.counts.portCountersFailureCode = 'SWITCH_PORT_COUNTERS_UNAVAILABLE';
  Object.assign(payload.records.find(r => r.kind === 'report').data, payload.counts);
  await s.request('finish', payload);
  const saved = [...s.db.data].find(([p]) => p.includes('/portObservations/'))[1];
  assert.equal(saved.rxBytes, '18446744073709551615'); assert.equal(saved.rxBroadcastPackets, '0');
  assert.equal(saved.txMulticastPackets, null);
  const proof = await s.request('verify', {runId: payload.runId});
  assert.equal(proof.verified, true);
  assert.equal(proof.packetCounterCoverage.fields.txMulticastPackets, 25);
  assert.equal(proof.packetCounterCoverage.fields.rxBroadcastPackets, 26);
});

test('rejects raw fields, changed counts, duplicate paths and unbound infrastructure before writes', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s);
  const original = bundle(), size = s.db.data.size;
  for (const mutate of [
    b => {b.records[0].data.rawResponse = {secret: 'never-persist'};},
    b => {b.records[0].data.documentPath = 'platform/core/records/test';},
    b => {b.counts.deviceCount++;},
    b => {b.records.push(copy(b.records[0]));},
    b => {b.records.find(r => r.kind === 'portObservation').data.rxBytes = 18446744073709551615;},
    b => {b.records.find(r => r.kind === 'portObservation').data.rxBroadcastPackets = 9007199254740992;},
    b => {b.records.find(r => r.kind === 'portObservation').data.txMulticastPackets = '-1';},
    b => {b.records.find(r => r.kind === 'portObservation').data.packetCounterUnit = 'bytes';},
    b => {b.records.find(r => r.kind === 'portObservation').data.counterObservedAt = new Date(NOW.getTime() + 6000).toISOString();},
    b => {b.records.find(r => r.kind === 'radio').data.apId = 'other-device';},
    b => {b.records[0].data.collectorSourceCommit = 'b'.repeat(40);},
    b => {b.records.find(r => r.kind === 'site').data.sourceSiteId = 'other-site';},
  ]) { const payload = copy(original); mutate(payload); await assert.rejects(s.request('finish', payload)); assert.equal(s.db.data.size, size); }
});

test('managed uplink is optional, scoped and source-timed from Python through canonical readback', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s);
  const payload = bundle(NOW, true);
  const linkOf = value => value.records.find(row => row.data.reportedUplink)?.data;
  const expected = {deviceId:'00000000-0000-4000-8000-000000000002', childPort:1, parentPort:19};
  const {portObservedAt,...link} = linkOf(payload).reportedUplink;
  assert.deepEqual(link, expected);
  assert.equal(Date.parse(portObservedAt), NOW.getTime());
  assert.equal(bundle().records.some(row => row.data.reportedUplink),false);
  const size = s.db.data.size;
  for (const corrupt of [r => {r.reportedUplink.deviceId=r.deviceId;},
    r => {r.reportedUplink.deviceId='not-in-this-inventory';}, r => {r.reportedUplink.rawMac='private';},
    r => {r.reportedUplink.parentPort=257;},r => {r.reportedUplink.childPort=true;},
    r => {delete r.reportedUplink.portObservedAt;},r => {r.reportedUplink.portObservedAt='2000-01-01T00:00:00Z';}]) {
    const bad=copy(payload); corrupt(linkOf(bad));
    await assert.rejects(s.request('finish',bad)); assert.equal(s.db.data.size,size);
  }
  await s.request('finish',payload);
  const written=[...s.db.data.values()].find(row=>row.reportedUplink).reportedUplink;
  assert.deepEqual(written,{...expected,portObservedAt:NOW});
  assert.deepEqual((await s.request('verify',{runId:payload.runId})).dashboardCoverage,
    {managedUplinks:1,sourceTimedPorts:1,intrusionSettings:0,filterSettings:0});
});

test('private owner binds policy observations to one online UXG, source time and exact typed claims', async () => {
  const s=setup(); await s.request('ensure-policy'); await acquire(s);
  const payload=bundle(NOW,false,true);
  const settingsOf=b=>b.records.find(r=>r.data.protectionSettings).data.protectionSettings;
  const reportOf=b=>b.records.find(r=>r.kind==='report').data;
  const size=s.db.data.size;
  const changes = [
    b=>{settingsOf(b).filtering.networks=['private'];},
    b=>{settingsOf(b).intrusion.mode='guess';},
    b=>{settingsOf(b).filtering.familyNetworkCount=true;},
    b=>{settingsOf(b).intrusion.enabledCategoryCount=257;},
    b=>{settingsOf(b).intrusion.observedAt=new Date(NOW.getTime()-241000).toISOString();},
    b=>{reportOf(b).intrusionMonitoring='not provided by this collector';},
    b=>{b.records.find(r=>r.kind==='device'&&r.data.deviceId==='managed-gateway').data.model='another-model';},
  ];
  for (const mutate of changes) {
    const invalid=copy(payload); mutate(invalid);
    await assert.rejects(s.request('finish',invalid)); assert.equal(s.db.data.size,size);
  }
  await s.request('finish',payload);
  const stored=[...s.db.data.values()].find(r=>r.protectionSettings);
  assert.equal(stored.deviceId,'managed-gateway');
  assert.deepEqual(stored.protectionSettings.intrusion,{observedAt:NOW,mode:'ids',networkCount:4,enabledCategoryCount:34});
  assert.deepEqual(stored.protectionSettings.filtering,{observedAt:NOW,familyNetworkCount:4,advertisementNetworkCount:3});
  assert.deepEqual((await s.request('verify',{runId:payload.runId})).dashboardCoverage,
    {managedUplinks:0,sourceTimedPorts:0,intrusionSettings:1,filterSettings:1});
});

test('expired or wrong lease cannot persist; fixed collection failure is durable and replayable', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s); s.move(241);
  await assert.rejects(s.request('finish', {runId: telemetryRunId(NOW), attemptId: ATTEMPT, failure: 'CONTROLLER_COLLECTION_FAILED'}), /COLLECTION_LEASE_LOST/);
  assert.equal((await acquire(s, OTHER)).state, 'acquired');
  await assert.rejects(s.request('finish', {runId: telemetryRunId(NOW), attemptId: OTHER, failure: 'raw upstream credential failure'}), /INVALID_FAILURE_CODE/);
  const result = await s.request('finish', {runId: telemetryRunId(NOW), attemptId: OTHER, failure: 'CONTROLLER_COLLECTION_FAILED'});
  assert.equal(result.state, 'failed'); assert.equal(s.db.data.get(HEALTH).consecutiveFailures, 1);
  assert.deepEqual(await s.request('verify', {runId: telemetryRunId(NOW)}), {verified: true, observationsVerified: 0, status: 'failed', completedAt: s.clock().toISOString(), sourceCommit: SOURCE, packetCounterCoverage: packetCoverage(0)});
});

test('readback detects corrupted observation and forged proof path', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s); const b = bundle(); await s.request('finish', b);
  const run = s.db.data.get(`${DOMAIN}/collectionRuns/${b.runId}`), path = run.observationProofs[0].path;
  s.db.data.get(path).cpuUtilizationPct = 90;
  await assert.rejects(s.request('verify', {runId: b.runId}), /PERSISTENCE_NOT_VERIFIED/);
  run.observationProofs[0].path = `other/domain/observations/test_${b.runId}`;
  await assert.rejects(s.request('verify', {runId: b.runId}), /PERSISTENCE_NOT_VERIFIED/);
});

test('cleanup is site bounded, capped and preserves active run leases', async () => {
  const s = setup(); await s.request('ensure-policy');
  for (let i = 0; i < 130; i++) s.db.data.set(`${DOMAIN}/sites/javc-main/observations/old-${i}`, {expiresAt: new Date(0)});
  const outside = `${DOMAIN}/sites/other/observations/old`; s.db.data.set(outside, {expiresAt: new Date(0)});
  const active = `${DOMAIN}/collectionRuns/active`; s.db.data.set(active, {expiresAt: new Date(0), status: 'running', leaseExpiresAt: new Date(NOW.getTime() + 60000)});
  assert.equal((await s.request('cleanup')).expiredDocumentsRemoved, 128);
  assert.ok(s.db.data.has(outside)); assert.ok(s.db.data.has(active));
});

test('receipt is release-only, fixed30minute, and enabled receipt needs verified recent canonical run', async () => {
  const s = setup(); await s.request('ensure-policy'); await acquire(s); const b = bundle(); await s.request('finish', b);
  const receipt = {schemaVersion: 1, collectorId: SCOPE.collectorId, scheduleId: 'javc-unifi-telemetry', state: 'ENABLED',
    enabled: true, intervalSeconds: 1800, cron: '*/30 * * * *', timeZone: 'UTC', verifiedAt: NOW.toISOString(),
    sourceCommit: SOURCE, deploymentSourceCommit: 'b'.repeat(40), verification: 'recurring-observed',
    lastVerifiedScheduledRunId: b.runId, lastVerifiedScheduledAt: NOW.toISOString()};
  await assert.rejects(s.request('schedule-receipt', {receipt}), /TELEMETRY_AUTHORITY_DENIED/);
  await assert.rejects(s.request('schedule-receipt', {receipt: {...receipt, cron: '* * * * *'}}, 'release'), /SCHEDULE_RECEIPT_SCOPE_INVALID/);
  await assert.rejects(s.request('schedule-receipt', {receipt: {...receipt, lastVerifiedScheduledAt: new Date(NOW.getTime() - 1000).toISOString()}}, 'release'), /SCHEDULE_RECEIPT_PERSISTENCE_PROOF_REQUIRED/);
  assert.equal((await s.request('schedule-receipt', {receipt}, 'release')).verified, true);
  const paused = {...receipt, state: 'PAUSED', enabled: false, verification: 'paused-confirmed'};
  delete paused.lastVerifiedScheduledAt; delete paused.lastVerifiedScheduledRunId;
  assert.equal((await s.request('schedule-receipt', {receipt: paused}, 'release')).enabled, false);
});

