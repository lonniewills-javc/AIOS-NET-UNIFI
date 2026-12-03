import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createTelemetryServiceBoundary, createServingUniFiTelemetryCommand,
  TELEMETRY_OWNER_AUDIENCE as AUDIENCE, TELEMETRY_SERVICE_EMAILS as EMAILS} from './telemetry-serving-command.mjs';
import {TELEMETRY_SCOPE as SCOPE, TELEMETRY_DOMAIN as DOMAIN} from './telemetry-owner.mjs';

const NOW = 1796050800000, SUBJECTS = {collector: '100000000000000000001', release: '100000000000000000002'};
const PROXIES = ['aios-mcp-gateway-stg@aios-320e3.iam.gserviceaccount.com',
  'javc-network-tests@aios-320e3.iam.gserviceaccount.com', 'mahkiteso-command-center-stg@aios-320e3.iam.gserviceaccount.com'];
function claims(role = 'collector', updates = {}) {
  return {aud: AUDIENCE, iss: 'https://accounts.google.com', email: EMAILS[role], sub: SUBJECTS[role],
    email_verified: true, iat: NOW / 1000 - 10, exp: NOW / 1000 + 1000, ...updates};
}
function request(operation = 'read-policy', changes = {}) {
  return {method: 'POST', path: '/v1/object-commands', headers: {authorization: 'Bearer signed.token.signature'},
    body: {action: 'EXECUTE', objectType: 'NetworkTelemetry', record: {...SCOPE, operation},
      correlationId: 'telemetry-test-1', reason: 'Persist passive UniFi telemetry'}, ...changes};
}
function boundary(value = claims()) {
  return createTelemetryServiceBoundary({subjectPins: SUBJECTS, now: () => NOW,
    verifyIdToken: async (token, audience) => {assert.equal(token, 'signed.token.signature'); assert.equal(audience, AUDIENCE); return value;}});
}
async function gate(owner, req) {
  let next = false;
  const response = {statusCode: null, body: null, status(code) {this.statusCode = code; return this;}, json(body) {this.body = body; return this;}};
  await owner.gate(req, response, () => {next = true;}); return {next, response};
}

test('existing three trusted human proxies preserve their legacy header/context flow', async () => {
  for (const email of PROXIES) {
    const b = boundary(claims('collector', {email}));
    const req = request(); req.body.objectType = 'EdgeDevice'; req.body.action = 'EXECUTE';
    req.headers['x-aios-user-email'] = 'existing-human@example.test';
    assert.equal((await gate(b, req)).next, true);
    assert.equal(b.contextFor(req).role, 'legacy-proxy');
    assert.equal(req.headers['x-aios-user-email'], 'existing-human@example.test');
    assert.equal((await gate(b, request('read-policy'))).response.body.errorCode, 'TELEMETRY_SERVICE_ACTOR_REQUIRED');
  }
});

test('new caller is confined even when optional runtime token is omitted', async () => {
  const b = boundary();
  assert.equal((await gate(b, request())).next, true);
  for (const type of ['EmployeeOpsis', 'AuthorityGrant', 'EdgeDevice', 'PrincipalIdentityBindingRequest', undefined]) {
    const req = request(); req.body.objectType = type; req.headers['x-aios-user-email'] = 'spoofed-sponsor@example.test';
    const result = await gate(b, req); assert.equal(result.next, false); assert.equal(result.response.statusCode, 403);
    assert.equal(b.contextFor(req), undefined);
  }
  for (const changes of [{path: '/v1/command-catalog', method: 'GET'}, {path: '/another-route'}, {method: 'GET'}, {path: '/healthz', method: 'POST'},
    {path: '/v1/runtime-health', method: 'POST'}, {path: '/v1/runtime-health/extra', method: 'GET'}])
    assert.equal((await gate(b, request('read-policy', changes))).next, false);
  for (const path of ['/healthz', '/v1/runtime-health']) {
    const req = request('read-policy', {path, method: 'GET', headers: {}});
    assert.equal((await gate(b, req)).next, true);
    assert.equal(b.contextFor(req), undefined);
  }
});

test('runtime header cannot replace actual Authorization and mismatched carriers are rejected', async () => {
  const b = boundary();
  for (const headers of [
    {'x-aios-runtime-token': 'signed.token.signature'},
    {authorization: 'Bearer signed.token.signature', 'x-aios-runtime-token': 'another.token.signature'},
    {authorization: 'Bearer signed.token.signature', 'x-serverless-authorization': 'Bearer different.identity.token'},
    {authorization: 'Bearer signed.token.signature', 'x-serverless-authorization': 'Bearer signed.token.signature'},
  ]) assert.equal((await gate(b, request('read-policy', {headers}))).next, false);
  assert.equal((await gate(b, request('read-policy', {headers: {authorization: 'Bearer signed.token.signature',
    'x-aios-runtime-token': 'signed.token.signature'}}))).next, true);
});

test('exact immutable subjects, issuer, signature verifier, audience and token lifetime are required', async () => {
  for (const value of [{sub: SUBJECTS.release}, {email: 'other@aios-320e3.iam.gserviceaccount.com'},
    {aud: 'https://other.example'}, {iss: 'https://issuer.example'}, {email_verified: false},
    {exp: NOW / 1000}, {iat: NOW / 1000 + 100}, {sub: 'not-a-google-subject'}])
    assert.equal((await gate(boundary(claims('collector', value)), request())).next, false);
  const b = createTelemetryServiceBoundary({subjectPins: SUBJECTS, now: () => NOW, verifyIdToken: async () => {throw Error('signature invalid');}});
  assert.deepEqual((await gate(b, request())).response.body, {ok: false, errorCode: 'TELEMETRY_CALLER_TOKEN_INVALID'});
});

test('new service caller cannot assert a human or cross-tenant context and has only its role operations', async () => {
  for (const name of ['x-aios-user-id', 'x-aios-user-email', 'x-aios-principal-id', 'x-aios-tenant-id']) {
    const req = request(); req.headers[name] = 'spoofed'; assert.equal((await gate(boundary(), req)).next, false);
  }
  assert.equal((await gate(boundary(), request('schedule-receipt'))).next, false);
  assert.equal((await gate(boundary(claims('release')), request('acquire'))).next, false);
  assert.equal((await gate(boundary(claims('release')), request('schedule-receipt'))).next, true);
});

function database() {
  const data = new Map();
  const db = {data, doc: path => ({path, get: async () => ({exists: data.has(path), data: () => structuredClone(data.get(path))})}),
    runTransaction: async fn => {
      const writes = [], tx = {get: async ref => {assert.equal(writes.length, 0); return ref.get();},
        create: (ref, record) => writes.push([ref.path, record, false, true]),
        set: (ref, record, options) => writes.push([ref.path, record, options?.merge, false])};
      const result = await fn(tx), next = new Map(data);
      for (const [path, record, merge, create] of writes) {
        if (create) assert.ok(!next.has(path));
        next.set(path, structuredClone(merge ? {...next.get(path), ...record} : record));
      }
      data.clear(); for (const [key, value] of next) data.set(key, value); return result;
    }};
  return db;
}
function serving(b, db) {
  return createServingUniFiTelemetryCommand({db, boundary: b, collectorSourceCommit: 'a'.repeat(40),
    clock: () => new Date(NOW), timestamp: () => new Date(NOW),
    payloadHash: value => createHash('sha256').update(JSON.stringify(value)).digest('hex'),
    writeEvidence(tx, principal, command, targetRecordId, actionRequestId, actionResultId, when, hash, ref) {
      tx.create(db.doc(`domains/aiosCore/actionRequests/${actionRequestId}`), {principal, targetRecordId, status: 'COMPLETED'});
      tx.create(db.doc(`domains/aiosCore/actionResults/${actionResultId}`), {status: 'COMPLETED', verified: false});
      tx.create(db.doc(`platform/core/auditLogs/${actionRequestId}`), {principal, action: command.action, objectType: command.objectType});
      tx.create(ref, {payloadHash: hash, actionRequestId, actionResultId, createdAt: when});
    }});
}

test('typed handler only accepts private verifier context, and reuses owner evidence with service actor', async () => {
  const b = boundary(), db = database(), handler = serving(b, db), req = request('ensure-policy');
  req.telemetryActor = {role: 'collector', email: EMAILS.collector, subject: SUBJECTS.collector};
  await assert.rejects(handler(req), /TELEMETRY_SERVICE_ACTOR_REQUIRED/);
  assert.equal(db.data.size, 0);
  assert.equal((await gate(b, req)).next, true);
  const result = await handler(req);
  assert.equal(result.ok, true); assert.equal(result.verified, true); assert.equal(result.result.created, true);
  const evidence = db.data.get(`domains/aiosCore/actionRequests/${result.actionRequestId}`);
  assert.deepEqual(evidence.principal, {tenantId: 'JAVC', userId: SUBJECTS.collector, email: EMAILS.collector,
    principalId: `OIDC:${EMAILS.collector}:${SUBJECTS.collector}`});
  assert.equal(evidence.actorType, 'service'); assert.equal(evidence.status, 'COMPLETED');
  assert.ok(db.data.has(`${DOMAIN}/collectionPolicies/${SCOPE.collectorId}`));
  assert.equal(db.data.get(`domains/aiosCore/actionResults/${result.actionResultId}`).verified, true);
});

test('conflicting correlation is rejected before another operation and owner failures are bounded', async () => {
  const b = boundary(), db = database(), handler = serving(b, db), req = request('ensure-policy');
  await gate(b, req); await handler(req);
  const second = request('read-policy'); await gate(b, second);
  await assert.rejects(handler(second), /TELEMETRY_CORRELATION_CONFLICT/);
  const invalid = request('read-policy'); invalid.body.correlationId = 'next-request'; invalid.body.record.documentPath = 'another/domain/path';
  await gate(b, invalid); await assert.rejects(handler(invalid), /TELEMETRY_REQUEST_INVALID/);
  const failures = [...db.data.values()].filter(x => x.failureCode);
  assert.equal(failures.length, 1); assert.equal(failures[0].failureCode, 'TELEMETRY_REQUEST_INVALID');
});

