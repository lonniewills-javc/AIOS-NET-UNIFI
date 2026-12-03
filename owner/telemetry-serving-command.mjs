/** Candidate integration into the existing Command Service, not a new server.
 *
 * The service-wide gate must be mounted before every protected owner route.
 * Giving the collector Cloud Run invocation without this gate would let it
 * reach legacy routes that trust human headers from the existing proxy callers.
 */
import {createHash, randomUUID} from 'node:crypto';
import {createUniFiTelemetryOwner, TelemetryOwnerError, TELEMETRY_SCOPE} from './telemetry-owner.mjs';

export const TELEMETRY_OWNER_AUDIENCE = 'https://aios-command-service-staging-lzuhjn5p3q-uw.a.run.app';
export const TELEMETRY_SERVICE_EMAILS = Object.freeze({
  collector: 'javc-unifi-diagnostics@aios-320e3.iam.gserviceaccount.com',
  release: 'aios-github-deployer@aios-320e3.iam.gserviceaccount.com',
});
const TRUSTED_EXISTING_PROXIES = new Set([
  'aios-mcp-gateway-stg@aios-320e3.iam.gserviceaccount.com',
  'javc-network-tests@aios-320e3.iam.gserviceaccount.com',
  'mahkiteso-command-center-stg@aios-320e3.iam.gserviceaccount.com',
]);
const ISSUERS = new Set(['accounts.google.com', 'https://accounts.google.com']);
const ROLES = {collector: new Set(['ensure-policy', 'read-policy', 'acquire', 'finish', 'verify', 'cleanup']),
  release: new Set(['ensure-policy', 'read-policy', 'verify', 'schedule-receipt'])};
const ACTION_REQUESTS = 'domains/aiosCore/actionRequests';
const ACTION_RESULTS = 'domains/aiosCore/actionResults';
const IDEMPOTENCY = 'platform/core/idempotencyKeys';
const SUBJECT = /^\d{10,30}$/;
const CORRELATION = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const CHECK = (ok, code) => { if (!ok) throw new TelemetryOwnerError(code); };
const header = (req, name) => typeof req.header === 'function' ? req.header(name) : req.headers?.[name.toLowerCase()];
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const safeCode = error => error instanceof TelemetryOwnerError ? error.code : 'TELEMETRY_OWNER_OPERATION_FAILED';

export function createTelemetryServiceBoundary({verifyIdToken, subjectPins, now = () => Date.now()}) {
  CHECK(typeof verifyIdToken === 'function' && typeof now === 'function', 'OWNER_IDENTITY_DEPENDENCIES_REQUIRED');
  CHECK(subjectPins && Object.keys(subjectPins).length === 2 && SUBJECT.test(subjectPins.collector) &&
    SUBJECT.test(subjectPins.release) && subjectPins.collector !== subjectPins.release, 'SERVICE_SUBJECT_PINS_REQUIRED');
  const contexts = new WeakMap();
  async function gate(req, res, next) {
    // Preserve the existing minimal health endpoints. Cloud Run IAM still applies.
    if (req.method === 'GET' && ['/healthz', '/v1/runtime-health'].includes(req.path)) return next();
    try {
      // All current trusted proxies use Authorization. Reject the alternate IAM
      // carrier so the principal checked here is the principal admitted by IAM.
      CHECK(header(req, 'x-serverless-authorization') === undefined, 'TELEMETRY_CALLER_TOKEN_AMBIGUOUS');
      const authorization = header(req, 'authorization');
      CHECK(typeof authorization === 'string' && /^Bearer [A-Za-z0-9._-]+$/.test(authorization), 'TELEMETRY_CALLER_TOKEN_REQUIRED');
      const idToken = authorization.slice(7), preserved = header(req, 'x-aios-runtime-token');
      CHECK(preserved === undefined || preserved === idToken, 'TELEMETRY_CALLER_TOKEN_AMBIGUOUS');
      const claims = await verifyIdToken(idToken, TELEMETRY_OWNER_AUDIENCE), time = Math.floor(now() / 1000);
      CHECK(claims && claims.aud === TELEMETRY_OWNER_AUDIENCE && ISSUERS.has(claims.iss) && claims.email_verified === true &&
        typeof claims.email === 'string' && SUBJECT.test(claims.sub) && Number.isSafeInteger(claims.iat) &&
        Number.isSafeInteger(claims.exp) && claims.iat <= time + 60 && claims.iat >= time - 3600 &&
        claims.exp > time && claims.exp <= time + 3600, 'TELEMETRY_CALLER_TOKEN_INVALID');
      if (TRUSTED_EXISTING_PROXIES.has(claims.email)) {
        CHECK(req.body?.objectType !== 'NetworkTelemetry', 'TELEMETRY_SERVICE_ACTOR_REQUIRED');
        contexts.set(req, Object.freeze({role: 'legacy-proxy', email: claims.email, subject: claims.sub}));
        return next();
      }
      const role = Object.keys(TELEMETRY_SERVICE_EMAILS).find(key => TELEMETRY_SERVICE_EMAILS[key] === claims.email);
      CHECK(role && claims.sub === subjectPins[role], 'TELEMETRY_CALLER_NOT_ENROLLED');
      CHECK(req.method === 'POST' && req.path === '/v1/object-commands' && req.body?.objectType === 'NetworkTelemetry' &&
        req.body?.action === 'EXECUTE' && ROLES[role].has(req.body?.record?.operation), 'TELEMETRY_SERVICE_SCOPE_DENIED');
      CHECK(['x-aios-user-id', 'x-aios-user-email', 'x-aios-principal-id'].every(name => header(req, name) === undefined) &&
        (header(req, 'x-aios-tenant-id') === undefined || header(req, 'x-aios-tenant-id') === 'JAVC'), 'TELEMETRY_SERVICE_CONTEXT_INVALID');
      contexts.set(req, Object.freeze({role, email: claims.email, subject: claims.sub,
        actorId: `OIDC:${claims.email}:${claims.sub}`}));
      return next();
    } catch (error) {
      return res.status(403).json({ok: false, errorCode: error instanceof TelemetryOwnerError ? error.code : 'TELEMETRY_CALLER_TOKEN_INVALID'});
    }
  }
  return {gate, contextFor: req => contexts.get(req)};
}

export function createServingUniFiTelemetryCommand({db, boundary, collectorSourceCommit, previousCollectorSourceCommit = null, sourcePins,
  writeEvidence, payloadHash, timestamp, clock = () => new Date()}) {
  CHECK(boundary && typeof boundary.contextFor === 'function' && typeof writeEvidence === 'function' &&
    typeof payloadHash === 'function' && typeof timestamp === 'function', 'EXISTING_OWNER_DEPENDENCIES_REQUIRED');
  const contexts = new WeakSet();
  const owner = createUniFiTelemetryOwner({db, collectorSourceCommit, previousCollectorSourceCommit, sourcePins, clock,
    authorize: async (context, scope) => ({allowed: contexts.has(context) && ROLES[context.role]?.has(scope.operation), role: context.role})});
  return async function servingTelemetryCommand(req) {
    const actor = boundary.contextFor(req), command = req.body;
    CHECK(actor && ['collector', 'release'].includes(actor.role), 'TELEMETRY_SERVICE_ACTOR_REQUIRED');
    CHECK(command && Object.keys(command).length === 5 && ['action', 'objectType', 'record', 'correlationId', 'reason'].every(k => Object.hasOwn(command, k)) &&
      command.action === 'EXECUTE' && command.objectType === 'NetworkTelemetry' && CORRELATION.test(command.correlationId) &&
      typeof command.reason === 'string' && command.reason.trim().length > 0 && command.reason.length <= 512,
      'TELEMETRY_COMMAND_INVALID');
    CHECK(command.record && Object.entries(TELEMETRY_SCOPE).every(([key, value]) => command.record[key] === value) &&
      ROLES[actor.role].has(command.record.operation), 'TELEMETRY_SERVICE_SCOPE_DENIED');
    contexts.add(actor);
    const principal = {tenantId: 'JAVC', userId: actor.subject, email: actor.email, principalId: actor.actorId};
    const hash = payloadHash(command), id = createHash('sha256').update(`JAVC:NetworkTelemetry:${actor.subject}:${command.correlationId}`).digest('hex');
    const idempotencyRef = db.doc(`${IDEMPOTENCY}/${id}`), target = command.record.runId ?? TELEMETRY_SCOPE.collectorId;
    const evidence = await db.runTransaction(async tx => {
      const prior = await tx.get(idempotencyRef);
      if (prior.exists) {
        const value = prior.data();
        CHECK(value.payloadHash === hash && value.telemetryActorId === actor.actorId, 'TELEMETRY_CORRELATION_CONFLICT');
        return {actionRequestId: value.actionRequestId, actionResultId: value.actionResultId};
      }
      const actionRequestId = `AR-AIOS-${randomUUID().toUpperCase()}`, actionResultId = `RESULT-${actionRequestId}`, when = timestamp();
      writeEvidence(tx, principal, command, target, actionRequestId, actionResultId, when, hash, idempotencyRef);
      tx.set(idempotencyRef, {telemetryActorId: actor.actorId}, {merge: true});
      tx.set(db.doc(`${ACTION_REQUESTS}/${actionRequestId}`), {status: 'RUNNING', completedAt: null, actorType: 'service'}, {merge: true});
      tx.set(db.doc(`${ACTION_RESULTS}/${actionResultId}`), {status: 'RUNNING', verified: false,
        operation: command.record.operation, telemetryPayloadSha256: hash}, {merge: true});
      return {actionRequestId, actionResultId};
    }, {maxAttempts: 3});
    try {
      const result = await owner(command.record, actor), resultSha256 = digest(result);
      await db.runTransaction(async tx => {
        const prior = await tx.get(idempotencyRef);
        CHECK(prior.exists && prior.data().payloadHash === hash && prior.data().telemetryActorId === actor.actorId, 'TELEMETRY_EVIDENCE_BINDING_CHANGED');
        const when = timestamp();
        tx.set(db.doc(`${ACTION_REQUESTS}/${evidence.actionRequestId}`), {status: 'COMPLETED', completedAt: when}, {merge: true});
        tx.set(db.doc(`${ACTION_RESULTS}/${evidence.actionResultId}`), {status: 'COMPLETED', verified: true, verifiedAt: when,
          telemetryResultSha256: resultSha256, telemetryResult: result}, {merge: true});
      }, {maxAttempts: 3});
      const readback = await db.doc(`${ACTION_RESULTS}/${evidence.actionResultId}`).get(), record = readback.exists ? readback.data() : null;
      CHECK(record?.verified === true && record.telemetryPayloadSha256 === hash && record.telemetryResultSha256 === resultSha256,
        'TELEMETRY_EVIDENCE_NOT_VERIFIED');
      return {ok: true, result, ...evidence, verified: true};
    } catch (error) {
      // Fixed codes only. Persistence state remains in its authoritative run;
      // the collector must verify/replay it rather than repeat a network fetch.
      try {
        await db.runTransaction(async tx => {
          const prior = await tx.get(idempotencyRef);
          CHECK(prior.exists && prior.data().payloadHash === hash && prior.data().telemetryActorId === actor.actorId, 'TELEMETRY_EVIDENCE_BINDING_CHANGED');
          const when = timestamp();
          tx.set(db.doc(`${ACTION_REQUESTS}/${evidence.actionRequestId}`), {status: 'FAILED', completedAt: when}, {merge: true});
          tx.set(db.doc(`${ACTION_RESULTS}/${evidence.actionResultId}`), {status: 'FAILED', verified: false, completedAt: when, failureCode: safeCode(error)}, {merge: true});
        }, {maxAttempts: 3});
      } catch { /* No false claim that the failed acknowledgement was saved. */ }
      throw new TelemetryOwnerError(safeCode(error));
    } finally { contexts.delete(actor); }
  };
}

