import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import assert from 'node:assert/strict';
import { TelemetryLedger } from './service.js';
import { PROTOCOL } from './protocol/envelope.js';
import { jsonBytes } from './protocol/canonical.js';

function sample(device, site, sequence, capturedAt, privateKey, value = 70 + sequence) {
  const body = {
    protocol: PROTOCOL,
    device,
    site,
    keyId: 'factory-key',
    sequence,
    capturedAt,
    readings: [{
      time: capturedAt,
      metric: 'surface-temperature',
      unit: 'celsius',
      value,
    }],
  };
  return { body, signature: sign(null, jsonBytes(body), privateKey).toString('base64') };
}

function configure(ledger, now, site, device) {
  const keys = generateKeyPairSync('ed25519');
  ledger.registerSite({
    id: site,
    label: site,
    rules: {
      maxAgeMs: 60_000,
      maxFutureMs: 1000,
      maxGap: 10,
      maxPending: 10,
      metrics: [{ metric: 'surface-temperature', unit: 'celsius', minimum: -10, maximum: 150 }],
    },
  });
  ledger.registerDevice({
    id: device,
    site,
    keyId: 'factory-key',
    publicKey: keys.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    validFrom: now - 120_000,
    validUntil: now + 120_000,
  });
  return keys.privateKey;
}

function demonstrate(path) {
  let now = 1_800_000_000_000;
  const ledger = new TelemetryLedger(path, { clock: () => now });
  const east = configure(ledger, now, 'east', 'east-sensor');
  const west = configure(ledger, now, 'west', 'west-sensor');
  ledger.registerSubscription({ id: 'forecast', label: 'Forecast service', sites: ['east', 'west'] });
  ledger.registerSubscription({ id: 'guardian', label: 'Safety monitor', sites: ['east'] });
  ledger.registerSubscription({ id: 'archive', label: 'Archive replay', sites: ['east'] });

  // Receive east batches 1-3 and one west batch. Deliver east 1-2 to `forecast`; `guardian`
  // confirms only batch 1 and `archive` has not taken a lease yet.
  const originals = {};
  for (const sequence of [1, 2, 3]) {
    originals[sequence] = sample('east-sensor', 'east', sequence, now - 3000 + sequence, east);
    ledger.ingest(originals[sequence]);
  }
  ledger.ingest(sample('west-sensor', 'west', 1, now - 2000, west));
  const forecastLease = ledger.lease({ id: 'forecast', maximum: 2, ttlMs: 5000 });
  ledger.ack({ id: 'forecast', leaseId: forecastLease.id, manifest: forecastLease.manifest });
  const guardianLease = ledger.lease({ id: 'guardian', maximum: 1, ttlMs: 5000 });
  ledger.ack({ id: 'guardian', leaseId: guardianLease.id, manifest: guardianLease.manifest });

  // A fourth east batch arrives but `guardian` has not yet acknowledged it: an
  // unconfirmed lease that will be invalidated by the trust withdrawal.
  const guardianPending = ledger.lease({ id: 'guardian', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(guardianPending.items.map((item) => item.sequence), [2, 3]);

  // `archive` takes a lease over the same affected batches; it will be cancelled too
  // and shows that nobody is asked to retract data they never received.
  const archivePending = ledger.lease({ id: 'archive', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(archivePending.items.map((item) => item.sequence), [1, 2, 3]);

  const withdrawn = ledger.withdrawTrust({
    device: 'east-sensor',
    from: 1,
    to: 2,
    basis: 'key-authorization-lapsed',
    reason: 'Key usage authorization no longer has substantiated evidence',
  });
  assert.equal(withdrawn.affectedRecords, 2);
  assert.equal(withdrawn.newlyWithdrawn, 2);
  assert.deepEqual(withdrawn.cancelledLeases.sort(), [guardianPending.id, archivePending.id].sort());
  assert.deepEqual(withdrawn.revisions.map((revision) => revision.subscription), ['forecast', 'guardian']);

  // East batch 3 was outside the withdrawn range, so both subscriptions can still
  // take the trusted remainder after the cancellation, and `archive` starts fresh.
  now += 10;
  // `forecast` acknowledges the trusted remainder even though its revision is still
  // unconfirmed; the revision backlog never turns into a delivery stoppage.
  const forecastRemainder = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(forecastRemainder.items.map((item) => [item.site, item.sequence]),
    [['east', 3], ['west', 1]]);
  ledger.ack({ id: 'forecast', leaseId: forecastRemainder.id, manifest: forecastRemainder.manifest });
  const guardianRemainder = ledger.lease({ id: 'guardian', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(guardianRemainder.items.map((item) => item.sequence), [3]);
  const archiveDelivery = ledger.lease({ id: 'archive', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(archiveDelivery.items.map((item) => item.sequence), [3]);
  assert.deepEqual(ledger.revisions('archive'), []);

  // A new batch arrives while `forecast` still has an unacknowledged revision: it is
  // delivered normally and is not blocked behind the revision backlog.
  ledger.ingest(sample('east-sensor', 'east', 4, now - 1000, east));
  const forecastNext = ledger.lease({ id: 'forecast', maximum: 10, ttlMs: 5000 });
  assert.deepEqual(forecastNext.items.map((item) => [item.site, item.sequence]),
    [['east', 4]]);

  // Progress differs: forecast acknowledges its revision, guardian has not.
  const forecastRevision = ledger.revisions('forecast')[0];
  ledger.acknowledgeRevision({
    id: 'forecast', revisionId: forecastRevision.id, manifest: forecastRevision.manifest,
  });
  assert.equal(ledger.revisionProgress('forecast').acknowledgedRevisions, 1);
  assert.equal(ledger.revisionProgress('guardian').pendingRevisions, 1);
  assert.equal(ledger.revisionProgress('archive').affectedRecords, 0);
  assert.equal(ledger.revisions('guardian')[0].status, 'pending');

  // Retrying the withdrawn original reports the retained record as non-input.
  const replay = ledger.ingest(originals[1]);
  assert.equal(replay.outcome, 'duplicate');
  assert.equal(replay.validInput, false);
  // A brand-new signed batch inside a withdrawn range cannot become input either,
  // even though its capture time sits between the retained neighbors.
  const smuggled = ledger.ingest(sample('east-sensor', 'east', 2, now - 3000 + 2, east, 99));
  assert.equal(smuggled.reason, 'TRUST_WHELD_RAW');

  // Restart and reconcile facts, current trust scope and per-subscription progress.
  const restarted = new TelemetryLedger(path, { clock: () => now });
  const audit = restarted.withdrawal(withdrawn.withdrawal.id);
  assert.equal(audit.basis, 'key-authorization-lapsed');
  assert.equal(audit.affected[0].digest, restarted.record('east-sensor', 1).digest);
  assert.equal(restarted.record('east-sensor', 1).trust.status, 'withdrawn');
  assert.equal(restarted.record('east-sensor', 3).trust.status, 'trusted');
  const scope = restarted.trustScope('east-sensor', 1, 4);
  assert.deepEqual(scope.withdrawnRanges, [{ from: 1, to: 2 }]);
  assert.deepEqual(scope.trustedRanges, [{ from: 3, to: 4 }]);
  assert.deepEqual(scope.trustSummaries.map((item) => item.validInput),
    [false, false, true, true]);
  assert.deepEqual(restarted.subscriptions().map((subscription) => ({
    id: subscription.id,
    cursor: subscription.cursor,
    pendingRevisions: restarted.revisionProgress(subscription.id).pendingRevisions,
    acknowledgedRevisions: restarted.revisionProgress(subscription.id).acknowledgedRevisions,
  })), [
    { id: 'archive', cursor: 0, pendingRevisions: 0, acknowledgedRevisions: 0 },
    { id: 'forecast', cursor: 4, pendingRevisions: 0, acknowledgedRevisions: 1 },
    { id: 'guardian', cursor: 1, pendingRevisions: 1, acknowledgedRevisions: 0 },
  ]);
  assert.equal(restarted.ingest(sample('east-sensor', 'east', 5, now, east)).status, 'released');

  return {
    delivered: {
      forecast: forecastLease.items.map(({ site, sequence }) => ({ site, sequence })),
      guardian: guardianLease.items.map(({ site, sequence }) => ({ site, sequence })),
      guardianCancelled: guardianPending.id,
    },
    withdrawal: {
      id: withdrawn.withdrawal.id,
      device: withdrawn.withdrawal.device,
      from: withdrawn.withdrawal.from,
      to: withdrawn.withdrawal.to,
      basis: withdrawn.withdrawal.basis,
      affectedRecords: withdrawn.affectedRecords,
      cancelledLeases: withdrawn.cancelledLeases,
      revisions: withdrawn.revisions.map((revision) => ({
        id: revision.id,
        subscription: revision.subscription,
        records: revision.items.length,
        leases: revision.leases.map((lease) => lease.leaseId),
      })),
    },
    afterRestart: {
      trustScope: scope,
      revisionProgress: restarted.subscriptions().map((subscription) => ({
        subscription: subscription.id,
        cursor: subscription.cursor,
        revisions: restarted.revisionProgress(subscription.id),
      })),
      retained: {
        sequence1: restarted.record('east-sensor', 1).status,
        sequence1Input: scope.trustSummaries[0].validInput,
        sequence3Input: scope.trustSummaries[2].validInput,
      },
    },
    status: restarted.status(),
  };
}

const directory = mkdtempSync(join(tmpdir(), 'telemetry-trust-demo-'));
try {
  const result = demonstrate(join(directory, 'ledger.json'));
  console.log(JSON.stringify(result, null, 2));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
