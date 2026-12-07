import test from 'node:test';
import assert from 'node:assert/strict';
import { environment, addSite, addDevice, envelope, subscribe, lease, ack, NOW } from './support.js';

function withdraw(ledger, overrides = {}) {
  return ledger.withdrawTrust({
    device: 'sensor',
    from: 1,
    to: 2,
    basis: 'key-authorization-lapsed',
    reason: 'Authorization evidence could not be substantiated',
    ...overrides,
  });
}

test('withdrawal retains original evidence and marks the range as non-input', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  const original = envelope(device, 1);
  const accepted = ledger.ingest(original);
  assert.equal(accepted.validInput, true);
  const second = envelope(device, 2);
  ledger.ingest(second);

  const result = withdraw(ledger);
  assert.deepEqual(result.cancelledLeases, []);
  assert.equal(result.affectedRecords, 2);
  assert.equal(result.withdrawal.device, 'sensor');
  assert.equal(result.withdrawal.from, 1);
  assert.equal(result.withdrawal.to, 2);
  assert.equal(result.withdrawal.basis, 'key-authorization-lapsed');
  assert.equal(result.withdrawal.reason, 'Authorization evidence could not be substantiated');
  assert.equal(result.withdrawal.deviceRevokedAt, null);

  const record = reopen().record('sensor', 1);
  assert.deepEqual(record.envelope, original);
  assert.equal(record.trust.status, 'withdrawn');
  assert.equal(record.digest, accepted.recordId && record.digest);
  assert.equal(record.evidence.keyFingerprint, result.withdrawal.keyFingerprint);
  assert.equal(record.status, 'released');
  assert.equal(record.releaseIndex, 1);

  const scope = reopen().trustScope('sensor', 1, 2);
  assert.deepEqual(scope.withdrawnRanges, [{ from: 1, to: 2 }]);
  assert.deepEqual(scope.trustedRanges, []);
  assert.deepEqual(scope.trustSummaries.map((item) => item.validInput), [false, false]);

  // The original signed batch retried now reports the retained record, not fresh trust.
  const replay = reopen().ingest(original);
  assert.equal(replay.outcome, 'duplicate');
  assert.equal(replay.validInput, false);
  assert.equal(replay.status, 'released');

  const status = reopen().status();
  assert.equal(status.trust.withdrawals.length, 1);
  assert.equal(status.trust.withdrawnRecords, 2);
  assert.equal(ledger.withdrawal(result.withdrawal.id).affected.length, 2);
});

test('withdrawal does not extend beyond its device and sequence range', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  addSite(ledger, 'west');
  const east = addDevice(ledger, 'east', 'east-sensor');
  const west = addDevice(ledger, 'west', 'west-sensor');
  for (const sequence of [1, 2, 3, 4]) {
    ledger.ingest(envelope(east, sequence));
  }
  ledger.ingest(envelope(west, 1));
  withdraw(ledger, { device: 'east-sensor', from: 2, to: 3 });
  assert.equal(ledger.trustScope('east-sensor', 1, 4).trustSummaries
    .map((item) => item.validInput).join(','), 'true,false,false,true');
  assert.equal(ledger.trustScope('west-sensor').trustSummaries[0].validInput, true);
  assert.equal(ledger.record('east-sensor', 1).trust.status, 'trusted');
  assert.equal(ledger.record('east-sensor', 4).trust.status, 'trusted');
});

test('a retried withdrawn original never regains trusted eligibility even when accepted before', (t) => {
  const { ledger, advance } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  const before = envelope(device, 1);
  ledger.ingest(before);
  withdraw(ledger, { from: 1, to: 1 });
  advance(1);
  const rejected = ledger.ingest(envelope(device, 1, {
    capturedAt: NOW + 2,
    readings: [{ time: NOW + 2, metric: 'temperature', unit: 'celsius', value: 51 }],
  }));
  assert.equal(rejected.reason, 'TRUST_WHELD_RAW');
  assert.equal(rejected.quarantined, true);
  assert.equal(ledger.attempts({ outcome: 'rejected' }).at(-1).reason, 'TRUST_WHELD_RAW');
  assert.equal(ledger.quarantine(rejected.id).envelope.body.sequence, 1);
  assert.equal(ledger.record('sensor', 1).trust.status, 'withdrawn');
  assert.equal(ledger.progress('sensor').through, 1);
  const retry = ledger.ingest(before);
  assert.equal(retry.outcome, 'duplicate');
  assert.equal(retry.validInput, false);
});

test('overlapping and duplicate filings report explainable, idempotent outcomes', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  for (const sequence of [1, 2, 3, 4, 5]) {
    ledger.ingest(envelope(device, sequence));
  }
  const first = withdraw(ledger, { from: 1, to: 3 });
  assert.equal(first.newlyWithdrawn, 3);
  assert.deepEqual(first.withdrawal.overlaps, []);
  const duplicate = withdraw(ledger, { from: 1, to: 3 });
  assert.equal(duplicate.duplicate, true);
  assert.equal(duplicate.withdrawal.id, first.withdrawal.id);
  assert.equal(duplicate.newlyWithdrawn, 0);

  const second = withdraw(ledger, { from: 2, to: 4, basis: 'second-basis' });
  assert.deepEqual(second.withdrawal.overlaps, [first.withdrawal.id]);
  assert.equal(second.affectedRecords, 3);
  assert.equal(second.newlyWithdrawn, 1);
  assert.deepEqual(second.withdrawal.affected.map((item) => [item.sequence, item.previouslyWithdrawn]),
    [[2, true], [3, true], [4, false]]);
  assert.ok(second.withdrawal.affected.every((item) => item.evidence && item.digest));

  assert.deepEqual(ledger.record('sensor', 2).trust.withdrawalIds.sort(),
    [first.withdrawal.id, second.withdrawal.id].sort());
  assert.deepEqual(ledger.record('sensor', 3).trust.withdrawalIds.length, 2);
  assert.equal(ledger.record('sensor', 5).trust.status, 'trusted');
  assert.equal(ledger.withdrawals().length, 2);

  const redundant = withdraw(ledger, { from: 1, to: 3, basis: 'other-basis' });
  assert.equal(redundant.duplicate, false);
  assert.equal(redundant.newlyWithdrawn, 0);
  assert.deepEqual(redundant.withdrawal.overlaps.sort(), [first.withdrawal.id, second.withdrawal.id].sort());
  assert.deepEqual(redundant.revisions, []);
  assert.throws(() => withdraw(ledger, { from: 1, to: 3, basis: 'other-basis', id: first.withdrawal.id }),
    { code: 'CONFLICT' });
  const named = withdraw(ledger, { from: 4, to: 5, basis: 'third-basis', id: 'incident-42' });
  assert.equal(named.withdrawal.id, 'incident-42');
  assert.equal(named.newlyWithdrawn, 1);
  assert.throws(() => withdraw(ledger, { from: 4, to: 5, basis: 'third-basis', id: 'other-id' }),
    { code: 'CONFLICT' });
});

test('withdrawn records cannot enter a new lease while trusted neighbors still can', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  addSite(ledger, 'west');
  const east = addDevice(ledger, 'east', 'east-sensor');
  const west = addDevice(ledger, 'west', 'west-sensor');
  subscribe(ledger, 'client', ['east']);
  subscribe(ledger, 'both', ['east', 'west']);
  for (const sequence of [1, 2, 3]) {
    ledger.ingest(envelope(east, sequence));
  }
  ledger.ingest(envelope(west, 1));
  withdraw(ledger, { device: 'east-sensor', from: 2, to: 2 });
  const eastDelivery = lease(ledger, 'client');
  assert.deepEqual(eastDelivery.items.map((item) => item.sequence), [1, 3]);
  assert.deepEqual(eastDelivery.payload.map((item) => item.envelope.body.sequence), [1, 3]);
  const bothDelivery = lease(ledger, 'both');
  assert.deepEqual(bothDelivery.items.map((item) => [item.site, item.sequence]),
    [['east', 1], ['east', 3], ['west', 1]]);
  assert.equal(ack(ledger, 'client', eastDelivery).cursor, 3);
  assert.equal(ledger.backlog('client').total, 0);
});

test('an unacknowledged lease containing withdrawn data is invalidated with the cursor intact', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  ledger.ingest(envelope(device, 1));
  ledger.ingest(envelope(device, 2));
  const contaminated = lease(ledger, 'client');
  const result = withdraw(ledger, { from: 1, to: 2 });
  assert.deepEqual(result.cancelledLeases, [contaminated.id]);
  const restarted = reopen();
  assert.equal(restarted.history('client')[0].reason, 'TRUST_WITHDRAWN');
  assert.throws(() => ack(restarted, 'client', contaminated), { code: 'CONFLICT' });
  assert.equal(restarted.subscription('client').cursor, 0);
  assert.equal(lease(restarted, 'client').status, 'empty');
  assert.equal(restarted.backlog('client').total, 0);

  // A lease of only unaffected data survives the withdrawal untouched.
  ledger.ingest(envelope(device, 3));
  const safe = lease(ledger, 'client', 1);
  assert.deepEqual(safe.items.map((item) => item.sequence), [3]);
  const narrowed = withdraw(ledger, { from: 1, to: 2, basis: 'confirm-basis' });
  assert.deepEqual(narrowed.cancelledLeases, []);
  assert.equal(reopen().history('client').at(-1).status, 'active');
  assert.equal(ack(ledger, 'client', safe).received, 1);
});

test('subscribers that already acknowledged affected data receive a targeted revision', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'confirmed', ['east']);
  subscribe(ledger, 'pending', ['east']);
  subscribe(ledger, 'never', ['east']);
  ledger.ingest(envelope(device, 1));
  const first = lease(ledger, 'confirmed');
  const receipt = ack(ledger, 'confirmed', first);
  ledger.ingest(envelope(device, 2));
  const second = lease(ledger, 'confirmed');
  const secondReceipt = ack(ledger, 'confirmed', second);
  const inFlight = lease(ledger, 'pending');
  ledger.ingest(envelope(device, 2));

  const result = withdraw(ledger, { from: 1, to: 2 });
  assert.deepEqual(result.cancelledLeases, [inFlight.id]);
  assert.deepEqual(result.revisions.map((revision) => revision.subscription), ['confirmed']);

  const revision = reopen().revision(result.revisions[0].id);
  assert.equal(revision.subscription, 'confirmed');
  assert.equal(revision.status, 'pending');
  assert.deepEqual(revision.withdrawalIds, [result.withdrawal.id]);
  assert.equal(revision.leases.length, 2);
  assert.deepEqual(revision.leases.map((lease) => lease.leaseId).sort(),
    [first.id, second.id].sort());
  assert.deepEqual(revision.leases.map((lease) => lease.cursor).sort((a, b) => a - b),
    [receipt.cursor, secondReceipt.cursor].sort((a, b) => a - b));
  assert.deepEqual(revision.items.map((item) => [item.sequence, item.leaseId]),
    [[1, first.id], [2, second.id]]);
  assert.ok(revision.items.every((item) => item.recordId && item.digest));
  assert.equal(revision.manifest, result.revisions[0].manifest);

  assert.deepEqual(reopen().revisions('never'), []);
  assert.deepEqual(reopen().revisions('pending'), []);
  assert.equal(reopen().revisionProgress('confirmed').pendingRevisions, 1);
  assert.equal(reopen().revisionProgress('pending').affectedRecords, 0);
});

test('an unacknowledged revision does not block continued trusted telemetry or receipt history', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  ledger.ingest(envelope(device, 1));
  const old = lease(ledger, 'client', 1);
  const oldReceipt = ack(ledger, 'client', old);
  withdraw(ledger, { from: 1, to: 1 });
  const revision = ledger.revisions('client')[0];
  assert.equal(revision.status, 'pending');

  for (const sequence of [2, 3]) {
    ledger.ingest(envelope(device, sequence));
  }
  const next = lease(reopen(), 'client', 10, 1000);
  assert.deepEqual(next.items.map((item) => item.sequence), [2, 3]);
  const nextReceipt = ack(reopen(), 'client', next);
  assert.equal(nextReceipt.previousCursor, oldReceipt.cursor);
  assert.equal(reopen().revisionProgress('client').pendingRevisions, 1);
  assert.equal(reopen().backlog('client').total, 0);
  assert.deepEqual(reopen().subscription('client').receipts.length, 2);
});

test('revision acknowledgement is idempotent and persists a receipt pointing at the old lease', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  subscribe(ledger, 'other', ['east']);
  ledger.ingest(envelope(device, 1));
  const delivery = lease(ledger, 'client');
  const receipt = ack(ledger, 'client', delivery);
  withdraw(ledger, { from: 1, to: 1 });
  const revision = ledger.revisions('client')[0];
  assert.equal(revision.leases[0].leaseId, delivery.id);
  assert.equal(revision.leases[0].cursor, receipt.cursor);

  const first = ledger.acknowledgeRevision({
    id: 'client', revisionId: revision.id, manifest: revision.manifest,
  });
  assert.equal(first.revisionId, revision.id);
  assert.deepEqual(first.leases, [delivery.id]);
  assert.equal(first.records, 1);
  assert.equal(first.acknowledgedAt, NOW);
  assert.deepEqual(reopen().revision(revision.id).receipt, first);
  assert.equal(reopen().revision(revision.id).status, 'acknowledged');
  assert.deepEqual(reopen().acknowledgeRevision({
    id: 'client', revisionId: revision.id, manifest: revision.manifest,
  }), first);

  assert.throws(() => ledger.acknowledgeRevision({
    id: 'client', revisionId: revision.id, manifest: 'wrong',
  }), { code: 'CONFLICT' });
  assert.throws(() => ledger.acknowledgeRevision({
    id: 'other', revisionId: revision.id, manifest: revision.manifest,
  }), { code: 'FORBIDDEN' });
  assert.deepEqual(ledger.revisions('other'), []);
  assert.equal(ledger.revisionProgress('client').acknowledgedRevisions, 1);
});

test('later overlapping withdrawal extends a revision without duplicating a delivered record', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  for (const sequence of [1, 2, 3]) {
    ledger.ingest(envelope(device, sequence));
  }
  const delivery = lease(ledger, 'client');
  ack(ledger, 'client', delivery);
  const first = withdraw(ledger, { from: 1, to: 1 });
  const firstRevision = ledger.revisions('client')[0];
  ledger.acknowledgeRevision({ id: 'client', revisionId: firstRevision.id, manifest: firstRevision.manifest });
  assert.equal(ledger.revisionProgress('client').acknowledgedRevisions, 1);

  const second = withdraw(ledger, { from: 1, to: 3, basis: 'second-basis' });
  assert.equal(second.affectedRecords, 3);
  assert.equal(second.newlyWithdrawn, 2);
  const revisions = ledger.revisions('client');
  assert.equal(revisions.length, 2);
  assert.equal(revisions[1].status, 'pending');
  assert.deepEqual(revisions[1].withdrawalIds, [second.withdrawal.id]);
  assert.deepEqual(revisions[1].items.map((item) => item.sequence), [2, 3]);
  const acknowledged = ledger.acknowledgeRevision({
    id: 'client', revisionId: revisions[1].id, manifest: revisions[1].manifest,
  });
  assert.equal(acknowledged.records, 2);
  assert.equal(ledger.revisionProgress('client').acknowledgedRevisions, 2);
});

test('withdrawal of a never-delivered range creates no revision and demands no retraction', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'reader', ['east']);
  subscribe(ledger, 'other', ['east']);
  ledger.ingest(envelope(device, 1));
  const delivery = lease(ledger, 'reader');
  ack(ledger, 'reader', delivery);
  const result = withdraw(ledger, { from: 2, to: 4 });
  assert.equal(result.affectedRecords, 0);
  assert.deepEqual(result.revisions, []);
  assert.deepEqual(ledger.revisions('reader'), []);
  assert.deepEqual(ledger.revisions('other'), []);
  assert.equal(ledger.trustScope('sensor', 2, 4).withdrawnRanges.length, 1);
  assert.equal(ledger.ingest(envelope(device, 2)).reason, 'TRUST_WHELD_RAW');
});

test('invalid filings are rejected without mutating state or audit history', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  addDevice(ledger, 'east', 'sensor');
  const audit = ledger.audit().length;
  const attempts = ledger.attempts().length;
  assert.throws(() => withdraw(ledger, { from: 0 }), { code: 'INVALID_INPUT' });
  assert.throws(() => withdraw(ledger, { from: 3, to: 1 }), { code: 'INVALID_INPUT' });
  assert.throws(() => withdraw(ledger, { device: 'missing' }), { code: 'NOT_FOUND' });
  assert.throws(() => withdraw(ledger, { basis: '' }), { code: 'INVALID_INPUT' });
  assert.throws(() => withdraw(ledger, { extra: true }), { code: 'INVALID_INPUT' });
  assert.equal(ledger.audit().length, audit);
  assert.equal(ledger.attempts().length, attempts);
  assert.deepEqual(ledger.withdrawals(), []);
});

test('a pending record withdrawn before release never becomes deliverable when the gap closes', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  assert.equal(ledger.ingest(envelope(device, 2)).status, 'pending');
  withdraw(ledger, { from: 1, to: 2 });
  assert.equal(ledger.record('sensor', 2).trust.status, 'withdrawn');
  // Withdrawal seals the never-received slot 1 and settles withdrawn record 2 into
  // the release order, where it remains non-deliverable.
  assert.equal(ledger.record('sensor', 2).status, 'released');
  assert.equal(ledger.progress('sensor').through, 2);
  // The withdrawn gap slot cannot be repaired by new raw input.
  assert.equal(ledger.ingest(envelope(device, 1)).reason, 'TRUST_WHELD_RAW');
  // A later trusted batch continues normally after the sealed gap.
  const later = ledger.ingest(envelope(device, 3));
  assert.equal(later.outcome, 'accepted');
  assert.equal(ledger.record('sensor', 2).trust.status, 'withdrawn');
  assert.deepEqual(lease(ledger, 'client').items.map((item) => item.sequence), [3]);
  assert.equal(ledger.progress('sensor').through, 3);
  assert.equal(ledger.backlog('client').total, 1);
  assert.equal(ledger.trustScope('sensor', 1, 3).trustSummaries
    .map((item) => item.validInput).join(','), 'false,true');
  assert.deepEqual(ledger.attempts({ outcome: 'rejected' }).at(-1).reason, 'TRUST_WHELD_RAW');
});

test('an unknown sequence range window is reported without inventing records', (t) => {
  const { ledger } = environment(t);
  addSite(ledger, 'east');
  addDevice(ledger, 'east', 'sensor');
  withdraw(ledger, { from: 10, to: 20 });
  const scope = ledger.trustScope('sensor', 10, 20);
  assert.deepEqual(scope.records, []);
  assert.deepEqual(scope.withdrawnRanges, [{ from: 10, to: 20 }]);
  assert.deepEqual(scope.trustedRanges, []);
  assert.equal(ledger.trustScope('sensor', 1, 9).trustedRanges.length, 1);
});
