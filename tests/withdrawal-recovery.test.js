import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { digest } from '../src/protocol/canonical.js';
import { PROTOCOL } from '../src/protocol/envelope.js';
import { jsonBytes } from '../src/protocol/canonical.js';
import { environment, addSite, addDevice, envelope, subscribe, lease, ack } from './support.js';

function withdraw(ledger, overrides = {}) {
  return ledger.withdrawTrust({
    device: 'sensor', from: 1, to: 2, basis: 'authorization-lapsed', reason: 'Basis revoked', ...overrides,
  });
}

test('withdrawal facts, trust scope and revision progress survive a restart', (t) => {
  const { ledger, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'confirmed', ['east']);
  subscribe(ledger, 'behind', ['east']);
  for (const sequence of [1, 2]) {
    ledger.ingest(envelope(device, sequence));
  }
  const first = lease(ledger, 'confirmed');
  ack(ledger, 'confirmed', first);
  ledger.ingest(envelope(device, 3));
  const second = lease(ledger, 'confirmed');
  const secondReceipt = ack(ledger, 'confirmed', second);
  const inFlight = lease(ledger, 'behind');
  const result = withdraw(ledger, { from: 1, to: 2 });

  const restarted = reopen();
  assert.deepEqual(restarted.withdrawal(result.withdrawal.id), ledger.withdrawal(result.withdrawal.id));
  assert.deepEqual(restarted.withdrawals(), ledger.withdrawals());
  const revision = restarted.revisions('confirmed')[0];
  assert.equal(revision.manifest, result.revisions[0].manifest);
  assert.equal(revision.leases[0].leaseId, first.id);
  const receipt = restarted.acknowledgeRevision({
    id: 'confirmed', revisionId: revision.id, manifest: revision.manifest,
  });
  assert.equal(receipt.receipts === undefined, true);
  assert.ok(secondReceipt.cursor > 0);
  assert.equal(result.cancelledLeases.length, 1);
  assert.equal(inFlight.id, result.cancelledLeases[0]);

  const after = reopen();
  assert.equal(after.revisionProgress('confirmed').acknowledgedRevisions, 1);
  assert.equal(after.revisionProgress('behind').affectedRecords, 0);
  assert.deepEqual(after.trustScope('sensor', 1, 3).trustSummaries
    .map((item) => item.validInput), [false, false, true]);
  assert.deepEqual(after.trustScope('sensor', 1, 3).withdrawnRanges, [{ from: 1, to: 2 }]);
  assert.deepEqual(after.trustScope('sensor', 1, 3).trustedRanges, [{ from: 3, to: 3 }]);
  assert.equal(after.status().trust.pendingRevisions, 0);
  assert.equal(after.status().trust.revisions, 1);
  assert.equal(after.record('sensor', 1).trust.status, 'withdrawn');
  assert.equal(after.audit().at(-1).action, 'acknowledge-revision');
});

test('tampered trust markers or orphaned withdrawal references fail closed', (t) => {
  const { ledger, path, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  withdraw(ledger, { from: 1, to: 1 });
  const original = JSON.parse(readFileSync(path, 'utf8'));
  const tampered = structuredClone(original);
  tampered.state.streams.sensor.records['1'].trust = { status: 'trusted', withdrawalIds: [], since: null };
  tampered.checksum = digest(tampered.state);
  writeFileSync(path, JSON.stringify(tampered));
  assert.throws(() => reopen().trustScope('sensor'), { code: 'INTEGRITY_FAILURE' });

  const orphan = structuredClone(original);
  orphan.state.withdrawals = {};
  orphan.checksum = digest(orphan.state);
  writeFileSync(path, JSON.stringify(orphan));
  assert.throws(() => reopen().withdrawals(), { code: 'INTEGRITY_FAILURE' });

  const unknown = structuredClone(original);
  unknown.state.withdrawals[Object.keys(unknown.state.withdrawals)[0]].device = 'west';
  unknown.checksum = digest(unknown.state);
  writeFileSync(path, JSON.stringify(unknown));
  assert.throws(() => reopen().withdrawals(), { code: 'INTEGRITY_FAILURE' });
});

test('a revision receipt that no longer matches its lease fails closed', (t) => {
  const { ledger, path, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  subscribe(ledger, 'client', ['east']);
  ledger.ingest(envelope(device, 1));
  const delivery = lease(ledger, 'client');
  ack(ledger, 'client', delivery);
  withdraw(ledger, { from: 1, to: 1 });
  const revision = ledger.revisions('client')[0];
  ledger.acknowledgeRevision({ id: 'client', revisionId: revision.id, manifest: revision.manifest });
  const wrapper = JSON.parse(readFileSync(path, 'utf8'));
  wrapper.state.revisions[revision.id].leases[0].leaseId = 'not-a-lease';
  wrapper.checksum = digest(wrapper.state);
  writeFileSync(path, JSON.stringify(wrapper));
  assert.throws(() => reopen().revisions('client'), { code: 'INTEGRITY_FAILURE' });
});

test('a legacy snapshot without trust tracking still loads and reports trusted input', (t) => {
  const { ledger, path, reopen } = environment(t);
  addSite(ledger, 'east');
  const device = addDevice(ledger, 'east', 'sensor');
  ledger.ingest(envelope(device, 1));
  const wrapper = JSON.parse(readFileSync(path, 'utf8'));
  for (const record of Object.values(wrapper.state.streams.sensor.records)) {
    delete record.trust;
  }
  delete wrapper.state.withdrawals;
  delete wrapper.state.revisions;
  delete wrapper.state.nextWithdrawal;
  delete wrapper.state.nextRevision;
  wrapper.checksum = digest(wrapper.state);
  writeFileSync(path, JSON.stringify(wrapper));
  const restarted = reopen();
  assert.equal(restarted.trustScope('sensor').trustSummaries[0].validInput, true);
  assert.deepEqual(restarted.withdrawals(), []);
});

function cli(path, command, ...args) {
  const result = spawnSync(process.execPath, ['src/cli.js', '--state', path, command, ...args], {
    encoding: 'utf8',
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function cliJson(path, command, input) {
  const result = spawnSync(process.execPath, ['src/cli.js', '--state', path, command, '-'], {
    input: JSON.stringify(input), encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  return { status: result.status, output: JSON.parse(result.stdout) };
}

// End-to-end through the local CLI with the real clock and real signed samples.
test('local entry point can withdraw, deliver and file revision progress end to end', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'telemetry-cli-withdrawal-'));
  const path = join(directory, 'ledger.json');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const now = Date.now();
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

  cliJson(path, 'register-site', {
    id: 'east', label: 'East',
    rules: {
      maxAgeMs: 30_000, maxFutureMs: 1000, maxGap: 5, maxPending: 3,
      metrics: [{ metric: 'temperature', unit: 'celsius', minimum: -30, maximum: 100 }],
    },
  });
  cliJson(path, 'register-device', {
    id: 'sensor', site: 'east', keyId: 'key-1', publicKey,
    validFrom: now - 60_000, validUntil: now + 60_000,
  });
  cliJson(path, 'register-subscription', { id: 'confirmed', label: 'Confirmed', sites: ['east'] });
  cliJson(path, 'register-subscription', { id: 'reader', label: 'Reader', sites: ['east'] });

  const signed = (sequence) => {
    const capturedAt = now - 2000 + sequence;
    const body = {
      protocol: PROTOCOL, device: 'sensor', site: 'east', keyId: 'key-1', sequence, capturedAt,
      readings: [{ time: capturedAt, metric: 'temperature', unit: 'celsius', value: 50 }],
    };
    return { body, signature: sign(null, jsonBytes(body), pair.privateKey).toString('base64') };
  };
  cliJson(path, 'ingest', signed(1));
  const firstLease = cliJson(path, 'lease', { id: 'confirmed', maximum: 10, ttlMs: 5000 }).output;
  cliJson(path, 'ack', { id: 'confirmed', leaseId: firstLease.id, manifest: firstLease.manifest });
  cliJson(path, 'ingest', signed(2));
  cliJson(path, 'lease', { id: 'reader', maximum: 10, ttlMs: 5000 });

  const filed = cliJson(path, 'withdraw-trust', {
    device: 'sensor', from: 1, to: 2, basis: 'authorization-lapsed', reason: 'Basis revoked',
  }).output;
  assert.equal(filed.affectedRecords, 2);
  assert.deepEqual(filed.cancelledLeases.length, 1);
  assert.equal(filed.revisions.length, 1);
  assert.equal(filed.revisions[0].subscription, 'confirmed');

  const scope = JSON.parse(cli(path, 'trust-scope', 'sensor', '1', '2').stdout);
  assert.deepEqual(scope.trustSummaries.map((item) => item.validInput), [false, false]);
  const progress = JSON.parse(cli(path, 'revision-progress', 'confirmed').stdout);
  assert.equal(progress.pendingRevisions, 1);
  assert.equal(JSON.parse(cli(path, 'revision-progress', 'reader').stdout).affectedRecords, 0);

  const acknowledged = cliJson(path, 'acknowledge-revision', {
    id: 'confirmed', revisionId: filed.revisions[0].id, manifest: filed.revisions[0].manifest,
  }).output;
  assert.equal(acknowledged.records, 1);
  assert.deepEqual(acknowledged.leases, [firstLease.id]);
  assert.equal(JSON.parse(cli(path, 'revision-progress', 'confirmed').stdout).acknowledgedRevisions, 1);

  // Unaffected batch 3 is still deliverable after the withdrawal.
  cliJson(path, 'ingest', signed(3));
  const rest = cliJson(path, 'lease', { id: 'confirmed', maximum: 10, ttlMs: 5000 }).output;
  assert.deepEqual(rest.items.map((item) => item.sequence), [3]);

  const bad = spawnSync(process.execPath, ['src/cli.js', '--state', path, 'withdraw-trust', '-'], {
    input: JSON.stringify({ device: 'sensor', from: 3, to: 1, basis: 'x', reason: 'y' }), encoding: 'utf8',
  });
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stderr).code, 'INVALID_INPUT');
});
