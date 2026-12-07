import { digest } from '../protocol/canonical.js';
import {
  fields, identifier, integer, text, lookup, requireCondition, clone,
} from '../protocol/validation.js';
import { coveringWithdrawals, coveredIntervals, fullyCovered, trustedIntervals } from './scope.js';
import { releaseContiguous } from '../receiving/release.js';

const MAX_RANGE_SPAN = 10_000_000;

// A filing is identified by its subject and authorization basis, so an honest retry
// of the same filing lands on the same identity and reports as a duplicate.
function withdrawalIdentity(device, from, to, basis) {
  return 'wd-' + digest({ device, from, to, basis }).slice(0, 20);
}

function sameFiling(withdrawal, input) {
  return withdrawal.device === input.device && withdrawal.from === input.from
    && withdrawal.to === input.to && withdrawal.basis === input.basis;
}

export class Withdrawals {
  constructor(state, registry) {
    this.state = state;
    this.registry = registry;
  }

  find(id) {
    return lookup(this.state.withdrawals, identifier(id, 'withdrawal'), 'withdrawal');
  }

  get(id) {
    return clone(this.find(id));
  }

  list(query = {}) {
    if (query.device !== undefined) {
      identifier(query.device, 'device');
    }
    const after = query.after ?? 0;
    const limit = query.limit ?? 100;
    integer(after, 'after');
    integer(limit, 'limit', 1, 1000);
    return Object.values(this.state.withdrawals)
      .filter((withdrawal) => withdrawal.sequence > after
        && (query.device === undefined || withdrawal.device === query.device))
      .sort((a, b) => a.sequence - b.sequence)
      .slice(0, limit)
      .map(clone);
  }

  withdraw(input, now) {
    fields(input, ['device', 'from', 'to', 'basis', 'reason'], ['id']);
    const device = lookup(this.state.devices, identifier(input.device, 'device'), 'device');
    integer(input.from, 'from', 1);
    integer(input.to, 'to', input.from, Number.MAX_SAFE_INTEGER);
    text(input.basis, 'basis', 512);
    text(input.reason, 'reason', 512);
    requireCondition(input.to - input.from + 1 <= MAX_RANGE_SPAN, 'INVALID_INPUT',
      'withdrawal range exceeds the maximum span');

    const suppliedId = input.id === undefined ? null : identifier(input.id, 'withdrawal');
    const existing = Object.values(this.state.withdrawals).find((withdrawal) => sameFiling(withdrawal, input));
    if (existing) {
      requireCondition(suppliedId === null || suppliedId === existing.id, 'CONFLICT',
        'withdrawal already exists with a different identity');
      return this.report(existing, true, []);
    }
    const id = suppliedId ?? withdrawalIdentity(input.device, input.from, input.to, input.basis);
    requireCondition(!Object.hasOwn(this.state.withdrawals, id), 'CONFLICT',
      'withdrawal identity is already used by a different filing');

    const overlaps = Object.values(this.state.withdrawals)
      .filter((withdrawal) => withdrawal.device === input.device
        && withdrawal.from <= input.to && withdrawal.to >= input.from)
      .map((withdrawal) => withdrawal.id)
      .sort();

    const stream = this.state.streams[device.id];
    const affected = [];
    if (stream) {
      const records = Object.values(stream.records)
        .filter((record) => record.sequence >= input.from && record.sequence <= input.to)
        .sort((a, b) => a.sequence - b.sequence);
      for (const record of records) {
        const previouslyWithdrawn = record.trust.status === 'withdrawn';
        if (!previouslyWithdrawn) {
          record.trust = { status: 'withdrawn', withdrawalIds: [id], since: now };
        } else if (!record.trust.withdrawalIds.includes(id)) {
          record.trust.withdrawalIds.push(id);
          record.trust.withdrawalIds.sort();
        }
        affected.push({
          recordId: record.id,
          sequence: record.sequence,
          site: record.site,
          keyId: record.keyId,
          status: record.status,
          digest: record.digest,
          evidence: clone(record.evidence),
          receivedAt: record.receivedAt,
          releaseIndex: record.releaseIndex,
          previouslyWithdrawn,
        });
      }
    }

    const withdrawal = {
      id,
      sequence: this.state.nextWithdrawal++,
      device: device.id,
      site: device.site,
      from: input.from,
      to: input.to,
      basis: input.basis,
      reason: input.reason,
      createdAt: now,
      keyId: device.keyId,
      keyFingerprint: device.keyFingerprint,
      deviceRevokedAt: device.revokedAt,
      overlaps,
      affected,
      manifest: digest(affected),
      newlyWithdrawn: affected.filter((item) => !item.previouslyWithdrawn).length,
      cancelledLeases: [],
      revisionIds: [],
    };
    this.state.withdrawals[id] = withdrawal;

    withdrawal.cancelledLeases = this.cancelLeases(withdrawal, now);
    // Withdrawn slots that were never received can never become trusted input. Let
    // the stream watermark pass over them so unaffected batches are not blocked.
    if (stream) {
      releaseContiguous(this.state, stream, now);
    }
    const revisions = this.createRevisions(withdrawal, now);
    return this.report(withdrawal, false, revisions);
  }

  // Cancel every unacknowledged lease that actually contains a newly untrusted record.
  // The subscription cursor does not move, so remaining trusted records stay leasable.
  cancelLeases(withdrawal, now) {
    const cancelled = [];
    const affectedIds = new Set(withdrawal.affected
      .filter((item) => !item.previouslyWithdrawn)
      .map((item) => item.recordId));
    if (!affectedIds.size) {
      return cancelled;
    }
    for (const subscription of Object.values(this.state.subscriptions)) {
      const lease = subscription.activeLease === null
        ? null : this.state.leases[subscription.activeLease];
      if (lease && lease.status === 'active' && lease.items.some((item) => affectedIds.has(item.recordId))) {
        lease.status = 'cancelled';
        lease.finishedAt = now;
        lease.reason = 'TRUST_WITHDRAWN';
        subscription.activeLease = null;
        cancelled.push(lease.id);
      }
    }
    return cancelled.sort();
  }

  // A revision is addressed only to subscriptions that actually acknowledged a lease
  // containing a newly untrusted record. Subscriptions that never received the data
  // are not asked to retract anything, and a record is never reported twice.
  createRevisions(withdrawal, now) {
    const affectedIds = new Set(withdrawal.affected
      .filter((item) => !item.previouslyWithdrawn)
      .map((item) => item.recordId));
    if (!affectedIds.size) {
      return [];
    }
    const created = [];
    for (const subscription of Object.values(this.state.subscriptions).sort((a, b) => a.id.localeCompare(b.id))) {
      const delivered = [];
      const leases = [];
      for (const receipt of subscription.receipts) {
        const lease = this.state.leases[receipt.leaseId];
        const records = lease.items.filter((item) => affectedIds.has(item.recordId));
        if (!records.length) {
          continue;
        }
        leases.push({
          leaseId: lease.id,
          acknowledgedAt: receipt.acknowledgedAt,
          cursor: receipt.cursor,
          previousCursor: receipt.previousCursor,
          manifest: lease.manifest,
          records: records.map((item) => ({
            recordId: item.recordId,
            device: item.device,
            sequence: item.sequence,
            site: item.site,
            digest: item.digest,
            releaseIndex: item.releaseIndex,
          })),
        });
        for (const item of records) {
          delivered.push({
            recordId: item.recordId,
            device: item.device,
            sequence: item.sequence,
            site: item.site,
            digest: item.digest,
            releaseIndex: item.releaseIndex,
            leaseId: lease.id,
          });
        }
      }
      if (!delivered.length) {
        continue;
      }
      delivered.sort((a, b) => a.releaseIndex - b.releaseIndex || a.recordId - b.recordId);
      leases.sort((a, b) => a.acknowledgedAt - b.acknowledgedAt || a.leaseId.localeCompare(b.leaseId));
      const revision = {
        id: 'revision-' + this.state.nextRevision,
        sequence: this.state.nextRevision++,
        subscription: subscription.id,
        withdrawalIds: [withdrawal.id],
        items: delivered,
        manifest: digest(delivered),
        leases,
        status: 'pending',
        createdAt: now,
        acknowledgedAt: null,
        receipt: null,
      };
      this.state.revisions[revision.id] = revision;
      withdrawal.revisionIds.push(revision.id);
      created.push(clone(revision));
    }
    return created;
  }

  report(withdrawal, duplicate, revisions) {
    return {
      withdrawal: clone(withdrawal),
      duplicate,
      affectedRecords: withdrawal.affected.length,
      // A duplicate filing had no new effect: nothing untrusted was newly withdrawn.
      newlyWithdrawn: duplicate ? 0 : withdrawal.newlyWithdrawn,
      cancelledLeases: duplicate ? [] : clone(withdrawal.cancelledLeases),
      revisions: revisions.length ? revisions
        : withdrawal.revisionIds.map((id) => clone(this.state.revisions[id])),
    };
  }

  buildReceipt(revision) {
    return {
      subscription: revision.subscription,
      revisionId: revision.id,
      withdrawalIds: revision.withdrawalIds,
      leases: revision.leases.map((lease) => lease.leaseId),
      records: revision.items.length,
      manifest: revision.manifest,
      acknowledgedAt: revision.acknowledgedAt,
    };
  }

  revision(id) {
    return this.materialize(lookup(this.state.revisions, identifier(id, 'revision'), 'revision'));
  }

  revisionsFor(subscriptionId) {
    const sub = identifier(subscriptionId, 'subscription');
    lookup(this.state.subscriptions, sub, 'subscription');
    return Object.values(this.state.revisions)
      .filter((revision) => revision.subscription === sub)
      .sort((a, b) => a.sequence - b.sequence)
      .map((revision) => this.materialize(revision));
  }

  materialize(revision) {
    const result = clone(revision);
    result.withdrawals = revision.withdrawalIds.map((id) => clone(this.state.withdrawals[id]));
    return result;
  }

  acknowledge(input, now) {
    fields(input, ['id', 'revisionId', 'manifest']);
    const subscription = lookup(this.state.subscriptions, identifier(input.id, 'subscription'), 'subscription');
    const revision = lookup(this.state.revisions, identifier(input.revisionId, 'revisionId'), 'revision');
    requireCondition(revision.subscription === subscription.id, 'FORBIDDEN',
      'revision belongs to another subscription');
    requireCondition(input.manifest === revision.manifest, 'CONFLICT', 'manifest does not match the revision');
    if (revision.status === 'acknowledged') {
      return clone(revision.receipt);
    }
    revision.status = 'acknowledged';
    revision.acknowledgedAt = now;
    revision.receipt = this.buildReceipt(revision);
    return clone(revision.receipt);
  }

  progress(subscriptionId) {
    const sub = identifier(subscriptionId, 'subscription');
    lookup(this.state.subscriptions, sub, 'subscription');
    const revisions = Object.values(this.state.revisions)
      .filter((revision) => revision.subscription === sub)
      .sort((a, b) => a.sequence - b.sequence);
    const records = new Set();
    for (const revision of revisions) {
      for (const item of revision.items) {
        records.add(item.recordId);
      }
    }
    return {
      subscription: sub,
      revisions: revisions.map((revision) => ({
        id: revision.id,
        status: revision.status,
        withdrawalIds: revision.withdrawalIds,
        records: revision.items.length,
        createdAt: revision.createdAt,
        acknowledgedAt: revision.acknowledgedAt,
        leases: revision.leases.map((lease) => lease.leaseId),
      })),
      affectedRecords: records.size,
      pendingRevisions: revisions.filter((revision) => revision.status === 'pending').length,
      acknowledgedRevisions: revisions.filter((revision) => revision.status === 'acknowledged').length,
    };
  }

  // Current trusted input scope for a device, plus a per-sequence classification of
  // every received record so a caller cannot mistake withdrawn originals for input.
  trust(deviceId, from, to) {
    const device = lookup(this.state.devices, identifier(deviceId, 'device'), 'device');
    const low = from === undefined ? 1 : integer(from, 'from', 1);
    const high = to === undefined ? Number.MAX_SAFE_INTEGER : integer(to, 'to', low);
    const stream = this.state.streams[device.id];
    const records = stream ? Object.values(stream.records)
      .filter((record) => record.sequence >= low && record.sequence <= high)
      .sort((a, b) => a.sequence - b.sequence)
      .map((record) => ({
        recordId: record.id,
        sequence: record.sequence,
        status: record.status,
        digest: record.digest,
        validInput: record.trust.status === 'trusted',
        trust: clone(record.trust),
        withdrawalIds: clone(record.trust.withdrawalIds),
        receivedAt: record.receivedAt,
        keyId: record.keyId,
        evidence: clone(record.evidence),
      })) : [];
    return {
      device: device.id,
      site: device.site,
      keyId: device.keyId,
      deviceRevokedAt: device.revokedAt,
      from: low,
      to: high,
      withdrawnRanges: coveredIntervals(this.state, device.id, low, high)
        .map(([start, end]) => ({ from: start, to: end })),
      trustedRanges: trustedIntervals(this.state, device.id, low, high)
        .map(([start, end]) => ({ from: start, to: end })),
      records,
      trustSummaries: records.map((record) => ({
        recordId: record.recordId,
        sequence: record.sequence,
        validInput: record.validInput,
        withdrawalIds: record.withdrawalIds,
      })),
    };
  }

  fullyWithdrawn(device, from, to) {
    return fullyCovered(this.state, device, from, to);
  }
}
