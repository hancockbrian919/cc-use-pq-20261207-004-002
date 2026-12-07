import { digest } from '../protocol/canonical.js';
import { requireCondition } from '../protocol/validation.js';
import { trustedIntervals } from '../trust/scope.js';

export function initialState() {
  return {
    version: 1,
    sites: {},
    devices: {},
    streams: {},
    released: [],
    attempts: [],
    quarantine: {},
    subscriptions: {},
    leases: {},
    withdrawals: {},
    revisions: {},
    nextAttempt: 1,
    nextRecord: 1,
    nextRelease: 1,
    nextWithdrawal: 1,
    nextRevision: 1,
    audit: [],
  };
}

function integrity(condition, message) {
  requireCondition(condition, 'INTEGRITY_FAILURE', message);
}

function textLike(value, max = 256) {
  return typeof value === 'string' && value.length > 0 && value.length <= max
    && value === value.trim() && !/[\u0000-\u001f\u007f]/u.test(value);
}

function isRecordIdentifier(value) {
  return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/u.test(value);
}

// Older snapshots predate withdrawal tracking; default the missing collections and
// record trust markers so a valid legacy snapshot remains readable.
function normalizeState(state) {
  state.withdrawals ??= {};
  state.revisions ??= {};
  if (!Number.isSafeInteger(state.nextWithdrawal)) {
    state.nextWithdrawal = Object.values(state.withdrawals)
      .reduce((max, withdrawal) => Math.max(max, withdrawal.sequence ?? 0), 0) + 1;
  }
  if (!Number.isSafeInteger(state.nextRevision)) {
    state.nextRevision = Object.values(state.revisions)
      .reduce((max, revision) => Math.max(max, revision.sequence ?? 0), 0) + 1;
  }
  for (const stream of Object.values(state.streams ?? {})) {
    for (const record of Object.values(stream.records ?? {})) {
      record.trust ??= { status: 'trusted', withdrawalIds: [], since: null };
    }
  }
}

export function auditEvent(state, { action, input, result, now }) {
  const previous = state.audit.at(-1);
  integrity(!previous || now >= previous.time, 'transaction time precedes previous transaction');
  const event = {
    sequence: state.audit.length + 1,
    time: now,
    action,
    requestDigest: digest(input),
    resultDigest: digest(result),
    previous: previous?.hash ?? null,
  };
  event.hash = digest(event);
  state.audit.push(event);
  return event;
}

function verifyAudit(state) {
  let previous = null;
  let time = 0;
  for (const [index, entry] of state.audit.entries()) {
    const { hash, ...body } = entry;
    integrity(entry.sequence === index + 1, 'audit sequence mismatch');
    integrity(entry.previous === previous && digest(body) === hash, 'audit chain mismatch');
    integrity(entry.time >= time, 'audit time is not monotonic');
    previous = hash;
    time = entry.time;
  }
}

function verifyTrust(state) {
  for (const [id, site] of Object.entries(state.sites)) {
    integrity(site.id === id && Number.isSafeInteger(site.revision), 'site identity mismatch');
  }
  for (const [id, device] of Object.entries(state.devices)) {
    integrity(device.id === id && Object.hasOwn(state.sites, device.site), 'device identity mismatch');
    integrity(device.keyFingerprint === digest(device.publicKey), 'device key fingerprint mismatch');
  }
}

function verifyRecordTrust(state, record) {
  const trust = record.trust;
  integrity(trust && ['trusted', 'withdrawn'].includes(trust.status), 'record trust status is invalid');
  integrity(Array.isArray(trust.withdrawalIds), 'record trust references are invalid');
  integrity(new Set(trust.withdrawalIds).size === trust.withdrawalIds.length, 'record trust repeats a withdrawal');
  integrity((trust.status === 'withdrawn') === (trust.withdrawalIds.length > 0),
    'record trust references are inconsistent');
  for (const id of trust.withdrawalIds) {
    const withdrawal = state.withdrawals[id];
    integrity(withdrawal && withdrawal.device === record.device
      && record.sequence >= withdrawal.from && record.sequence <= withdrawal.to,
    'record trust references an unrelated withdrawal');
  }
  if (trust.status === 'trusted') {
    integrity(trust.since === null, 'trusted record carries a withdrawal time');
    return;
  }
  integrity(Number.isSafeInteger(trust.since), 'withdrawn record lacks a withdrawal time');
  const earliest = Math.min(...trust.withdrawalIds.map((id) => state.withdrawals[id].createdAt));
  integrity(trust.since >= earliest, 'record withdrawal time precedes the withdrawal record');
}

function verifyInbox(state) {
  const ids = new Set();
  const indexes = new Set();
  let highestRecord = 0;
  for (const [id, stream] of Object.entries(state.streams)) {
    integrity(stream.device === id && Object.hasOwn(state.devices, id), 'invalid stream device');
    integrity(Number.isSafeInteger(stream.through) && stream.through >= 0, 'stream invalid watermark');
    const records = Object.values(stream.records).sort((a, b) => a.sequence - b.sequence);
    let releasedThrough = 0;
    let pending = 0;
    let previousCapture = null;
    let lastReleaseCapture = null;
    for (const record of records) {
      integrity(record.id > 0 && !ids.has(record.id), 'duplicate record identity');
      ids.add(record.id);
      highestRecord = Math.max(highestRecord, record.id);
      integrity(record.device === id && record.site === state.devices[id].site, 'record ownership mismatch');
      integrity(stream.records[record.sequence] === record, 'record sequence mismatch');
      integrity(record.digest === digest(record.envelope), 'record digest mismatch');
      integrity(previousCapture === null || previousCapture <= record.capturedAt, 'capture order mismatch');
      previousCapture = record.capturedAt;
      verifyRecordTrust(state, record);
      if (record.status === 'released') {
        // Released records are contiguous except across sealed withdrawn gaps, which
        // the watermark may pass over without a stored record.
        integrity(record.sequence <= stream.through, 'released record above watermark');
        integrity(record.sequence > releasedThrough, 'released stream is not contiguous');
        const reference = state.released[record.releaseIndex - 1];
        integrity(reference && reference.device === id && reference.sequence === record.sequence, 'release reference mismatch');
        integrity(!indexes.has(record.releaseIndex), 'duplicate release index');
        indexes.add(record.releaseIndex);
        releasedThrough = record.sequence;
        lastReleaseCapture = record.capturedAt;
      } else {
        pending++;
        integrity(record.status === 'pending' && record.releaseIndex === null && record.releasedAt === null,
          'invalid pending record');
        integrity(record.sequence > stream.through + 1, 'contiguous record unexpectedly pending');
      }
    }
    integrity(pending === stream.pending, 'stream count mismatch');
    integrity(releasedThrough <= stream.through, 'release count exceeds watermark');
    // A sequence gap below the watermark may only exist where a withdrawal covers it;
    // it is a sealed slot that can never become trusted input.
    for (let sequence = 1; sequence <= stream.through; sequence++) {
      if (stream.records[sequence] === undefined) {
        integrity(!trustedIntervals(state, id, sequence, sequence).length,
          'unwithdrawn sequence gap was passed by the watermark');
      }
    }
    integrity(stream.lastCapturedAt === lastReleaseCapture, 'stream last capture mismatch');
  }
  integrity(highestRecord + 1 === state.nextRecord && ids.size === highestRecord, 'record counter mismatch');
  integrity(indexes.size === state.released.length && state.nextRelease === state.released.length + 1,
    'release counter mismatch');

  let attemptId = 1;
  for (const attempt of state.attempts) {
    integrity(attempt.id === attemptId++, 'attempt sequence mismatch');
    if (attempt.recordId !== undefined) {
      const record = state.streams[attempt.summary.device]?.records[attempt.summary.sequence];
      integrity(record?.id === attempt.recordId && record.digest === attempt.summary.digest, 'attempt record mismatch');
    }
    if (attempt.quarantined) {
      const item = state.quarantine[attempt.id];
      integrity(item && item.attemptId === attempt.id && digest(item.envelope) === attempt.summary.digest,
        'quarantine reference mismatch');
    }
  }
  integrity(attemptId === state.nextAttempt, 'attempt counter mismatch');
  for (const key of Object.keys(state.quarantine)) {
    const attempt = state.attempts[Number(key) - 1];
    integrity(attempt?.quarantined, 'orphaned quarantine record');
  }
}

function verifyWithdrawals(state) {
  let expected = 1;
  // Sequence order is authoritative; object insertion order can differ for ids that
  // look like array indexes, so sort before comparing.
  const withdrawalList = Object.values(state.withdrawals).sort((a, b) => a.sequence - b.sequence);
  for (const withdrawal of withdrawalList) {
    const id = withdrawal.id;
    integrity(isRecordIdentifier(id) && withdrawal.id === id, 'withdrawal identity mismatch');
    integrity(withdrawal.sequence === expected++, 'withdrawal sequence mismatch');
    const device = state.devices[withdrawal.device];
    integrity(device && withdrawal.site === device.site, 'withdrawal device mismatch');
    integrity(Number.isSafeInteger(withdrawal.from) && withdrawal.from >= 1
      && Number.isSafeInteger(withdrawal.to) && withdrawal.to >= withdrawal.from, 'withdrawal range is invalid');
    integrity(textLike(withdrawal.basis) && textLike(withdrawal.reason), 'withdrawal justification is invalid');
    integrity(Number.isSafeInteger(withdrawal.createdAt), 'withdrawal time is invalid');
    integrity(Array.isArray(withdrawal.overlaps), 'withdrawal overlap list is invalid');
    for (const overlapId of withdrawal.overlaps) {
      const overlap = state.withdrawals[overlapId];
      integrity(overlap && overlap.id !== id && overlap.device === withdrawal.device
        && overlap.from <= withdrawal.to && overlap.to >= withdrawal.from, 'withdrawal overlap is invalid');
    }
    integrity(Array.isArray(withdrawal.affected) && withdrawal.manifest === digest(withdrawal.affected),
      'withdrawal affected manifest mismatch');
    const affectedIds = new Set();
    for (const item of withdrawal.affected) {
      const record = state.streams[withdrawal.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && !affectedIds.has(record.id), 'withdrawal affected record mismatch');
      affectedIds.add(record.id);
      integrity(item.sequence >= withdrawal.from && item.sequence <= withdrawal.to, 'withdrawal affected outside range');
      integrity(record.digest === item.digest && record.site === item.site && record.keyId === item.keyId,
        'withdrawal affected evidence mismatch');
      integrity(digest(record.evidence) === digest(item.evidence), 'withdrawal affected policy evidence mismatch');
      // The affected snapshot records the status at filing time. A record may be
      // released later, but it can never move back to pending.
      integrity(item.status === record.status
        || (item.status === 'pending' && record.status === 'released'),
      'withdrawal affected status mismatch');
      integrity(record.trust.withdrawalIds.includes(id), 'withdrawal affected record is not marked untrusted');
    }
    integrity(Number.isSafeInteger(withdrawal.newlyWithdrawn)
      && withdrawal.newlyWithdrawn === withdrawal.affected.filter((item) => item.previouslyWithdrawn === false).length,
    'withdrawal new record count mismatch');
    integrity(Array.isArray(withdrawal.revisionIds), 'withdrawal revision references are invalid');
    for (const revisionId of withdrawal.revisionIds) {
      const revision = state.revisions[revisionId];
      integrity(revision && revision.withdrawalIds.includes(id), 'withdrawal revision reference mismatch');
    }
  }
  for (const stream of Object.values(state.streams)) {
    for (const record of Object.values(stream.records)) {
      let covering = 0;
      for (const withdrawal of withdrawalList) {
        if (withdrawal.device === record.device && record.sequence >= withdrawal.from
            && record.sequence <= withdrawal.to) {
          covering++;
          integrity(record.trust.withdrawalIds.includes(withdrawal.id),
            'record inside a withdrawal range is still trusted');
        }
      }
      integrity(record.trust.withdrawalIds.length === covering, 'record trust and withdrawal ranges disagree');
    }
  }
  integrity(state.nextWithdrawal === expected, 'withdrawal counter mismatch');
}

function verifyRevisions(state) {
  let expected = 1;
  const notified = new Map();
  const revisionList = Object.values(state.revisions).sort((a, b) => a.sequence - b.sequence);
  for (const revision of revisionList) {
    const id = revision.id;
    integrity(isRecordIdentifier(id) && revision.id === id && revision.sequence === expected++,
      'revision identity mismatch');
    const subscription = state.subscriptions[revision.subscription];
    integrity(subscription, 'revision subscription mismatch');
    integrity(Array.isArray(revision.withdrawalIds) && revision.withdrawalIds.length > 0
      && new Set(revision.withdrawalIds).size === revision.withdrawalIds.length, 'revision withdrawal list is invalid');
    for (const withdrawalId of revision.withdrawalIds) {
      const withdrawal = state.withdrawals[withdrawalId];
      integrity(withdrawal && withdrawal.revisionIds.includes(id), 'revision withdrawal reference mismatch');
    }
    integrity(Array.isArray(revision.items) && revision.items.length > 0, 'revision has no affected records');
    integrity(revision.manifest === digest(revision.items), 'revision manifest mismatch');
    integrity(Array.isArray(revision.leases) && revision.leases.length > 0, 'revision has no original lease');
    const referenceIds = new Set();
    for (const lease of revision.leases) {
      const stored = state.leases[lease.leaseId];
      const receipt = subscription.receipts.find((item) => item.leaseId === lease.leaseId);
      integrity(stored && stored.subscription === subscription.id && stored.status === 'acknowledged' && receipt,
        'revision original lease mismatch');
      integrity(receipt.acknowledgedAt === lease.acknowledgedAt && receipt.cursor === lease.cursor,
        'revision original receipt mismatch');
      integrity(Array.isArray(lease.records) && lease.records.length > 0, 'revision lease lacks affected records');
      for (const item of lease.records) {
        const record = state.streams[item.device]?.records[item.sequence];
        integrity(record && record.id === item.recordId && record.digest === item.digest
          && record.trust.status === 'withdrawn', 'revision lease reference does not match an untrusted record');
        integrity(!referenceIds.has(item.recordId), 'revision repeats an affected record');
        referenceIds.add(item.recordId);
      }
    }
    const itemIds = new Set();
    for (const item of revision.items) {
      const record = state.streams[item.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && record.digest === item.digest
        && record.site === item.site && record.releaseIndex === item.releaseIndex
        && record.status === 'released', 'revision item does not match a released record');
      integrity(record.trust.status === 'withdrawn'
        && revision.withdrawalIds.some((withdrawalId) => record.trust.withdrawalIds.includes(withdrawalId)),
      'revision item is not covered by its withdrawal');
      integrity(revision.leases.some((lease) => lease.leaseId === item.leaseId
        && lease.records.some((reference) => reference.recordId === item.recordId)),
      'revision item lacks an original lease reference');
      integrity(!itemIds.has(item.recordId), 'revision repeats an affected record');
      itemIds.add(item.recordId);
      const key = revision.subscription + '\u0000' + item.recordId;
      integrity(!notified.has(key), 'subscription was notified twice about the same record');
      notified.set(key, revision.id);
    }
    integrity(['pending', 'acknowledged'].includes(revision.status), 'revision status is invalid');
    integrity(Number.isSafeInteger(revision.createdAt), 'revision time is invalid');
    if (revision.status === 'acknowledged') {
      integrity(Number.isSafeInteger(revision.acknowledgedAt) && revision.receipt, 'revision acknowledgement is invalid');
      const expectedReceipt = {
        subscription: revision.subscription,
        revisionId: revision.id,
        withdrawalIds: revision.withdrawalIds,
        leases: revision.leases.map((lease) => lease.leaseId),
        records: revision.items.length,
        manifest: revision.manifest,
        acknowledgedAt: revision.acknowledgedAt,
      };
      integrity(digest(revision.receipt) === digest(expectedReceipt), 'revision receipt mismatch');
    } else {
      integrity(revision.acknowledgedAt === null && revision.receipt === null, 'pending revision carries a receipt');
    }
  }
  integrity(state.nextRevision === expected, 'revision counter mismatch');
}

function verifyDelivery(state) {
  for (const [key, subscription] of Object.entries(state.subscriptions)) {
    integrity(subscription.id === key && subscription.sites.every((id) => Object.hasOwn(state.sites, id)),
      'subscription identity mismatch');
    let cursor = 0;
    for (const receipt of subscription.receipts) {
      const lease = state.leases[receipt.leaseId];
      integrity(lease?.status === 'acknowledged' && lease.subscription === subscription.id
        && digest(lease.receipt) === digest(receipt), 'receipt lease mismatch');
      integrity(receipt.previousCursor === cursor && receipt.cursor > cursor, 'receipt cursor mismatch');
      cursor = receipt.cursor;
    }
    integrity(subscription.cursor === cursor && cursor <= state.released.length, 'subscription cursor mismatch');
    if (subscription.activeLease !== null) {
      const lease = state.leases[subscription.activeLease];
      integrity(subscription.active && lease?.subscription === key && lease.status === 'active'
        && lease.from === cursor && lease.revision === subscription.revision, 'active lease mismatch');
    }
  }
  for (const [key, lease] of Object.entries(state.leases)) {
    const subscription = state.subscriptions[lease.subscription];
    integrity(lease.id === key && subscription, 'lease identity mismatch');
    integrity(lease.through > lease.from && lease.items.length > 0 && lease.manifest === digest(lease.items),
      'lease manifest mismatch');
    let previous = lease.from;
    for (const item of lease.items) {
      const record = state.streams[item.device]?.records[item.sequence];
      integrity(record && record.id === item.recordId && record.site === item.site
        && record.digest === item.digest && record.releaseIndex === item.releaseIndex
        && record.status === 'released', 'lease record mismatch');
      // Only an active lease must still consist of trusted input; acknowledged and
      // cancelled leases retain what they described at the time.
      integrity(lease.status !== 'active' || record.trust.status === 'trusted',
        'active lease contains untrusted telemetry');
      integrity(item.releaseIndex > previous, 'lease order mismatch');
      previous = item.releaseIndex;
    }
    integrity(previous === lease.through, 'lease boundary mismatch');
    if (lease.status === 'active') {
      integrity(subscription.activeLease === key, 'active lease is unreferenced');
    } else if (lease.status === 'acknowledged') {
      integrity(subscription.receipts.some((receipt) => receipt.leaseId === key), 'acknowledged lease missing receipt');
    } else {
      integrity(lease.status === 'cancelled', 'unknown lease status');
    }
  }
  verifyRevisions(state);
}

export function verifyState(state) {
  integrity(state && state.version === 1, 'unsupported state format');
  normalizeState(state);
  verifyTrust(state);
  verifyInbox(state);
  verifyWithdrawals(state);
  verifyDelivery(state);
  verifyAudit(state);
  return state;
}
