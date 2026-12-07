import { Store } from './storage/store.js';
import { TrustRegistry } from './trust/registry.js';
import { Withdrawals } from './trust/withdrawals.js';
import { Inbox } from './receiving/inbox.js';
import { Subscriptions } from './distribution/subscriptions.js';
import { fields, instant, integer, identifier, requireCondition, clone } from './protocol/validation.js';

function responsibilities(state) {
  const registry = new TrustRegistry(state);
  const inbox = new Inbox(state, registry);
  const subscriptions = new Subscriptions(state, registry, inbox);
  const trust = new Withdrawals(state, registry);
  return { registry, inbox, subscriptions, trust, state };
}

export class TelemetryLedger {
  constructor(path, { clock = Date.now } = {}) {
    this.store = new Store(path);
    this.clock = clock;
  }

  change(action, input, operation) {
    const now = instant(this.clock);
    return this.store.transaction(action, input, now, (state) => operation(responsibilities(state), now), this.clock);
  }

  query(operation) {
    return operation(responsibilities(this.store.read()));
  }

  registerSite(input) {
    return this.change('register-site', input, ({ registry }, now) => registry.registerSite(input, now));
  }

  updateSite(input) {
    return this.change('update-site', input, ({ registry }, now) => registry.updateSite(input, now));
  }

  registerDevice(input) {
    return this.change('register-device', input, ({ registry }, now) => registry.registerDevice(input, now));
  }

  revokeDevice(input) {
    return this.change('revoke-device', input, ({ registry }, now) => ({
      device: registry.revokeDevice(input, now),
    }));
  }

  disableSite(input) {
    return this.change('disable-site', input, ({ registry, subscriptions }, now) => {
      const site = registry.disableSite(input, now);
      const affectedSubscriptions = subscriptions.onSiteDisabled(site.id, now);
      return { site, affectedSubscriptions };
    });
  }

  ingest(envelope) {
    return this.change('ingest', envelope, ({ inbox }, now) => inbox.ingest(envelope, now));
  }

  ingestBatch(envelopes) {
    requireCondition(Array.isArray(envelopes) && envelopes.length > 0 && envelopes.length <= 100,
      'INVALID_INPUT', 'batch must have between 1 and 100 envelopes');
    return this.change('ingest-batch', envelopes, ({ inbox }, now) => ({
      decisions: envelopes.map((envelope) => inbox.ingest(envelope, now)),
    }));
  }

  registerSubscription(input) {
    return this.change('register-subscription', input, ({ subscriptions }, now) => subscriptions.register(input, now));
  }

  changeScope(input) {
    return this.change('change-scope', input, ({ subscriptions }, now) => subscriptions.changeScope(input, now));
  }

  deactivateSubscription(input) {
    return this.change('deactivate-subscription', input, ({ subscriptions }, now) => subscriptions.deactivate(input, now));
  }

  lease(input) {
    return this.change('lease', input, ({ subscriptions }, now) => subscriptions.lease(input, now));
  }

  ack(input) {
    return this.change('ack', input, ({ subscriptions }, now) => subscriptions.ack(input, now));
  }

  abandon(input) {
    return this.change('abandon', input, ({ subscriptions }, now) => subscriptions.abandon(input, now));
  }

  withdrawTrust(input) {
    return this.change('withdraw-trust', input, ({ trust }, now) => trust.withdraw(input, now));
  }

  acknowledgeRevision(input) {
    return this.change('acknowledge-revision', input, ({ trust }, now) => trust.acknowledge(input, now));
  }

  withdrawal(id) {
    return this.query(({ trust }) => trust.get(id));
  }

  withdrawals(query = {}) {
    fields(query, [], ['device', 'after', 'limit']);
    return this.query(({ trust }) => trust.list(query));
  }

  revision(id) {
    return this.query(({ trust }) => trust.revision(id));
  }

  revisions(id) {
    return this.query(({ trust }) => trust.revisionsFor(id));
  }

  revisionProgress(id) {
    return this.query(({ trust }) => trust.progress(id));
  }

  // Trusted-input classification for a device and optional sequence window.
  trustScope(device, from, to) {
    return this.query(({ trust }) => trust.trust(device, from, to));
  }

  sites() {
    return this.query(({ registry }) => registry.listSites());
  }

  devices(site) {
    return this.query(({ registry }) => registry.listDevices(site));
  }

  device(id) {
    return this.query(({ registry }) => registry.device(id));
  }

  progress(device) {
    return this.query(({ inbox }) => inbox.progress(device));
  }

  record(device, sequence) {
    return this.query(({ inbox }) => inbox.record(device, sequence));
  }

  attempts(query = {}) {
    fields(query, [], ['device', 'outcome', 'after', 'limit']);
    return this.query(({ inbox }) => inbox.attempts(query));
  }

  quarantine(id) {
    return this.query(({ inbox }) => inbox.quarantine(id));
  }

  subscriptions() {
    return this.query(({ subscriptions }) => subscriptions.list());
  }

  subscription(id) {
    return this.query(({ subscriptions }) => subscriptions.get(id));
  }

  history(id) {
    return this.query(({ subscriptions }) => subscriptions.history(id));
  }

  backlog(id) {
    return this.query(({ subscriptions }) => subscriptions.backlog(id));
  }

  status() {
    return this.query(({ inbox, registry, subscriptions, trust, state }) => ({
      receiving: inbox.status(),
      sites: registry.listSites().map((site) => ({
        id: site.id,
        active: site.active,
        revision: site.revision,
      })),
      subscriptions: subscriptions.list().map((subscription) => ({
        id: subscription.id,
        active: subscription.active,
        revision: subscription.revision,
        cursor: subscription.cursor,
        activeLease: subscription.activeLease,
        revisions: subscriptions.revisionProgress(subscription.id),
      })),
      trust: {
        withdrawals: Object.values(state.withdrawals).sort((a, b) => a.sequence - b.sequence).map((withdrawal) => ({
          id: withdrawal.id,
          device: withdrawal.device,
          from: withdrawal.from,
          to: withdrawal.to,
          affectedRecords: withdrawal.affected.length,
          revisionIds: clone(withdrawal.revisionIds),
        })),
        withdrawnRecords: Object.values(state.streams)
          .flatMap((stream) => Object.values(stream.records))
          .filter((record) => record.trust.status === 'withdrawn').length,
        revisions: Object.keys(state.revisions).length,
        pendingRevisions: Object.values(state.revisions)
          .filter((revision) => revision.status === 'pending').length,
      },
      audit: {
        count: state.audit.length,
        head: state.audit.at(-1)?.hash ?? null,
      },
    }));
  }

  audit(query = {}) {
    fields(query, [], ['after', 'limit', 'action']);
    const after = query.after ?? 0;
    const limit = query.limit ?? 100;
    integer(after, 'after');
    integer(limit, 'limit', 1, 1000);
    if (query.action !== undefined) {
      identifier(query.action, 'action');
    }
    return this.query(({ state }) => state.audit
      .filter((event) => event.sequence > after && (query.action === undefined || event.action === query.action))
      .slice(0, limit)
      .map(clone));
  }

  recoverLock() {
    return this.store.recoverLock();
  }
}
