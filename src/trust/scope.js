import { clone } from '../protocol/validation.js';

function sortedWithdrawals(state, device) {
  return Object.values(state.withdrawals)
    .filter((withdrawal) => device === undefined || withdrawal.device === device)
    .sort((a, b) => a.from - b.from || a.to - b.to || a.id.localeCompare(b.id));
}

export function coveringWithdrawals(state, device, sequence) {
  return sortedWithdrawals(state, device)
    .filter((withdrawal) => sequence >= withdrawal.from && sequence <= withdrawal.to);
}

// Returns the union of withdrawal ranges intersecting [from, to] as merged intervals.
export function coveredIntervals(state, device, from, to) {
  const intervals = [];
  for (const withdrawal of sortedWithdrawals(state, device)) {
    const low = Math.max(withdrawal.from, from);
    const high = Math.min(withdrawal.to, to);
    if (low <= high) {
      intervals.push([low, high]);
    }
  }
  intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [];
  for (const [low, high] of intervals) {
    const last = merged.at(-1);
    if (last && low <= last[1] + 1) {
      last[1] = Math.max(last[1], high);
    } else {
      merged.push([low, high]);
    }
  }
  return merged;
}

// Current trusted input ranges inside [from, to]; the complement of coveredIntervals.
export function trustedIntervals(state, device, from, to) {
  const result = [];
  if (from > to) {
    return result;
  }
  let cursor = from;
  for (const [low, high] of coveredIntervals(state, device, from, to)) {
    if (low > cursor) {
      result.push([cursor, low - 1]);
    }
    cursor = high + 1;
  }
  if (cursor <= to) {
    result.push([cursor, to]);
  }
  return result;
}

export function fullyCovered(state, device, from, to) {
  if (from > to) {
    return true;
  }
  let cursor = from;
  for (const [low, high] of coveredIntervals(state, device, from, to)) {
    if (low > cursor) {
      return false;
    }
    if (high >= to) {
      return true;
    }
    cursor = high + 1;
  }
  return cursor > to;
}

// A sequence is a sealed gap when no record was received for it and a withdrawal
// covers it. Such a slot can never become trusted input, so the stream watermark
// may pass over it without inventing a record or delivering anything.
export function sealedEnd(state, device, sequence) {
  const stream = state.streams[device];
  if (stream && Object.hasOwn(stream.records, sequence)) {
    return sequence - 1;
  }
  let cap = Number.MAX_SAFE_INTEGER;
  for (const key of Object.keys(stream?.records ?? {})) {
    const value = Number(key);
    if (value >= sequence && value < cap) {
      cap = value - 1;
    }
  }
  if (cap < sequence) {
    return sequence - 1;
  }
  let end = sequence - 1;
  for (const [low, high] of coveredIntervals(state, device, sequence, cap)) {
    if (low > end + 1) {
      break;
    }
    end = Math.max(end, high);
  }
  return end;
}

export function isSealedGap(state, device, sequence) {
  return sealedEnd(state, device, sequence) >= sequence;
}

export class TrustScope {
  constructor(state) {
    this.state = state;
  }

  isTrusted(device, sequence) {
    return coveringWithdrawals(this.state, device, sequence).length === 0;
  }

  covering(device, sequence) {
    return coveringWithdrawals(this.state, device, sequence).map(clone);
  }

  fullyCovered(device, from, to) {
    return fullyCovered(this.state, device, from, to);
  }
}
