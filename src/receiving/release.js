import { sealedEnd } from '../trust/scope.js';

// Release the contiguous run after the current watermark. Sequence slots that were
// withdrawn but never received can never become trusted input, so the watermark may
// pass over them; nothing is recorded or delivered for those gaps. Records that exist
// are released in order, including withdrawn ones, which advance the watermark and
// release order for audit but are not reported as newly deliverable.
export function releaseContiguous(state, stream, now) {
  const released = [];
  while (true) {
    const seal = sealedEnd(state, stream.device, stream.through + 1);
    if (seal > stream.through) {
      stream.through = seal;
    }
    const next = stream.records[stream.through + 1];
    if (!next || next.status !== 'pending') {
      break;
    }
    next.status = 'released';
    next.releasedAt = now;
    next.releaseIndex = state.nextRelease++;
    stream.through = next.sequence;
    stream.pending--;
    stream.lastCapturedAt = next.capturedAt;
    state.released.push({ device: stream.device, sequence: next.sequence });
    if (next.trust.status === 'trusted') {
      released.push({
        recordId: next.id,
        sequence: next.sequence,
        releaseIndex: next.releaseIndex,
      });
    }
  }
  return released;
}
