// Replacing one set of strings with another, in strings and in byte streams.
// The gateway uses it both ways: placeholder -> real value on requests, and
// real value -> placeholder on responses (so an API that echoes a key back
// cannot hand it to the agent).
import { Transform, type TransformCallback } from 'node:stream';

export interface Pair {
  from: string;
  to: string;
}

export function swapString(text: string, pairs: Pair[], hit?: (p: Pair) => void): string {
  let out = text;
  for (const p of pairs) {
    if (p.from.length > 0 && out.includes(p.from)) {
      out = out.split(p.from).join(p.to);
      hit?.(p);
    }
  }
  return out;
}

interface BytePair {
  from: Buffer;
  to: Buffer;
  source: Pair;
}

/**
 * A streaming replacer. It holds back only the tail of a chunk that could be the
 * start of a pattern, so a match split across two chunks is still found while
 * everything else (an SSE event, a line of a watch stream) flows on at once.
 */
export class SwapStream extends Transform {
  private readonly pairs: BytePair[];
  private readonly keep: number;
  private carry = Buffer.alloc(0);
  private readonly onHit?: (p: Pair) => void;

  constructor(pairs: Pair[], onHit?: (p: Pair) => void) {
    super();
    this.pairs = pairs.filter((p) => p.from.length > 0).map((p) => ({ from: Buffer.from(p.from), to: Buffer.from(p.to), source: p }));
    this.keep = Math.max(0, ...this.pairs.map((p) => p.from.length - 1));
    this.onHit = onHit;
  }

  private process(buf: Buffer, final: boolean): Buffer {
    const out: Buffer[] = [];
    let pos = 0;
    for (;;) {
      let best = -1;
      let bestPair: BytePair | undefined;
      for (const p of this.pairs) {
        const i = buf.indexOf(p.from, pos);
        if (i !== -1 && (best === -1 || i < best)) {
          best = i;
          bestPair = p;
        }
      }
      if (best === -1 || !bestPair) break;
      out.push(buf.subarray(pos, best), bestPair.to);
      this.onHit?.(bestPair.source);
      pos = best + bestPair.from.length;
    }
    const safeEnd = final ? buf.length : Math.max(pos, buf.length - this.partialTail(buf, pos));
    out.push(buf.subarray(pos, safeEnd));
    this.carry = Buffer.from(buf.subarray(safeEnd));
    return Buffer.concat(out);
  }

  /** Length of the longest suffix of buf[pos..] that is a proper prefix of some pattern. */
  private partialTail(buf: Buffer, pos: number): number {
    const max = Math.min(this.keep, buf.length - pos);
    for (let k = max; k > 0; k--) {
      const tail = buf.subarray(buf.length - k);
      if (this.pairs.some((p) => p.from.length > k && p.from.subarray(0, k).equals(tail))) return k;
    }
    return 0;
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    const res = this.process(Buffer.concat([this.carry, chunk]), false);
    if (res.length > 0) this.push(res);
    cb();
  }

  override _flush(cb: TransformCallback): void {
    const res = this.process(this.carry, true);
    if (res.length > 0) this.push(res);
    cb();
  }
}
