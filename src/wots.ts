/**
 * WOTS (Winternitz one-time signatures) over keccak256, with w = 16, plus a Merkle tree of one-time keys.
 * The byte layouts here are the reference for `contracts/WotsVerifierLib.sol`; SPEC.md describes both.
 */
import { keccak_256 } from '@noble/hashes/sha3';
import { keccakInto } from './fast-keccak.js';

export const N = 32;
export const W = 16;
export const LEN1 = 64;
export const LEN2 = 3;
export const LEN = LEN1 + LEN2;
export const MAX_DIGIT = W - 1;

/** Domain bytes placed in the top byte of a tweak word. */
const TAG_CHAIN = 0x00;
const TAG_LEAF = 0x01;
const TAG_SECRET = 0x02;

export type Bytes = Uint8Array;

export function concat(...parts: Bytes[]): Bytes {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** A 32-byte big-endian word: `tag` in byte 0, `leaf` in bytes 24..27, `chain` in byte 30, `pos` in byte 31. */
export function tweakWord(tag: number, leaf: number, chain = 0, pos = 0): Bytes {
  const w = new Uint8Array(32);
  w[0] = tag;
  w[24] = (leaf >>> 24) & 0xff;
  w[25] = (leaf >>> 16) & 0xff;
  w[26] = (leaf >>> 8) & 0xff;
  w[27] = leaf & 0xff;
  w[30] = chain;
  w[31] = pos;
  return w;
}

/** The 64 message digits (high nibble first) followed by the 3 checksum digits. */
export function digits(digest: Bytes): number[] {
  if (digest.length !== N) throw new Error('digest must be 32 bytes');
  const d: number[] = [];
  let csum = 0;
  for (const b of digest) {
    d.push(b >>> 4, b & 0x0f);
  }
  for (const x of d) csum += MAX_DIGIT - x;
  d.push((csum >>> 8) & 0x0f, (csum >>> 4) & 0x0f, csum & 0x0f);
  return d;
}

/**
 * Hash `x` forward `steps` times along chain `chain` of `leaf`, starting at position `start`.
 * Step from position p to p + 1 is keccak256(ctx ‖ tweakWord(0, leaf, chain, p) ‖ x).
 */
export function chain(
  ctx: Bytes,
  leaf: number,
  chainIdx: number,
  x: Bytes,
  start: number,
  steps: number,
): Bytes {
  const buf = new Uint8Array(96);
  buf.set(ctx, 0);
  buf.set(tweakWord(TAG_CHAIN, leaf, chainIdx, 0), 32);
  const v = Uint8Array.from(x);
  for (let p = start; p < start + steps; p++) {
    buf[63] = p;
    buf.set(v, 64);
    keccakInto(buf, v);
  }
  return v;
}

/** Secret of chain `chainIdx` of `leaf`: keccak256(seed ‖ tweakWord(2, leaf, chainIdx)). */
export function secret(seed: Bytes, leaf: number, chainIdx: number): Bytes {
  const out = new Uint8Array(32);
  keccakInto(concat(seed, tweakWord(TAG_SECRET, leaf, chainIdx)), out);
  return out;
}

/** Leaf hash from the 67 chain ends: keccak256(ctx ‖ tweakWord(1, leaf) ‖ end_0 ‖ … ‖ end_66). */
export function leafHash(ctx: Bytes, leaf: number, ends: Bytes[]): Bytes {
  return keccak_256(concat(ctx, tweakWord(TAG_LEAF, leaf), ...ends));
}

export function leafPublic(seed: Bytes, ctx: Bytes, leaf: number): Bytes {
  const ends: Bytes[] = [];
  for (let i = 0; i < LEN; i++) ends.push(chain(ctx, leaf, i, secret(seed, leaf, i), 0, MAX_DIGIT));
  return leafHash(ctx, leaf, ends);
}

export function node(left: Bytes, right: Bytes): Bytes {
  return keccak_256(concat(left, right));
}

/** All tree levels, leaves first. `leaves.length` must be a power of two. */
export function buildTree(leaves: Bytes[]): Bytes[][] {
  if (leaves.length === 0 || (leaves.length & (leaves.length - 1)) !== 0)
    throw new Error('leaf count not 2^k');
  const levels: Bytes[][] = [leaves];
  let cur = leaves;
  while (cur.length > 1) {
    const next: Bytes[] = [];
    for (let i = 0; i < cur.length; i += 2) next.push(node(cur[i] as Bytes, cur[i + 1] as Bytes));
    levels.push(next);
    cur = next;
  }
  return levels;
}

export function proofOf(levels: Bytes[][], leaf: number): Bytes[] {
  const proof: Bytes[] = [];
  let idx = leaf;
  for (let l = 0; l < levels.length - 1; l++) {
    proof.push((levels[l] as Bytes[])[idx ^ 1] as Bytes);
    idx >>>= 1;
  }
  return proof;
}

export function sign(seed: Bytes, ctx: Bytes, leaf: number, digest: Bytes): Bytes[] {
  return digits(digest).map((d, i) => chain(ctx, leaf, i, secret(seed, leaf, i), 0, d));
}

/** Root the signature and proof lead to, or the caller compares it with the stored root. */
export function recoverRoot(ctx: Bytes, leaf: number, digest: Bytes, sig: Bytes[], proof: Bytes[]): Bytes {
  if (sig.length !== LEN) throw new Error('bad signature length');
  const ends = digits(digest).map((d, i) => chain(ctx, leaf, i, sig[i] as Bytes, d, MAX_DIGIT - d));
  let h = leafHash(ctx, leaf, ends);
  let idx = leaf;
  for (const sib of proof) {
    h = idx & 1 ? node(sib, h) : node(h, sib);
    idx >>>= 1;
  }
  return h;
}

export function equalBytes(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= (a[i] as number) ^ (b[i] as number);
  return x === 0;
}

export function verify(
  root: Bytes,
  ctx: Bytes,
  leaf: number,
  digest: Bytes,
  sig: Bytes[],
  proof: Bytes[],
): boolean {
  if (leaf < 0 || leaf >= 2 ** proof.length) return false;
  return equalBytes(recoverRoot(ctx, leaf, digest, sig, proof), root);
}
