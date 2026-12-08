/**
 * keccak256 of short inputs (at most 135 bytes, one sponge block) without allocating, for key generation, which
 * hashes about a million times. Output is identical to `keccak_256` from @noble/hashes (tested).
 */
import { keccak_256, keccakP } from '@noble/hashes/sha3';
import { isLE } from '@noble/hashes/utils';
import type { Bytes } from './wots.js';

const RATE = 136;
const state32 = new Uint32Array(50);
const state8 = new Uint8Array(state32.buffer);

/** keccak256(input) written into `out` (32 bytes). Falls back to noble on big-endian hosts or long input. */
export function keccakInto(input: Bytes, out: Bytes): void {
  if (!isLE || input.length >= RATE) {
    out.set(keccak_256(input));
    return;
  }
  state32.fill(0);
  state8.set(input, 0);
  state8[input.length] = (state8[input.length] as number) ^ 0x01;
  state8[RATE - 1] = (state8[RATE - 1] as number) ^ 0x80;
  keccakP(state32, 24);
  out.set(state8.subarray(0, 32));
}
