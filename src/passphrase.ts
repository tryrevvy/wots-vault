/**
 * Passphrases: six words from the BIP-39 English list (2048 words, 11 bits each, 66 bits in all), drawn with the
 * platform's cryptographic random source. Users never choose their own.
 */
import { wordlist } from '@scure/bip39/wordlists/english';
import { normalizePassphrase } from './seed.js';

export const PASSPHRASE_WORDS = 6;
const WORDS = new Set(wordlist);

/** `random(n)` must return n cryptographically random bytes; defaults to crypto.getRandomValues. */
export function generatePassphrase(
  random: (n: number) => Uint8Array = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
): string {
  const out: string[] = [];
  while (out.length < PASSPHRASE_WORDS) {
    const b = random(2);
    const v = (((b[0] as number) << 8) | (b[1] as number)) >>> 5; // 11 bits, uniform
    out.push(wordlist[v] as string);
  }
  return out.join(' ');
}

/** True when the input normalises to exactly six words of the list. */
export function isValidPassphrase(p: string): boolean {
  const words = normalizePassphrase(p).split(' ');
  return words.length === PASSPHRASE_WORDS && words.every((w) => WORDS.has(w));
}
