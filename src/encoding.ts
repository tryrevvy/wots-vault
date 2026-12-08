/**
 * Byte layouts shared with the Solidity side: the public context of a vault's keys, the spend digest and the
 * key-generation proof digest. Every value is a 32-byte ABI word (abi.encode layout).
 */
import { keccak_256 } from '@noble/hashes/sha3';
import { utf8ToBytes } from '@noble/hashes/utils';
import { type Bytes, concat } from './wots.js';

export type Hex = `0x${string}`;

export const SPEND_TAG = keccak_256(utf8ToBytes('WotsVault.Spend(v1)'));
export const KEYGEN_TAG = keccak_256(utf8ToBytes('WotsVault.Keygen(v1)'));
export const ATTEST_TAG = keccak_256(utf8ToBytes('WotsVault.Attestation(v1)'));
export const CONTEXT_TAG = keccak_256(utf8ToBytes('WotsVault.Context(v1)'));

export function hexToBytes(hex: string): Bytes {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error('bad hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(b: Bytes): Hex {
  let s = '0x';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s as Hex;
}

export function uintWord(v: bigint | number): Bytes {
  let x = BigInt(v);
  if (x < 0n || x >= 1n << 256n) throw new Error('uint256 out of range');
  const w = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    w[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return w;
}

export function addressWord(addr: string): Bytes {
  const b = hexToBytes(addr);
  if (b.length !== 20) throw new Error('bad address');
  const w = new Uint8Array(32);
  w.set(b, 12);
  return w;
}

export function bytes32(v: string | Bytes): Bytes {
  const b = typeof v === 'string' ? hexToBytes(v) : v;
  if (b.length !== 32) throw new Error('bad bytes32');
  return b;
}

/** Public context of one key set: keccak256(abi.encode(CONTEXT_TAG, chainId, vault, epoch)). */
export function keyContext(chainId: bigint | number, vault: string, epoch: bigint | number): Bytes {
  return keccak_256(concat(CONTEXT_TAG, uintWord(chainId), addressWord(vault), uintWord(epoch)));
}

export interface Spend {
  chainId: bigint | number;
  vault: string;
  epoch: bigint | number;
  leaf: number;
  target: string;
  value: bigint;
  data: string | Bytes;
  minGas: bigint | number;
  /** Unix seconds; the vault refuses the spend after this time. */
  deadline: bigint | number;
}

/**
 * keccak256(abi.encode(SPEND_TAG, chainId, vault, epoch, leaf, target, value, keccak256(data), minGas, deadline)).
 */
export function spendDigest(s: Spend): Bytes {
  const data = typeof s.data === 'string' ? hexToBytes(s.data) : s.data;
  return keccak_256(
    concat(
      SPEND_TAG,
      uintWord(s.chainId),
      addressWord(s.vault),
      uintWord(s.epoch),
      uintWord(s.leaf),
      addressWord(s.target),
      uintWord(s.value),
      keccak_256(data),
      uintWord(s.minGas),
      uintWord(s.deadline),
    ),
  );
}

export interface KeySetClaim {
  chainId: bigint | number;
  vault: string;
  epoch: bigint | number;
  root: Bytes;
  /** The wallet the key set belongs to. */
  keyOwner: string;
  /** 0 = wallet signature + passphrase, 1 = passphrase only. */
  keyMode: number;
  /** attestationDigest(...) for the first key set of a launch, zero for a replaced key set. */
  attestation: Bytes;
}

/**
 * keccak256(abi.encode(KEYGEN_TAG, chainId, vault, epoch, root, keyOwner, keyMode, attestation)): what leaf 0 of
 * every key set signs. A valid leaf-0 signature proves the key set was built with this scheme and binds the key
 * owner, the key mode and, at launch, the token's metadata to it.
 */
export function keygenDigest(k: KeySetClaim): Bytes {
  return keccak_256(
    concat(
      KEYGEN_TAG,
      uintWord(k.chainId),
      addressWord(k.vault),
      uintWord(k.epoch),
      bytes32(k.root),
      addressWord(k.keyOwner),
      uintWord(k.keyMode),
      bytes32(k.attestation),
    ),
  );
}

export interface LaunchAttestation {
  chainId: bigint | number;
  launcher: string;
  vault: string;
  launchId: string | Bytes;
  name: string;
  symbol: string;
  image: string;
}

/**
 * keccak256(abi.encode(ATTEST_TAG, chainId, launcher, vault, launchId, keccak(name), keccak(symbol), keccak(image))):
 * the token metadata the launch keys vouch for. Strings are hashed as UTF-8 bytes exactly as sent to the factory.
 */
export function attestationDigest(a: LaunchAttestation): Bytes {
  return keccak_256(
    concat(
      ATTEST_TAG,
      uintWord(a.chainId),
      addressWord(a.launcher),
      addressWord(a.vault),
      bytes32(a.launchId),
      keccak_256(utf8ToBytes(a.name)),
      keccak_256(utf8ToBytes(a.symbol)),
      keccak_256(utf8ToBytes(a.image)),
    ),
  );
}
