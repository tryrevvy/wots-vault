/**
 * Seeds. A base seed comes from the passphrase through argon2id, salted either by the key owner's wallet signature
 * (key mode 0) or by the key owner's address (key mode 1, for wallets that cannot sign the same way twice). One
 * seed per vault and key epoch then follows by HKDF-SHA256, so one passphrase gives every vault its own keys.
 */
import { secp256k1 } from '@noble/curves/secp256k1';
import { argon2idAsync } from '@noble/hashes/argon2';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha2';
import { keccak_256 } from '@noble/hashes/sha3';
import { utf8ToBytes } from '@noble/hashes/utils';
import { addressWord, bytes32, hexToBytes, uintWord } from './encoding.js';
import { type Bytes, concat } from './wots.js';

/** Pinned argon2id parameters (memory in KiB). Changing them changes every key: never change v1. */
export const ARGON2_PARAMS = { t: 3, m: 65_536, p: 1, dkLen: 32 } as const;

/** How the base seed is salted. */
export const KeyMode = {
  /** argon2id salt = keccak256(normalised wallet signature of the derivation message). EOA wallets only. */
  WalletSignature: 0,
  /** argon2id salt = keccak256(tag ‖ chainId ‖ launcher ‖ key owner): the passphrase alone controls the keys. */
  PassphraseOnly: 1,
} as const;
export type KeyMode = (typeof KeyMode)[keyof typeof KeyMode];

export interface DerivationScope {
  /** Name of the app asking, shown in the wallet (for example "example.app"). */
  domain: string;
  chainId: bigint | number;
  /** The launcher contract the vaults are created by. */
  launcher: string;
}

/** The plain-text message the wallet signs (EIP-191 personal_sign). It names no vault: one signature serves all. */
export function derivationMessage(s: DerivationScope): string {
  return [
    `${s.domain} quantum vault keys`,
    '',
    'Signing this lets this page rebuild your quantum vault keys together with your passphrase.',
    'It does not send a transaction and costs nothing. Only sign it on the site above.',
    '',
    `Chain: ${BigInt(s.chainId).toString()}`,
    `Launcher: ${s.launcher.toLowerCase()}`,
    'Version: 1',
  ].join('\n');
}

/** Passphrase normal form: NFKD, lower case, words split on any whitespace and joined by one space. */
export function normalizePassphrase(p: string): string {
  return p.normalize('NFKD').toLowerCase().trim().split(/\s+/).join(' ');
}

const PASSPHRASE_ONLY_TAG = utf8ToBytes('wots-vault/v1/passphrase-only');

export type WalletSignatureErrorCode = 'BAD_LENGTH' | 'BAD_RECOVERY_ID' | 'BAD_SIGNATURE' | 'WRONG_SIGNER';

/** The wallet answered with something that is not the key owner's plain 65-byte secp256k1 signature. */
export class WalletSignatureError extends Error {
  readonly code: WalletSignatureErrorCode;
  constructor(code: WalletSignatureErrorCode, message: string) {
    super(message);
    this.name = 'WalletSignatureError';
    this.code = code;
  }
}

const SECP_N = secp256k1.CURVE.n;
const EIP191_PREFIX = utf8ToBytes('\x19Ethereum Signed Message:\n');

/** EIP-191 personal_sign hash of a text message. */
function personalMessageHash(message: string): Bytes {
  const body = utf8ToBytes(message);
  return keccak_256(concat(EIP191_PREFIX, utf8ToBytes(String(body.length)), body));
}

function addressOfPublicKey(uncompressed: Bytes): string {
  const hash = keccak_256(uncompressed.slice(1));
  let s = '0x';
  for (const x of hash.slice(12)) s += x.toString(16).padStart(2, '0');
  return s;
}

/**
 * The one byte form of a wallet signature that keys are derived from: `r ‖ s ‖ v` with low `s` and `v` in {27, 28}.
 * Accepts a 65-byte secp256k1 signature with `v` in {0, 1, 27, 28} and any `s`, requires it to recover to `keyOwner`
 * for `message` (EIP-191), and throws `WalletSignatureError` otherwise. Smart-wallet signatures (ERC-1271, ERC-6492,
 * longer or wrapped) are not accepted: key mode 0 is for plain EOA wallets only.
 */
export function normalizeWalletSignature(
  signature: Bytes | string,
  message: string,
  keyOwner: string,
): Bytes {
  const raw = typeof signature === 'string' ? hexToBytes(signature) : signature;
  if (raw.length !== 65) {
    throw new WalletSignatureError('BAD_LENGTH', `wallet signature must be 65 bytes, got ${raw.length}`);
  }
  const v = raw[64] as number;
  const recovery = v === 27 || v === 28 ? v - 27 : v;
  if (recovery !== 0 && recovery !== 1)
    throw new WalletSignatureError('BAD_RECOVERY_ID', `bad recovery id ${v}`);
  const r = bytesToBigInt(raw.slice(0, 32));
  const s = bytesToBigInt(raw.slice(32, 64));
  if (r <= 0n || r >= SECP_N || s <= 0n || s >= SECP_N) {
    throw new WalletSignatureError('BAD_SIGNATURE', 'signature scalar out of range');
  }
  const high = s > SECP_N / 2n;
  const lowS = high ? SECP_N - s : s;
  const lowRecovery = high ? recovery ^ 1 : recovery;
  let signer: string;
  try {
    const sig = new secp256k1.Signature(r, lowS).addRecoveryBit(lowRecovery);
    signer = addressOfPublicKey(sig.recoverPublicKey(personalMessageHash(message)).toRawBytes(false));
  } catch {
    throw new WalletSignatureError('BAD_SIGNATURE', 'signature does not recover to a public key');
  }
  if (signer.toLowerCase() !== keyOwner.toLowerCase()) {
    throw new WalletSignatureError(
      'WRONG_SIGNER',
      `signature is from ${signer}, not the key owner ${keyOwner}`,
    );
  }
  const out = new Uint8Array(65);
  out.set(uintWord(r), 0);
  out.set(uintWord(lowS), 32);
  out[64] = 27 + lowRecovery;
  return out;
}

function bytesToBigInt(b: Bytes): bigint {
  let x = 0n;
  for (const y of b) x = (x << 8n) | BigInt(y);
  return x;
}

export type SeedSource =
  | {
      mode: typeof KeyMode.WalletSignature;
      /** The wallet's answer to `derivationMessage(scope)`; normalised and checked against `keyOwner`. */
      signature: Bytes | string;
      scope: DerivationScope;
      keyOwner: string;
    }
  | { mode: typeof KeyMode.PassphraseOnly; chainId: bigint | number; launcher: string; keyOwner: string };

/** The argon2id salt for a key mode. Mode 0 throws `WalletSignatureError` for a signature that is not the owner's. */
export function argonSalt(src: SeedSource): Bytes {
  if (src.mode === KeyMode.WalletSignature) {
    return keccak_256(normalizeWalletSignature(src.signature, derivationMessage(src.scope), src.keyOwner));
  }
  return keccak_256(
    concat(PASSPHRASE_ONLY_TAG, uintWord(src.chainId), addressWord(src.launcher), addressWord(src.keyOwner)),
  );
}

/** argon2id(password = normalized passphrase, salt = argonSalt(src)). */
export async function deriveBaseSeed(
  src: SeedSource,
  passphrase: string,
  onProgress?: (fraction: number) => void,
): Promise<Bytes> {
  const password = normalizePassphrase(passphrase);
  if (password.length === 0) throw new Error('empty passphrase');
  return argon2idAsync(utf8ToBytes(password), argonSalt(src), {
    ...ARGON2_PARAMS,
    ...(onProgress ? { onProgress } : {}),
  });
}

export interface VaultScope {
  chainId: bigint | number;
  launcher: string;
  /** The WotsVault the keys belong to: keys are never shared between vaults, even with equal launch ids. */
  vault: string;
  /** The wallet the key set belongs to (the launching wallet for the first key set). */
  keyOwner: string;
  keyMode: KeyMode;
  launchId: string | Bytes;
  epoch: bigint | number;
}

const VAULT_INFO = utf8ToBytes('wots-vault/v1/seed');

/** HKDF-SHA256(ikm = base seed, info = tag ‖ chainId ‖ launcher ‖ vault ‖ keyOwner ‖ keyMode ‖ launchId ‖ epoch). */
export function vaultSeed(baseSeed: Bytes, v: VaultScope): Bytes {
  if (baseSeed.length !== 32) throw new Error('base seed must be 32 bytes');
  const info = concat(
    VAULT_INFO,
    uintWord(v.chainId),
    addressWord(v.launcher),
    addressWord(v.vault),
    addressWord(v.keyOwner),
    uintWord(v.keyMode),
    bytes32(v.launchId),
    uintWord(v.epoch),
  );
  return hkdf(sha256, baseSeed, undefined, info, 32);
}
