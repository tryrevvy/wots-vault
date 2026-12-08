/**
 * Writes vectors/wots-v1.json, read by the TypeScript tests and the Foundry tests. Deterministic: rerunning it
 * must give the same file (the tests check the TS side against it, so a change shows as a diff).
 */
import { writeFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import {
  ARGON2_PARAMS,
  ATTEST_TAG,
  argonSalt,
  attestationDigest,
  buildKeySet,
  bytesToHex,
  CONTEXT_TAG,
  derivationMessage,
  deriveBaseSeed,
  hexToBytes,
  KEYGEN_TAG,
  KeyMode,
  keyContext,
  keygenDigest,
  LEAF_COUNT,
  normalizeWalletSignature,
  SPEND_TAG,
  signWithLeaf,
  spendDigest,
  TREE_DEPTH,
  vaultSeed,
} from '../src/index.js';

const hex = bytesToHex;
const CHAIN = 8453;
const LAUNCHER = '0x1111111111111111111111111111111111111111';
const VAULT = '0x4444444444444444444444444444444444444444';
const OTHER_VAULT = '0x8888888888888888888888888888888888888888';
const LAUNCH_A = `0x${'33'.repeat(32)}`;
const LAUNCH_B = `0x${'34'.repeat(32)}`;
const PASSPHRASE = 'abandon ability able about above absent';
const DOMAIN = 'example.app';

// a fixed test wallet: its key owner address and one real personal_sign signature (low s, v 27/28)
const WALLET_KEY = keccak_256(utf8ToBytes('wots-test-wallet-key'));
const OWNER = (() => {
  const pub = secp256k1.getPublicKey(WALLET_KEY, false);
  return bytesToHex(keccak_256(pub.slice(1)).slice(12));
})();
const MESSAGE = derivationMessage({ domain: DOMAIN, chainId: CHAIN, launcher: LAUNCHER });
const MESSAGE_HASH = keccak_256(
  concatBytes(
    utf8ToBytes(`\x19Ethereum Signed Message:\n${utf8ToBytes(MESSAGE).length}`),
    utf8ToBytes(MESSAGE),
  ),
);
const rawSig = secp256k1.sign(MESSAGE_HASH, WALLET_KEY);
const WALLET_SIG_65 = new Uint8Array(65);
WALLET_SIG_65.set(rawSig.toCompactRawBytes(), 0);
WALLET_SIG_65[64] = 27 + (rawSig.recovery as number);
// the same signature with v in {0, 1}, and with the high-s twin (s' = n - s, recovery bit flipped)
const SIG_V01 = Uint8Array.from(WALLET_SIG_65);
SIG_V01[64] = (WALLET_SIG_65[64] as number) - 27;
const SIG_HIGH_S = new Uint8Array(65);
SIG_HIGH_S.set(WALLET_SIG_65.slice(0, 32), 0);
SIG_HIGH_S.set(
  hexToBytes(
    `0x${(secp256k1.CURVE.n - BigInt(hex(WALLET_SIG_65.slice(32, 64)))).toString(16).padStart(64, '0')}`,
  ),
  32,
);
SIG_HIGH_S[64] = 27 + (((rawSig.recovery as number) ^ 1) as number);
const STRANGER_SIG = (() => {
  const other = secp256k1.sign(MESSAGE_HASH, keccak_256(utf8ToBytes('another-wallet-key')));
  const out = new Uint8Array(65);
  out.set(other.toCompactRawBytes(), 0);
  out[64] = 27 + (other.recovery as number);
  return out;
})();

const scopeOf = { domain: DOMAIN, chainId: CHAIN, launcher: LAUNCHER };
const mode0 = {
  mode: KeyMode.WalletSignature,
  signature: WALLET_SIG_65,
  scope: scopeOf,
  keyOwner: OWNER,
} as const;
const mode1 = { mode: KeyMode.PassphraseOnly, chainId: CHAIN, launcher: LAUNCHER, keyOwner: OWNER } as const;
if (hex(normalizeWalletSignature(SIG_V01, MESSAGE, OWNER)) !== hex(WALLET_SIG_65))
  throw new Error('v 0/1 case');
if (hex(normalizeWalletSignature(SIG_HIGH_S, MESSAGE, OWNER)) !== hex(WALLET_SIG_65))
  throw new Error('high-s case');

const base0 = await deriveBaseSeed(mode0, PASSPHRASE);
const base1 = await deriveBaseSeed(mode1, PASSPHRASE);

const scope = (launchId: string, keyMode: KeyMode, keyOwner = OWNER, epoch = 0) => ({
  chainId: CHAIN,
  launcher: LAUNCHER,
  vault: VAULT,
  keyOwner,
  keyMode,
  launchId,
  epoch,
});
const seedA = vaultSeed(base0, scope(LAUNCH_A, KeyMode.WalletSignature));
const seedB = vaultSeed(base0, scope(LAUNCH_B, KeyMode.WalletSignature));
const seedOtherOwner = vaultSeed(
  base0,
  scope(LAUNCH_A, KeyMode.WalletSignature, '0x5555555555555555555555555555555555555555'),
);
const seedOtherVault = vaultSeed(base0, { ...scope(LAUNCH_A, KeyMode.WalletSignature), vault: OTHER_VAULT });
const seedMode1 = vaultSeed(base1, scope(LAUNCH_A, KeyMode.PassphraseOnly));

const keyScope = { chainId: CHAIN, vault: VAULT, epoch: 0 };
const keysA = buildKeySet(seedA, keyScope);
const keysB = buildKeySet(seedB, keyScope);

const attestation = attestationDigest({
  chainId: CHAIN,
  launcher: LAUNCHER,
  vault: VAULT,
  launchId: LAUNCH_A,
  name: 'Pair Test Q',
  symbol: 'PTQ',
  image: 'ipfs://bafy-example',
});
const keygen = {
  chainId: CHAIN,
  vault: VAULT,
  epoch: 0,
  root: keysA.root,
  keyOwner: OWNER,
  keyMode: KeyMode.WalletSignature,
  attestation,
};
const keygenD = keygenDigest(keygen);
const spend = {
  chainId: CHAIN,
  vault: VAULT,
  epoch: 0,
  leaf: 5,
  target: '0x6666666666666666666666666666666666666666',
  value: 123_456_789n,
  data: '0xa9059cbb000000000000000000000000777777777777777777777777777777777777777700000000000000000000000000000000000000000000000000000000000003e8',
  minGas: 200_000,
  deadline: 1_800_000_000,
};
const spendD = spendDigest(spend);

const sigCase = (leaf: number, digest: Uint8Array) => {
  const s = signWithLeaf(seedA, keysA, leaf, digest);
  return { leaf, digest: hex(digest), sig: s.sig.map(hex), proof: s.proof.map(hex) };
};

const vectors = {
  scheme: 'wots-keccak256-w16-v1',
  params: { n: 32, w: 16, len: 67, leafCount: LEAF_COUNT, treeDepth: TREE_DEPTH, argon2id: ARGON2_PARAMS },
  tags: {
    spend: hex(SPEND_TAG),
    keygen: hex(KEYGEN_TAG),
    attestation: hex(ATTEST_TAG),
    context: hex(CONTEXT_TAG),
  },
  inputs: {
    chainId: CHAIN,
    launcher: LAUNCHER,
    keyOwner: OWNER,
    vault: VAULT,
    launchA: LAUNCH_A,
    launchB: LAUNCH_B,
    passphrase: PASSPHRASE,
    otherVault: OTHER_VAULT,
    domain: DOMAIN,
    walletMessage: MESSAGE,
    walletSignature: hex(WALLET_SIG_65),
    walletSignatureV01: hex(SIG_V01),
    walletSignatureHighS: hex(SIG_HIGH_S),
    strangerSignature: hex(STRANGER_SIG),
  },
  seeds: {
    mode0Salt: hex(argonSalt(mode0)),
    mode1Salt: hex(argonSalt(mode1)),
    base0: hex(base0),
    base1: hex(base1),
    vaultA: hex(seedA),
    vaultB: hex(seedB),
    vaultOtherOwner: hex(seedOtherOwner),
    vaultOtherVault: hex(seedOtherVault),
    vaultMode1: hex(seedMode1),
  },
  context: hex(keyContext(CHAIN, VAULT, 0)),
  contextEpoch1: hex(keyContext(CHAIN, VAULT, 1)),
  rootA: hex(keysA.root),
  rootB: hex(keysB.root),
  attestation: { name: 'Pair Test Q', symbol: 'PTQ', image: 'ipfs://bafy-example', digest: hex(attestation) },
  keygen: { ...keygen, root: hex(keygen.root), attestation: hex(attestation), digest: hex(keygenD) },
  spend: { ...spend, value: spend.value.toString(), digest: hex(spendD) },
  signatures: {
    keygen: sigCase(0, keygenD),
    spend: sigCase(5, spendD),
    worst: sigCase(LEAF_COUNT - 1, new Uint8Array(32)),
  },
};

writeFileSync(new URL('../vectors/wots-v1.json', import.meta.url), `${JSON.stringify(vectors, null, 1)}\n`);
console.log('wrote vectors/wots-v1.json', hex(keysA.root));
