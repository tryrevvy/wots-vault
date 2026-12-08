import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3';
import { describe, expect, it } from 'vitest';
import { keccakInto } from './fast-keccak.js';
import {
  argonSalt,
  attestationDigest,
  buildKeySet,
  bytesToHex,
  derivationMessage,
  deriveBaseSeed,
  generatePassphrase,
  hexToBytes,
  isValidPassphrase,
  KeyMode,
  keyContext,
  keygenDigest,
  keySetFromLeaves,
  LEAF_COUNT,
  leafRange,
  normalizePassphrase,
  normalizeWalletSignature,
  spendDigest,
  vaultSeed,
  verify,
  WalletSignatureError,
} from './index.js';
import { sign } from './wots.js';

const V = JSON.parse(readFileSync(new URL('../vectors/wots-v1.json', import.meta.url), 'utf8'));
const b = hexToBytes;
const I = V.inputs;
const walletScope = { domain: I.domain, chainId: I.chainId, launcher: I.launcher };
const mode0 = {
  mode: KeyMode.WalletSignature,
  signature: b(I.walletSignature),
  scope: walletScope,
  keyOwner: I.keyOwner,
} as const;
const mode1 = {
  mode: KeyMode.PassphraseOnly,
  chainId: I.chainId,
  launcher: I.launcher,
  keyOwner: I.keyOwner,
} as const;
const scope = (launchId: string, keyMode: KeyMode, keyOwner = I.keyOwner) => ({
  chainId: I.chainId,
  launcher: I.launcher,
  vault: I.vault,
  keyOwner,
  keyMode,
  launchId,
  epoch: 0,
});
const keyScope = { chainId: I.chainId, vault: I.vault, epoch: 0 };

const sigOf = (c: { sig: string[]; proof: string[] }) => ({ sig: c.sig.map(b), proof: c.proof.map(b) });

describe('fast keccak', () => {
  it('matches keccak256 for every one-block length', () => {
    const out = new Uint8Array(32);
    for (let len = 0; len < 200; len++) {
      const x = new Uint8Array(len).map((_, i) => (i * 31 + len) & 255);
      keccakInto(x, out);
      expect(bytesToHex(out)).toBe(bytesToHex(keccak_256(x)));
    }
  });
});

describe('seeds', () => {
  it('derives the vector base seeds in both key modes', async () => {
    expect(bytesToHex(argonSalt(mode0))).toBe(V.seeds.mode0Salt);
    expect(bytesToHex(argonSalt(mode1))).toBe(V.seeds.mode1Salt);
    expect(bytesToHex(await deriveBaseSeed(mode0, I.passphrase))).toBe(V.seeds.base0);
    expect(bytesToHex(await deriveBaseSeed(mode1, `  ${I.passphrase.toUpperCase()}\n`))).toBe(V.seeds.base1);
  }, 60_000);

  it('gives every launch, key owner and key mode its own vault seed', () => {
    const base0 = b(V.seeds.base0);
    const base1 = b(V.seeds.base1);
    expect(bytesToHex(vaultSeed(base0, scope(I.launchA, KeyMode.WalletSignature)))).toBe(V.seeds.vaultA);
    expect(bytesToHex(vaultSeed(base0, scope(I.launchB, KeyMode.WalletSignature)))).toBe(V.seeds.vaultB);
    expect(bytesToHex(vaultSeed(base1, scope(I.launchA, KeyMode.PassphraseOnly)))).toBe(V.seeds.vaultMode1);
    expect(
      bytesToHex(vaultSeed(base0, { ...scope(I.launchA, KeyMode.WalletSignature), vault: I.otherVault })),
    ).toBe(V.seeds.vaultOtherVault);
    const all = [
      V.seeds.vaultA,
      V.seeds.vaultB,
      V.seeds.vaultOtherOwner,
      V.seeds.vaultMode1,
      V.seeds.vaultOtherVault,
    ];
    expect(new Set(all).size).toBe(all.length);
    expect(bytesToHex(vaultSeed(base0, { ...scope(I.launchA, KeyMode.WalletSignature), epoch: 1 }))).not.toBe(
      V.seeds.vaultA,
    );
  });

  it('refuses an empty passphrase or signature', async () => {
    await expect(deriveBaseSeed(mode0, '   ')).rejects.toThrow('empty passphrase');
    expect(() => argonSalt({ ...mode0, signature: new Uint8Array() })).toThrow(WalletSignatureError);
  });

  it('turns a v 0/1 or high-s signature into the same canonical bytes and salt', () => {
    const canonical = bytesToHex(normalizeWalletSignature(b(I.walletSignature), I.walletMessage, I.keyOwner));
    expect(canonical).toBe(I.walletSignature);
    for (const sig of [I.walletSignatureV01, I.walletSignatureHighS]) {
      expect(sig).not.toBe(I.walletSignature);
      expect(bytesToHex(normalizeWalletSignature(b(sig), I.walletMessage, I.keyOwner))).toBe(canonical);
      expect(bytesToHex(argonSalt({ ...mode0, signature: b(sig) }))).toBe(V.seeds.mode0Salt);
    }
    // the check is case-insensitive on the owner and accepts hex strings
    expect(
      bytesToHex(
        normalizeWalletSignature(
          I.walletSignatureHighS,
          I.walletMessage,
          I.keyOwner.toUpperCase().replace('0X', '0x'),
        ),
      ),
    ).toBe(canonical);
  });

  it('refuses a signature from another wallet, of the wrong shape or for another message', () => {
    const code = (f: () => unknown) => {
      try {
        f();
      } catch (e) {
        return e instanceof WalletSignatureError ? e.code : 'other';
      }
      return 'none';
    };
    expect(code(() => argonSalt({ ...mode0, signature: b(I.strangerSignature) }))).toBe('WRONG_SIGNER');
    expect(code(() => argonSalt({ ...mode0, keyOwner: I.vault }))).toBe('WRONG_SIGNER');
    expect(code(() => argonSalt({ ...mode0, scope: { ...walletScope, chainId: 1 } }))).toBe('WRONG_SIGNER');
    expect(code(() => argonSalt({ ...mode0, signature: new Uint8Array(64) }))).toBe('BAD_LENGTH');
    expect(code(() => argonSalt({ ...mode0, signature: new Uint8Array(130).fill(1) }))).toBe('BAD_LENGTH');
    const badV = Uint8Array.from(b(I.walletSignature));
    badV[64] = 29;
    expect(code(() => argonSalt({ ...mode0, signature: badV }))).toBe('BAD_RECOVERY_ID');
    expect(code(() => argonSalt({ ...mode0, signature: new Uint8Array(65) }))).toBe('BAD_SIGNATURE');
  });

  it('names chain and launcher in the wallet message, and no vault', () => {
    const m = derivationMessage({ domain: 'example.app', chainId: 8453, launcher: I.launcher });
    expect(m).toContain('Chain: 8453');
    expect(m).toContain(`Launcher: ${I.launcher}`);
    expect(m).not.toContain(I.vault);
  });
});

describe('key sets', () => {
  it('rebuilds the vector root, and two launches give two roots', () => {
    const keys = buildKeySet(b(V.seeds.vaultA), keyScope);
    expect(bytesToHex(keys.root)).toBe(V.rootA);
    expect(V.rootB).not.toBe(V.rootA);
    // a different launch already differs at its first leaf
    expect(bytesToHex(leafRange(b(V.seeds.vaultB), keyScope, 0, 1)[0] as Uint8Array)).not.toBe(
      bytesToHex(keys.levels[0]?.[0] as Uint8Array),
    );
  }, 120_000);

  it('joins leaf ranges built apart into the same root', () => {
    const seed = b(V.seeds.vaultA);
    const parts = [0, 256, 512, 768].flatMap((from) => leafRange(seed, keyScope, from, from + 256));
    expect(bytesToHex(keySetFromLeaves(keyScope, parts).root)).toBe(V.rootA);
  }, 120_000);
});

describe('digests', () => {
  it('match the vectors', () => {
    expect(bytesToHex(keyContext(I.chainId, I.vault, 0))).toBe(V.context);
    expect(bytesToHex(keyContext(I.chainId, I.vault, 1))).toBe(V.contextEpoch1);
    expect(
      bytesToHex(
        attestationDigest({
          chainId: I.chainId,
          launcher: I.launcher,
          vault: I.vault,
          launchId: I.launchA,
          ...V.attestation,
        }),
      ),
    ).toBe(V.attestation.digest);
    expect(
      bytesToHex(keygenDigest({ ...V.keygen, root: b(V.keygen.root), attestation: b(V.keygen.attestation) })),
    ).toBe(V.keygen.digest);
    expect(bytesToHex(spendDigest({ ...V.spend, value: BigInt(V.spend.value) }))).toBe(V.spend.digest);
  });

  it('change with every spend field', () => {
    const base = { ...V.spend, value: BigInt(V.spend.value) };
    const d0 = bytesToHex(spendDigest(base));
    const variants = [
      { chainId: 1 },
      { vault: I.launcher },
      { epoch: 1 },
      { leaf: 6 },
      { target: I.vault },
      { value: 1n },
      { data: '0x' },
      { minGas: 1 },
      { deadline: 1 },
    ];
    for (const v of variants) expect(bytesToHex(spendDigest({ ...base, ...v }))).not.toBe(d0);
  });
});

describe('signatures', () => {
  const root = b(V.rootA);
  const ctx = b(V.context);
  for (const name of ['keygen', 'spend', 'worst'] as const) {
    it(`verifies the ${name} vector`, () => {
      const c = V.signatures[name];
      const { sig, proof } = sigOf(c);
      expect(verify(root, ctx, c.leaf, b(c.digest), sig, proof)).toBe(true);
    });
  }

  it('refuses a flipped bit, a wrong leaf, proof, digest, chain or vault', () => {
    const c = V.signatures.spend;
    const { sig, proof } = sigOf(c);
    const d = b(c.digest);
    const flip = (x: Uint8Array) => {
      const y = Uint8Array.from(x);
      y[7] = (y[7] as number) ^ 1;
      return y;
    };
    expect(
      verify(
        root,
        ctx,
        c.leaf,
        d,
        sig.map((s, i) => (i === 10 ? flip(s) : s)),
        proof,
      ),
    ).toBe(false);
    expect(verify(root, ctx, c.leaf + 1, d, sig, proof)).toBe(false);
    expect(
      verify(
        root,
        ctx,
        c.leaf,
        d,
        sig,
        proof.map((p, i) => (i === 3 ? flip(p) : p)),
      ),
    ).toBe(false);
    expect(verify(root, ctx, c.leaf, flip(d), sig, proof)).toBe(false);
    expect(verify(root, keyContext(1, I.vault, 0), c.leaf, d, sig, proof)).toBe(false);
    expect(verify(root, keyContext(I.chainId, I.launcher, 0), c.leaf, d, sig, proof)).toBe(false);
    expect(verify(root, b(V.contextEpoch1), c.leaf, d, sig, proof)).toBe(false);
    expect(verify(root, ctx, LEAF_COUNT, d, sig, proof)).toBe(false);
  });

  it('signs the vector bytes again', () => {
    expect(sign(b(V.seeds.vaultA), ctx, 5, b(V.spend.digest)).map(bytesToHex)).toEqual(
      V.signatures.spend.sig,
    );
  });
});

describe('passphrase', () => {
  it('generates six list words and validates them', () => {
    for (let i = 0; i < 50; i++) {
      const p = generatePassphrase();
      expect(p.split(' ')).toHaveLength(6);
      expect(isValidPassphrase(p)).toBe(true);
    }
    expect(isValidPassphrase('abandon ability able about above')).toBe(false);
    expect(isValidPassphrase('abandon ability able about above notaword')).toBe(false);
    expect(isValidPassphrase(' Abandon  ability able about above ABSENT ')).toBe(true);
    expect(normalizePassphrase(' Abandon  ability\tABLE ')).toBe('abandon ability able');
  });

  it('uses the top 11 bits of each random pair', () => {
    const seq = [0x00, 0x00, 0xff, 0xff, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let k = 0;
    const p = generatePassphrase((n) => {
      const out = Uint8Array.from(seq.slice(k, k + n));
      k += n;
      return out;
    });
    expect(p.split(' ').slice(0, 3)).toEqual(['abandon', 'zoo', 'ability']);
  });
});
