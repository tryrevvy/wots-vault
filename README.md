<p align="center">
  <img src=".github/assets/banner.png" alt="wots-vault: hash-based one-time signatures for a vault contract" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-A8FF55?style=flat-square&labelColor=0f1411"></a>
  <a href="https://basescan.org/address/0x97C01d26f80040653235dCB79F8C3841d5BF34f5#code"><img alt="Live on Base" src="https://img.shields.io/badge/live%20on-Base-A8FF55?style=flat-square&labelColor=0f1411"></a>
  <img alt="Solidity" src="https://img.shields.io/badge/Solidity-no%20dependencies-A8FF55?style=flat-square&labelColor=0f1411">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-reference%20library-A8FF55?style=flat-square&labelColor=0f1411">
  <img alt="Hash" src="https://img.shields.io/badge/hash-keccak256-A8FF55?style=flat-square&labelColor=0f1411">
</p>

<p align="center">
  <a href="SPEC.md">Specification</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#use">Use</a> ·
  <a href="#deployed-use">Deployed use</a> ·
  <a href="#security">Security</a>
</p>

---

Hash-based one-time signature keys for a vault contract that spends only with a Winternitz (WOTS) signature.

A key set is 1,024 WOTS keys (keccak256, w = 16, 67 chains) under one Merkle root of depth 10. The keys are rebuilt
on the user's device from a passphrase (argon2id + HKDF), optionally bound to a wallet signature; only the root and
one-time signatures ever leave the device. A vault contract stores the root and accepts each spend once, with the
next unused key.

The signature rests on the hash function alone, with no elliptic curves, so a quantum computer that breaks ECDSA does
not forge it. [Section 10 of the spec](SPEC.md) lists which parts around it are and are not post-quantum.

## How it works

<p align="center">
  <img src=".github/assets/how-it-works.svg" alt="Keys are built on the device from a passphrase; only the Merkle root goes on chain; each spend is signed with the next unused key and checked by recovering the root" width="100%">
</p>

1. **Keys stay on the device.** A passphrase (plus an optional wallet signature) goes through argon2id and HKDF to a
   seed. The seed expands to 1,024 one-time WOTS keys, and their public keys hash up to one Merkle root.
2. **Only the root goes on chain.** The vault stores the root and the index of the next unused key.
3. **Each spend uses one key.** The device signs the spend (call, gas, deadline) with the next key and sends the
   signature with its Merkle proof. The contract recovers the root from both; if it matches, the call runs and the key
   is burnt, so it can never sign again.

## Parameters

| | |
|---|---|
| Hash | keccak256, n = 32 bytes |
| Winternitz parameter | w = 16 (digits of 4 bits) |
| Chains per key | 67 (64 message + 3 checksum) |
| Keys per set | 1,024 (Merkle tree of depth 10) |
| Seed | argon2id (t = 3, 64 MiB, p = 1) from the passphrase, then HKDF per vault |
| Key context | every hash is bound to chain id, vault address and key-set epoch, so a signature cannot be replayed elsewhere |

## Layout

| Path | What |
|---|---|
| [`SPEC.md`](SPEC.md) | The specification: parameters, key context, keys, signing, signed messages, seeds, leaf use |
| [`src/`](src) | Reference TypeScript library: key generation, signing, root recovery, seed derivation |
| [`contracts/`](contracts) | Solidity verifier (`WotsVerifierLib.sol`) and digest helpers (`WotsDigests.sol`) |
| [`vectors/wots-v1.json`](vectors/wots-v1.json) | Test vectors both sides must pass |

## Use

```bash
npm install
npm test          # the TypeScript library against the vectors
npm run build     # compiles src/ to dist/
```

The Solidity files have no dependencies. Recover the root from a signature and compare it with the one you stored:

```solidity
import {WotsVerifierLib} from "./contracts/WotsVerifierLib.sol";

// recoverRoot is internal pure: it is inlined into your contract
bytes32 root = WotsVerifierLib.recoverRoot(ctx, leaf, digest, sig, proof);
require(root == storedRoot, "bad signature");
// then mark `leaf` as used: a key must never sign twice
```

Regenerate the vectors with `npm run gen:vectors` only when the specification changes.

## Deployed use

[Revvy](https://revvypad.fun)'s Quantum mode launches tokens whose creator rights sit in a per-token vault that
spends only with these signatures. The contracts are verified on Basescan:

| Contract | Address |
|---|---|
| QuantumLauncher | [`0x97C01d26f80040653235dCB79F8C3841d5BF34f5`](https://basescan.org/address/0x97C01d26f80040653235dCB79F8C3841d5BF34f5#code) |
| WotsVault implementation | [`0x9C8c8bEFfDB92140B688902ad49589dd91Df6C53`](https://basescan.org/address/0x9C8c8bEFfDB92140B688902ad49589dd91Df6C53#code) |

## Security

> [!IMPORTANT]
> This code has had an internal review and property-based testing, not an external audit.

One-time keys are safe only when each key signs one message. Read the leaf-use rules ([section 9](SPEC.md)) and what
is and is not post-quantum ([section 10](SPEC.md)) in `SPEC.md` before building on it.

## License

Apache-2.0, see [LICENSE](LICENSE). The vault and launcher contracts are licensed separately.

<br>

<p align="center">
  <a href="https://revvypad.fun">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/revvy-lockup-dark.png">
      <img src=".github/assets/revvy-lockup-light.png" alt="Revvy" height="40">
    </picture>
  </a><br>
  <sub>Built by <a href="https://revvypad.fun">Revvy</a> · <a href="https://x.com/tryrevvy">@tryrevvy</a></sub>
</p>
