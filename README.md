# wots-vault

Hash-based one-time signature keys for a vault contract that spends only with a Winternitz (WOTS) signature.

A key set is 1,024 WOTS keys (keccak256, w = 16, 67 chains) under one Merkle root of depth 10. The keys are rebuilt
on the user's device from a passphrase (argon2id + HKDF), optionally bound to a wallet signature; only the root and
one-time signatures ever leave the device. A vault contract stores the root and accepts each spend once, with the
next unused key.

This repository holds:

| Path | What |
|---|---|
| [`SPEC.md`](SPEC.md) | The specification: parameters, key context, keys, signing, signed messages, seeds, leaf use |
| [`src/`](src) | Reference TypeScript library: key generation, signing, root recovery, seed derivation |
| [`contracts/`](contracts) | Solidity verifier (`WotsVerifierLib.sol`) and the digest helpers (`WotsDigests.sol`) |
| [`vectors/wots-v1.json`](vectors/wots-v1.json) | Test vectors both sides must pass |

## Use

```bash
npm install
npm test          # the TypeScript library against the vectors
npm run build     # compiles src/ to dist/
```

The Solidity files have no dependencies. Import `contracts/WotsVerifierLib.sol` and call its `recoverRoot` with the
digest, the signature and the Merkle proof; compare the result with the stored root. Regenerate the vectors with
`npm run gen:vectors` only when the specification changes.

## Deployed use

Revvy's Quantum mode launches tokens whose creator rights sit in a per-token vault that spends only with these
signatures. The vault and launcher contracts are verified on Basescan:

- QuantumLauncher: [`0x97C01d26f80040653235dCB79F8C3841d5BF34f5`](https://basescan.org/address/0x97C01d26f80040653235dCB79F8C3841d5BF34f5#code)
- WotsVault implementation: [`0x9C8c8bEFfDB92140B688902ad49589dd91Df6C53`](https://basescan.org/address/0x9C8c8bEFfDB92140B688902ad49589dd91Df6C53#code)

## Security

This code has had an internal review and property-based testing, not an external audit. One-time keys are safe only
when each key signs one message: read the leaf-use rules (section 9) and what is and is not post-quantum (section 10) in `SPEC.md` before building on it.

## License

Apache-2.0, see [LICENSE](LICENSE). The vault and launcher contracts are licensed separately.
