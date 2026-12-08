# WOTS vault keys — specification v1

A vault contract that spends only with a hash-based one-time signature. Each key set is 1,024 Winternitz one-time
keys under one Merkle root. Keys are rebuilt in the browser from a passphrase (and, in key mode 0, a wallet
signature); only the root and signatures ever leave the device.

This folder holds the reference TypeScript library (`src/`), the Solidity verifier (`contracts/`) and shared test
vectors (`vectors/wots-v1.json`). Both sides must pass the same vectors.

## 1. Notation

- `H(x)` is keccak256. `‖` is byte concatenation. `word(x)` is a 32-byte big-endian word. `abi.encode` is the
  Solidity ABI encoding (every value one 32-byte word).
- Addresses are 20 bytes, left-padded to a word inside `abi.encode`.

## 2. Parameters

| Name | Value |
|---|---|
| n | 32 bytes |
| w | 16 (digits of 4 bits) |
| len1 / len2 / len | 64 / 3 / 67 chains |
| Leaves per key set | 1,024 (tree depth 10) |
| argon2id | t = 3, m = 65,536 KiB, p = 1, output 32 bytes |

## 3. Key context

Every hash inside a key set is bound to a public context:

```
ctx = H(abi.encode(H("WotsVault.Context(v1)"), chainId, vault, epoch))
```

`epoch` starts at 0 and increases by one each time the vault replaces its key set.

## 4. One-time keys

Tweak words (byte 0 is a tag; the leaf index is a 32-bit number in bytes 24..27):

```
chainTweak(leaf, i, p) = word(leaf << 32 | i << 8 | p)          tag 0
leafTweak(leaf)        = word(1 << 248 | leaf << 32)             tag 1
secretTweak(leaf, i)   = word(2 << 248 | leaf << 32 | i << 8)    tag 2
```

- Secret of chain `i` of `leaf`: `sk = H(seed ‖ secretTweak(leaf, i))`, where `seed` is the vault seed (section 7).
- Chain step from position `p` to `p + 1`: `F_p(x) = H(ctx ‖ chainTweak(leaf, i, p) ‖ x)`.
- Chain end: `end_i = F_14(…F_1(F_0(sk_i)))` (15 steps).
- Leaf public key: `L = H(ctx ‖ leafTweak(leaf) ‖ end_0 ‖ … ‖ end_66)`.
- Tree: leaves are `L_0 … L_1023`; a parent is `H(left ‖ right)`. The root is the only public key.

## 5. Signing and verifying

Digits of a 32-byte digest `m`: the 64 nibbles of `m`, high nibble of each byte first, then the checksum
`c = Σ (15 − d_i)` (at most 960) as three nibbles `c >> 8 & 15, c >> 4 & 15, c & 15`.

- Signature of `m` with `leaf`: for each chain `i`, `sig_i = F` applied `d_i` times to `sk_i`, starting at position 0.
- Verify: for each chain, continue from position `d_i` to 15 (`15 − d_i` steps) to get `end_i`, build `L`, then fold
  the 10 proof hashes: bit `j` of the leaf index set means the sibling is on the left.
- A spend carries the leaf index, the 67 signature words and the 10 proof words (about 2.7 KB of calldata).
- Verify gas on the EVM: about 36k best, 101k average, 157k worst case.

## 6. Signed messages

```
spend   = H(abi.encode(H("WotsVault.Spend(v1)"),  chainId, vault, epoch, leaf, target, value, H(data), minGas,
                       deadline))
keygen  = H(abi.encode(H("WotsVault.Keygen(v1)"), chainId, vault, epoch, root, keyOwner, keyMode, attestation))
attest  = H(abi.encode(H("WotsVault.Attestation(v1)"), chainId, launcher, vault, launchId,
                       H(name), H(symbol), H(image)))
```

- **Keygen proof.** Leaf 0 of every key set signs `keygen`. The vault checks it when it accepts a root, which proves
  the browser built the keys with this scheme. For a vault's first key set `attestation` is `attest` over the token
  metadata sent at launch (strings as UTF-8 bytes); for a replaced key set it is zero.
- **Attestation on chain.** The launcher recomputes `attest` from the factory call it forwards (`name`, `symbol`,
  and `image`: the `image` field of the v4 `ClankerLaunchInput`, or of the v5 `ClankerTaxMetadata`), with `launcher`
  = itself, `vault` = the WotsVault it is about to create and `launchId` from the same call, and reverts
  `AttestationMismatch` when it differs from the value the keys signed.
- **Spends** start at leaf 1. `minGas` is the least gas the vault must forward to the call: it stops a relayer from
  making a signed call fail on purpose by sending too little gas. `deadline` is a Unix time in seconds. When
  `block.timestamp > deadline` and the signature, proof, leaf and low-key checks pass, `execute` burns the leaf
  (`nextLeaf = leaf + 1`), emits `SpendExpired(leaf)`, makes no call and returns. An exposed signature that lands late
  therefore only burns its leaf: it moves nothing and can never be used again. A client picks a short deadline (for
  example 30 minutes).
- `execute(target, value, data, leaf, minGas, deadline, sig, proof)`. The vault also stores `launchId` (set once at
  `initialize`) and exposes it as `launchId()`; clients read it from the vault, not from logs.

## 7. Seeds

```
base seed  = argon2id(password = normalize(passphrase), salt, t = 3, m = 64 MiB, p = 1)
vault seed = HKDF-SHA256(ikm = base seed, salt = none,
                         info = "wots-vault/v1/seed" ‖ word(chainId) ‖ word(launcher) ‖ word(vault)
                                ‖ word(keyOwner) ‖ word(keyMode) ‖ launchId ‖ word(epoch), length 32)
```

- `normalize`: Unicode NFKD, lower case, trim, words separated by one space.
- **Key mode 0 (wallet signature + passphrase):** `salt = H(signature)`, where `signature` is the key owner's
  EIP-191 `personal_sign` of the derivation message (below), in one canonical form: 65 bytes `r ‖ s ‖ v` with the
  low `s` (`s <= n / 2`) and `v` in {27, 28}. A client accepts a 65-byte secp256k1 signature with any `s` and `v` in
  {0, 1, 27, 28}, recovers its signer, requires it to equal `keyOwner` (otherwise it fails with a typed error, not
  with a wrong-passphrase error), flips high `s` to its low twin (and the recovery bit with it), maps `v` to 27/28,
  and hashes those canonical bytes. So the same wallet key gives the same keys in every wallet app.
  Mode 0 is for **plain EOA wallets only** (secp256k1 with RFC 6979 nonces). Smart-wallet answers (ERC-1271,
  ERC-6492, 7702 wrapped or longer than 65 bytes) are refused; those wallets use mode 1. Classically an attacker
  needs both the passphrase and the signature; against a quantum attacker who recovers the wallet key from its
  public key the signature can be recomputed, so mode 0 then has the strength of mode 1 (the passphrase alone).
- **Key mode 1 (passphrase only):** `salt = H("wots-vault/v1/passphrase-only" ‖ word(chainId) ‖ word(launcher) ‖
  word(keyOwner))`. For smart and passkey wallets, whose signatures change every time. The passphrase alone
  controls the keys.
- The vault stores `keyOwner` and `keyMode` for its current key set; both are signed in `keygen`.
- Derivation message (`domain`, `chainId`, `launcher` filled in; lines joined by `\n`):

```
<domain> quantum vault keys

Signing this lets this page rebuild your quantum vault keys together with your passphrase.
It does not send a transaction and costs nothing. Only sign it on the site above.

Chain: <chainId in decimal>
Launcher: <launcher, lower-case hex>
Version: 1
```

One signature and one passphrase serve every vault of the key owner; each vault (its address is in the HKDF info),
launch and epoch still gets its own keys, so two vaults never share secret keys even when a launch id repeats.

## 8. Passphrases

Six words from the BIP-39 English list, each drawn from 11 uniformly random bits (66 bits). Users do not choose
their own. A lost passphrase cannot be recovered.

The passphrase is the real security bound: the public leaf-0 signature lets anyone test a guess at the cost of one
argon2id run (64 MiB, t = 3) plus a few thousand keccak hashes, so an attacker needs about 2^66 argon2id runs, in mode
0 as well after a quantum break of the wallet key. The 128-bit figure in section 10 is the strength of the hash
signature itself, not of the whole scheme.

## 9. Leaf use (clients and vaults)

- **A leaf is used once it has signed, not once its transaction lands.** A client never signs two different messages
  with one leaf. Before a signature leaves the signing worker, the client records `(vault, epoch, leaf, digest,
  signature)`; it refuses to sign at or below the highest recorded leaf; a retry resends the same signed bytes.
- The vault keeps `nextLeaf` (starting at 1) and accepts any `leaf ≥ nextLeaf`, then sets `nextLeaf = leaf + 1`
  **before** making the call, and keeps that even if the inner call fails. A skipped leaf is never usable again.
- Signing two different messages with one leaf leaks enough of the chains to forge other messages for that leaf
  (with two signatures a forgery is within reach of a GPU in the bad cases; with three it is practical).
- **Several devices.** The record of used leaves lives in one browser. A client that has no record for this vault and
  epoch (a second device, a private window, cleared storage) must not sign at `nextLeaf`: an earlier signature from
  another device may already be public at that leaf. It starts a random 8 to 32 leaves past `nextLeaf` (uniform) and
  records it; a client with records keeps `max(nextLeaf, highest record + 1)`. Burning a few leaves is cheap
  (1,023 are available and `replaceRoot` exists). A client should also refuse to sign while its wallet has a pending
  transaction to the vault.
- **One signed spend in flight.** A client keeps one signed spend per vault at a time: while a recorded spend has not
  landed (its leaf is at or above the chain's `nextLeaf`) and its deadline has not passed, it signs nothing new for that
  vault and can only resend the same bytes. After the deadline a new spend picks a leaf above the old one.
- **Hint of the highest signed leaf.** The Revvy API keeps, per (vault, epoch), the highest leaf a client reported,
  together with the digest, signature and proof that verified against the vault's root when it was reported. It serves
  all four. A client checks them itself (`recoverRoot` against the on-chain root and epoch) and treats an answer that
  does not verify, or names another epoch, as no hint. A verified hint only raises the floor: the start leaf is
  `max(nextLeaf, local highest + 1, hint + 1)`. The random 8 to 32 skip is dropped only when this browser's own records
  cover both the chain and the hint (`local highest + 1 >= nextLeaf` and `local highest >= hint`). A hint never turns off
  the skip for a device that lacks its own covering records, because a failed or late report would otherwise send two
  devices to the same leaf. The hint is a courtesy, not a gate.
- **Reporting before broadcast.** A client reports a signed leaf to the API before it broadcasts, retrying up to three
  times with a short pause. If every try fails it asks the user to confirm ("Only continue if you will not withdraw from
  another browser or device in the next 30 minutes") and sends nothing without a yes; the leaf stays recorded locally as
  used and a later try resends the same bytes.
- **A signed spend can still land for 30 minutes after a wallet rejection.** The hint endpoint serves the highest
  signed leaf's digest and signature to anyone, including a spend the user rejected in the wallet after the report. A third
  party who can rebuild the call can send it until its deadline. It can only do what the owner signed (the recipient is the
  one the owner chose), so this is accepted by design. The dialogs say so next to the sign button, and the user docs repeat
  it. Treat the hint as public.
- **Never-sent signatures stay blocked for 30 minutes.** After a signature that was never broadcast (a wallet
  rejection, a failed simulation) the client still treats the spend as in flight until its deadline. This is intended:
  the signature may already have reached the hint server, so it is treated as possibly public.
- **Two tabs.** Record, sign, report and send run as one section per vault under a Web Lock (`quantum-spend:<vault>`)
  where the browser has the API, so a second tab waits and then sees the in-flight record.
  The waiting tab says so and offers to stop waiting; stopping signs nothing.
- **Hint kept in the browser.** The highest verified hint seen from a read or from the answer to a report is kept per
  (vault, epoch) in the browser's own store and used for picking even when a later read fails. It never goes down.
- **Key replacement in flight.** A signed key replacement is recorded with its call kind. While one is signed and has
  neither landed nor expired, the client builds no new replacement keys for the vault, whatever wallet is connected and
  across a reload or a closed tab, so the passphrase the user saved for it is never replaced by another. New keys can be
  made after its deadline or once the chain shows the key set changed. The page keeps a replacement's passphrase per
  vault and wallet, and drops it only on a records read that started after the last spend ended.
- **Residual: about the last 48 keys.** The random skip is 8 to 32 leaves (25 choices) up to the low-key boundary
  (leaf 1007), so from `nextLeaf` 976 the range is narrower than usual: it is a single leaf (1007) for `nextLeaf` 999 to
  1007, and a few leaves inside the last 16 (only `replaceRoot` and `rotateCreator` are accepted there). Whenever this
  browser has no records that cover both the chain and a verified hint and the range is narrower than 25 leaves, a fresh
  browser can pick the same leaf as another device, and a hint does not remove that: two fresh devices that read the same
  hint both start at `hint + 1`. This is not refused. The client checks this at the moment it picks the leaf, from the
  same fresh chain data, verified hint and own records the pick uses, and asks for an explicit confirmation before signing
  (the dialog's tick answers it early; without a yes nothing is signed and no record is written)
  ("Another browser that has never withdrawn from this vault could pick the same key. Continue only if no other browser or
  device is withdrawing from it right now.") and advises the browser that made the last attempt. Waiting does not help,
  because a dropped transaction leaves its signature public and `nextLeaf` unchanged. Treat the last 48 keys as "one
  device only".
- **Low-key zone.** Near the end of the tree the random skip is capped so at least 2 leaves stay usable after the
  pick for `replaceRoot` or `rotateCreator`, and a replace-keys spend never skips past the low-key boundary. The
  replacement passphrase and key set are kept for a retry so the same bytes are resent.
- **Expiry.** Every signed spend carries a `deadline` (section 6); after it, a late landing only burns the leaf
  (`SpendExpired`), so a failed or cancelled spend cannot be replayed by someone who saw its bytes, and an
  exposed signature cannot be used for a second message at that leaf.

## 10. What is and is not post-quantum

- Covered: every spend and key change of the vault is authorised only by hash-based signatures (128-bit
  post-quantum preimage security of the signature itself with n = 32). The whole scheme is bounded by the
  66-bit passphrase behind argon2id (section 8), and in key mode 0 a quantum attacker can recompute the wallet
  signature, so mode 0 falls back to passphrase-only strength.
- Covers funds held in the WotsVault, not fees that have not reached it yet.
- Not covered: the wallet that sends the transaction, the chain's own consensus, the token and pool contracts the
  vault calls, Clanker's own admin, and anything the vault's manager wallet can do with its classical key.
- The Revvy vault the factory creates for the token is upgradeable: it is a beacon proxy whose beacon the timelock
  owns, so fees not yet pushed to the WotsVault remain under that classical upgrade path.
- The manager can rewrite the token's metadata and image, and on v5 any extra-metadata key, which includes the
  token's links (a phishing risk). It cannot move funds.

## 11. Vectors

`vectors/wots-v1.json` holds the tags, a test wallet with its canonical, `v` 0/1 and high-`s` signatures (all three give
one salt) and a signature from another wallet, seeds in both key modes (including one vault apart from another with
the same launch id), two key sets of different launches (different roots), the digests and three signatures (keygen, a spend, an all-zero digest at leaf 1,023). `pnpm gen:vectors`
rebuilds the file; the TypeScript tests and the Solidity tests both read it.
